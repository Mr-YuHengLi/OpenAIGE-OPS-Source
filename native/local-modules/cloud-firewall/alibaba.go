package cloudfirewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// RPC accepts fixed Alibaba ECS RPC operations and query parameters. Its concrete
// implementation must use the official signing SDK, HTTPS and a fixed region endpoint;
// do not expose RPC as a web endpoint or MCP tool.
type RPC interface {
	Request(context.Context, string, map[string]string) ([]byte, error)
}
type Alibaba struct {
	RPC       RPC
	WriteRPC  RPC
	ReadGroup string
	OnlyRules bool
}
type wireIDs struct {
	IDs []string `json:"SecurityGroupId"`
}
type wireInstance struct {
	ID     string  `json:"InstanceId"`
	Groups wireIDs `json:"SecurityGroupIds"`
}
type wireENI struct {
	ID       string  `json:"NetworkInterfaceId"`
	Instance string  `json:"InstanceId"`
	VPC      string  `json:"VpcId"`
	Groups   wireIDs `json:"SecurityGroupIds"`
}
type wirePage struct {
	RequestID   string `json:"RequestId"`
	Next        string `json:"NextToken"`
	InstanceSet *struct {
		Rows []wireInstance `json:"Instance"`
	} `json:"Instances"`
	NICSet *struct {
		Rows []wireENI `json:"NetworkInterfaceSet"`
	} `json:"NetworkInterfaceSets"`
	Perms *struct {
		Rows []json.RawMessage `json:"Permission"`
	} `json:"Permissions"`
	Group  string `json:"SecurityGroupId"`
	Name   string `json:"SecurityGroupName"`
	Region string `json:"RegionId"`
	VPC    string `json:"VpcId"`
}

var errResponse = errors.New("invalid or incomplete ECS API response")

var errAmbiguousLastPage = fmt.Errorf("%w: full page without a continuation token", errResponse)

const size = 50

func (a Alibaba) call(ctx context.Context, action string, q map[string]string) (wirePage, error) {
	if a.RPC == nil {
		return wirePage{}, ErrScope
	}
	b, e := a.RPC.Request(ctx, action, q)
	if e != nil {
		return wirePage{}, fmt.Errorf("ECS %s: %w", action, e)
	}
	var p wirePage
	if len(b) == 0 || len(b) > 8<<20 || json.Unmarshal(b, &p) != nil || p.RequestID == "" {
		return wirePage{}, errResponse
	}
	return p, nil
}
func (a Alibaba) pages(ctx context.Context, action string, q map[string]string, consume func(wirePage) (int, error)) error {
	q = maps.Clone(q)
	q["MaxResults"] = strconv.Itoa(size)
	tokens := map[string]bool{}
	for i := 0; i < 40; i++ {
		p, e := a.call(ctx, action, q)
		if e != nil {
			return e
		}
		count, e := consume(p)
		if e != nil {
			return e
		}
		if p.Next == "" {
			// A full last page without an explicit continuation might be valid,
			// but cannot prove an untruncated inventory for safe mutations.
			if count > size {
				return errResponse
			}
			if count == size {
				return errAmbiguousLastPage
			}
			return nil
		}
		if count == 0 || len(p.Next) > 1024 || tokens[p.Next] {
			return errResponse
		}
		tokens[p.Next] = true
		q["NextToken"] = p.Next
	}
	return errResponse
}
func (a Alibaba) Groups(ctx context.Context, region, instance string) ([]Group, error) {
	if !regionID.MatchString(region) || !instanceID.MatchString(instance) || (a.OnlyRules && !groupID.MatchString(a.ReadGroup)) {
		return nil, ErrScope
	}
	ids := map[string]bool{}
	safeAdd := func(list []string) error {
		for _, x := range list {
			if !groupID.MatchString(x) {
				return errResponse
			}
			ids[x] = true
		}
		if len(ids) > 64 {
			return errResponse
		}
		return nil
	}
	matched := false
	if e := a.pages(ctx, "DescribeInstances", map[string]string{"RegionId": region, "InstanceIds": "[\"" + instance + "\"]"}, func(p wirePage) (int, error) {
		if p.InstanceSet == nil {
			return 0, errResponse
		}
		for _, r := range p.InstanceSet.Rows {
			if matched || r.ID != instance {
				return 0, errResponse
			}
			matched = true
			if e := safeAdd(r.Groups.IDs); e != nil {
				return 0, e
			}
		}
		return len(p.InstanceSet.Rows), nil
	}); e != nil {
		return nil, e
	}
	if !matched {
		return nil, ErrScope
	}
	if !a.OnlyRules {
		if e := a.pages(ctx, "DescribeNetworkInterfaces", map[string]string{"RegionId": region, "InstanceId": instance}, func(p wirePage) (int, error) {
			if p.NICSet == nil {
				return 0, errResponse
			}
			for _, r := range p.NICSet.Rows {
				if r.Instance != instance || !eniID.MatchString(r.ID) {
					return 0, errResponse
				}
				if e := safeAdd(r.Groups.IDs); e != nil {
					return 0, e
				}
			}
			return len(p.NICSet.Rows), nil
		}); e != nil {
			return nil, e
		}
	}
	if a.ReadGroup != "" && (!groupID.MatchString(a.ReadGroup) || !ids[a.ReadGroup]) {
		return nil, ErrScope
	}

	result := make([]Group, 0, len(ids))
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		if a.ReadGroup != "" && id != a.ReadGroup {
			continue
		}
		g, e := a.rules(ctx, region, id)
		if e != nil {
			return nil, e
		}
		// Readable group rules may still be shown if the membership inventory requires
		// privileges beyond the appliance's approved scope. Fail closed for mutations.
		if !a.OnlyRules && !g.RulesPossiblyTruncated && vpcID.MatchString(g.VPC) {
			g.Complete = a.members(ctx, &g) == nil
		}
		result = append(result, g)
	}
	return result, nil
}
func (a Alibaba) rules(ctx context.Context, region, id string) (Group, error) {
	g := Group{ID: id, Region: region}
	e := a.pages(ctx, "DescribeSecurityGroupAttribute", map[string]string{"RegionId": region, "SecurityGroupId": id, "Direction": "all"}, func(p wirePage) (int, error) {
		if p.Group != id || p.Region != region || p.Perms == nil || (g.VPC != "" && p.VPC != g.VPC) {
			return 0, errResponse
		}
		g.VPC = p.VPC
		g.Name = p.Name
		for _, b := range p.Perms.Rows {
			var r struct {
				ID                 string `json:"SecurityGroupRuleId"`
				Direction          string
				IpProtocol         string
				Policy             string
				SourceCidrIp       string
				Ipv6SourceCidrIp   string
				PortRange          string
				Priority           string
				NicType            string
				Description        string
				SourcePortRange    string
				SourceGroupId      string
				SourcePrefixListId string
				DestPrefixListId   string
				DestGroupId        string
				DestCidrIp         string
				Ipv6DestCidrIp     string
				PortRangeListId    string
			}
			var whole map[string]json.RawMessage
			if json.Unmarshal(b, &r) != nil || json.Unmarshal(b, &whole) != nil {
				return 0, errResponse
			}
			canonical, e := json.Marshal(whole)
			if e != nil {
				return 0, e
			}
			h := sha256.Sum256(canonical)
			special := r.SourceGroupId != "" || r.SourcePrefixListId != "" || r.DestGroupId != "" || r.DestPrefixListId != "" || r.PortRangeListId != "" || r.DestCidrIp != "" || r.Ipv6DestCidrIp != "" || (r.SourcePortRange != "" && r.SourcePortRange != "-1/-1")
			g.Rules = append(g.Rules, Rule{r.ID, strings.ToLower(r.Direction), r.IpProtocol, r.Policy, r.SourceCidrIp, r.Ipv6SourceCidrIp, r.PortRange, r.Priority, strings.ToLower(r.NicType), r.Description, hex.EncodeToString(h[:]), special})
		}
		return len(p.Perms.Rows), nil
	})
	if errors.Is(e, errAmbiguousLastPage) {
		g.RulesPossiblyTruncated = true
		return g, nil
	}
	return g, e
}
func (a Alibaba) members(ctx context.Context, g *Group) error {
	q := map[string]string{"RegionId": g.Region, "SecurityGroupId": g.ID}
	e := a.pages(ctx, "DescribeInstances", q, func(p wirePage) (int, error) {
		if p.InstanceSet == nil {
			return 0, errResponse
		}
		for _, r := range p.InstanceSet.Rows {
			if !instanceID.MatchString(r.ID) || !slices.Contains(r.Groups.IDs, g.ID) {
				return 0, errResponse
			}
			g.PrimaryMembers = append(g.PrimaryMembers, r.ID)
		}
		return len(p.InstanceSet.Rows), nil
	})
	if e != nil {
		return e
	}
	// This filter covers secondary ENIs, including detached ENIs. The primary case
	// is deliberately handled by DescribeInstances above (per Alibaba documentation).
	return a.pages(ctx, "DescribeNetworkInterfaces", q, func(p wirePage) (int, error) {
		if p.NICSet == nil {
			return 0, errResponse
		}
		for _, r := range p.NICSet.Rows {
			if !eniID.MatchString(r.ID) || !slices.Contains(r.Groups.IDs, g.ID) || r.VPC != g.VPC {
				return 0, errResponse
			}
			g.Secondary = append(g.Secondary, Attachment{r.ID, r.Instance})
		}
		return len(p.NICSet.Rows), nil
	})
}
func (a Alibaba) Add(ctx context.Context, region, group string, i RuleInput, token string) (string, error) {
	if !regionID.MatchString(region) || !groupID.MatchString(group) || !managed.MatchString("Openaige OPS "+token) {
		return "", ErrRule
	}
	i, e := (&Service{}).concrete(i)
	if e != nil {
		return "", e
	}
	q := map[string]string{
		"RegionId": region, "SecurityGroupId": group, "ClientToken": token, "Permissions.1.Policy": "accept",
		"Permissions.1.IpProtocol": strings.ToLower(i.Protocol), "Permissions.1.PortRange": i.portRange(), "Permissions.1.Priority": "100",
		"Permissions.1.NicType": "intranet", "Permissions.1.Description": "Openaige OPS " + token,
	}
	key := "Permissions.1.SourceCidrIp"
	if strings.Contains(i.SourceCIDR, ":") {
		key = "Permissions.1.Ipv6SourceCidrIp"
	}
	q[key] = i.SourceCIDR
	p, e := (Alibaba{RPC: a.WriteRPC}).call(ctx, "AuthorizeSecurityGroup", q)
	return p.RequestID, e
}
func (a Alibaba) Revoke(ctx context.Context, region, group, rid string) (string, error) {
	if !regionID.MatchString(region) || !groupID.MatchString(group) || !ruleID.MatchString(rid) {
		return "", ErrRule
	}
	p, e := (Alibaba{RPC: a.WriteRPC}).call(ctx, "RevokeSecurityGroup", map[string]string{"RegionId": region, "SecurityGroupId": group, "SecurityGroupRuleId.1": rid})
	return p.RequestID, e
}
