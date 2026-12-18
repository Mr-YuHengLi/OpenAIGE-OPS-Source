//go:build oa_cloud_fixture

package cloudfirewall

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	credentials "github.com/aliyun/credentials-go/credentials"
)

// Test-only SDK transport. No dialing. Uses the official client with
// syntactic fabricated credential to exercise actual signing and parameter names.
func IsolatedSignedProvider() (Provider, func() int, error) {
	faces, e := net.Interfaces()
	if e != nil || len(faces) != 1 || faces[0].Name != "lo" {
		return nil, nil, fmt.Errorf("test requires a loopback-only namespace")
	}
	c, e := credentials.NewCredential((&credentials.Config{}).SetType("access_key").SetAccessKeyId("isolated-cloud-fake").SetAccessKeySecret("not-a-credential"))
	if e != nil {
		return nil, nil, e
	}
	sdk, e := withSDK("cn-guangzhou", c)
	if e != nil {
		return nil, nil, e
	}
	f := &cloudWireFixture{}
	sdk.(*sdkRPC).client.HttpClient.(*pinClient).c.Transport = f
	return Alibaba{RPC: sdk, WriteRPC: sdk}, func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.changes }, nil
}

type cloudWireFixture struct {
	mu      sync.Mutex
	changes int
	rule    map[string]string
}

const cloudLabInstance = "i-fixture001"
const cloudLabGroup = "sg-fixture001"
const cloudLabRule = "sgr-fixture001"
const cloudLabVPC = "vpc-fixture001"

func (f *cloudWireFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	header := func(name string) string {
		for k, v := range r.Header {
			if strings.EqualFold(k, name) && len(v) == 1 {
				return v[0]
			}
		}
		return ""
	}
	if r.URL.Host != "ecs.cn-guangzhou.aliyuncs.com" || r.Method != "POST" ||
		header("x-acs-version") != "2014-05-26" || !strings.Contains(header("authorization"), "isolated-cloud-fake") {
		return nil, fmt.Errorf("fixture missing signed ECS request")
	}
	q := r.URL.Query()
	p := map[string]any{"RequestId": "fixture-rpc-confirmed"}
	if q.Get("RegionId") != "cn-guangzhou" {
		return nil, ErrScope
	}
	switch header("x-acs-action") {
	case "DescribeInstances":
		if q.Get("InstanceIds") != "[\""+cloudLabInstance+"\"]" && q.Get("SecurityGroupId") != cloudLabGroup {
			return nil, ErrScope
		}
		p["Instances"] = map[string]any{"Instance": []any{map[string]any{"InstanceId": cloudLabInstance, "SecurityGroupIds": map[string]any{"SecurityGroupId": []string{cloudLabGroup}}}}}
	case "DescribeNetworkInterfaces":
		if q.Get("InstanceId") != cloudLabInstance && q.Get("SecurityGroupId") != cloudLabGroup {
			return nil, ErrScope
		}
		p["NetworkInterfaceSets"] = map[string]any{"NetworkInterfaceSet": []any{}}
	case "DescribeSecurityGroupAttribute":
		if q.Get("Direction") != "all" || q.Get("SecurityGroupId") != cloudLabGroup {
			return nil, ErrScope
		}
		var rules []map[string]string
		if f.rule != nil {
			rules = append(rules, f.rule)
		}
		p["VpcId"] = cloudLabVPC
		p["SecurityGroupId"] = cloudLabGroup
		p["RegionId"] = "cn-guangzhou"
		p["SecurityGroupName"] = "隔离安全组"
		p["Permissions"] = map[string]any{"Permission": rules}
	case "AuthorizeSecurityGroup":
		if q.Get("SecurityGroupId") != cloudLabGroup || q.Get("Permissions.1.SourceCidrIp") != "203.0.113.5/32" || q.Get("Permissions.1.PortRange") != "8081/8081" || q.Get("Permissions.1.Priority") != "100" || q.Get("Permissions.1.Policy") != "accept" || len(q.Get("ClientToken")) != 32 || f.rule != nil {
			return nil, ErrRule
		}
		f.rule = map[string]string{"SecurityGroupRuleId": cloudLabRule, "Direction": "ingress", "NicType": "intranet", "Policy": "Accept", "IpProtocol": "TCP", "PortRange": q.Get("Permissions.1.PortRange"), "Priority": "100", "SourceCidrIp": q.Get("Permissions.1.SourceCidrIp"), "Description": q.Get("Permissions.1.Description")}
		f.changes++
	case "RevokeSecurityGroup":
		if q.Get("SecurityGroupId") != cloudLabGroup || q.Get("SecurityGroupRuleId.1") != cloudLabRule || f.rule == nil {
			return nil, ErrRule
		}
		f.rule = nil
		f.changes++
	default:
		return nil, ErrScope
	}
	b, _ := json.Marshal(p)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
}
