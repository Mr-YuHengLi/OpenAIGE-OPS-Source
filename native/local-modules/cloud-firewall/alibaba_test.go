package cloudfirewall

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

type rulesTestRPC func(context.Context, string, map[string]string) ([]byte, error)

func (fn rulesTestRPC) Request(ctx context.Context, action string, q map[string]string) ([]byte, error) {
	return fn(ctx, action, q)
}

func TestFullSecurityRulesPage(t *testing.T) {
	const region, group, instance = "cn-test", "sg-abcdef", "i-abcdef"
	for _, tc := range []struct {
		name                             string
		count                            int
		continuation, truncated, invalid bool
	}{
		{"short", 49, false, false, false},
		{"ambiguous", 50, false, true, false},
		{"complete continuation", 50, true, false, false},
		{"invalid size", 51, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Alibaba{RPC: rulesTestRPC(func(_ context.Context, action string, q map[string]string) ([]byte, error) {
				if action != "DescribeSecurityGroupAttribute" || q["MaxResults"] != "50" {
					t.Fatalf("unexpected rule request: %s %v", action, q)
				}
				rows := make([]map[string]string, tc.count)
				for i := range rows {
					rows[i] = map[string]string{"Direction": "ingress"}
				}
				p := map[string]any{"RequestId": "test", "SecurityGroupId": group, "RegionId": region, "VpcId": "vpc-abcdef"}
				if tc.continuation && q["NextToken"] == "" {
					p["NextToken"] = "page-two"
				}
				if q["NextToken"] == "page-two" {
					rows = rows[:1]
				}
				p["Permissions"] = map[string]any{"Permission": rows}
				return json.Marshal(p)
			})}
			g, err := a.rules(context.Background(), region, group)
			if tc.invalid {
				if !errors.Is(err, errResponse) {
					t.Fatalf("invalid page: %v", err)
				}
				return
			}
			expected := tc.count
			if tc.continuation {
				expected++
			}
			if err != nil || g.RulesPossiblyTruncated != tc.truncated || len(g.Rules) != expected {
				t.Fatalf("pagination: err=%v, truncation=%v, rules=%d", err, g.RulesPossiblyTruncated, len(g.Rules))
			}
			if tc.truncated {
				g.Complete = true
				g.PrimaryMembers = []string{instance}
				g.Rules = nil // Isolate the truncation gate from rule shape checks.
				s := Service{cfg: Config{Region: region, Instance: instance, WriteGroup: group, ApprovedWriteBinding: true}}
				if _, err := s.writableInventory(Inventory{Instance: instance, Groups: []Group{g}}, group); !errors.Is(err, ErrScope) {
					t.Fatalf("ambiguous inventory must remain read-only: %v", err)
				}
			}
		})
	}
}
