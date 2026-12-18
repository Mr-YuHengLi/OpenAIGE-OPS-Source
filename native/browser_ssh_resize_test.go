package main

import (
	"strings"
	"testing"
)

func TestBrowserSSHResizeUsesExistingClientShape(t *testing.T) {
	for _, tt := range []struct {
		json string
		want browserSSHResize
	}{
		{`{"cols":80,"rows":24}`, browserSSHResize{80, 24}},
		{`{"Rows":5,"Cols":20}`, browserSSHResize{20, 5}},
		{" \n{ \"cols\":400, \"rows\":150 }\t\r\n", browserSSHResize{400, 150}},
	} {
		got, ok := decodeBrowserSSHResize([]byte(tt.json))
		if !ok || got != tt.want {
			t.Fatalf("resize was not decoded: %#v, %t", got, ok)
		}
	}
}

func TestBrowserSSHResizeRequiresStrictObject(t *testing.T) {
	okObject := `{"cols":80,"rows":24}`
	for _, input := range []string{
		`{"cols":80,"rows":24,"note":"sample"}`,
		okObject + ` {}`,
		`{"cols":"80","rows":24}`,
		`{"cols":80.5,"rows":24}`,
		`{"cols":80}`,
		`{"cols":80,"rows":151}`,
		`null`,
		okObject + strings.Repeat(" ", 100),
	} {
		if _, ok := decodeBrowserSSHResize([]byte(input)); ok {
			t.Fatalf("invalid resize was accepted: %q", input)
		}
	}
}
