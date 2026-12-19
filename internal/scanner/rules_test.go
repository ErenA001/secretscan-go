package scanner

import (
	"strings"
	"testing"
)

func ruleByID(t *testing.T, id string) Rule {
	t.Helper()
	for _, r := range DefaultRules() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("rule %q not found", id)
	return Rule{}
}

func TestDefaultRulesMatching(t *testing.T) {
	tests := []struct {
		name   string
		ruleID string
		input  string
		want   bool
	}{
		{"aws valid", "aws-access-key-id", "AKIA" + "IOSFODNN7EXAMPLE", true},
		{"aws temporary key", "aws-access-key-id", "ASIA" + "IOSFODNN7EXAMPLE", true},
		{"aws too short", "aws-access-key-id", "AKIA" + "IOSFODNN7EXAMPL", false},
		{"aws too long", "aws-access-key-id", "AKIA" + "IOSFODNN7EXAMPLEX", false},
		{"aws lowercase", "aws-access-key-id", "akiaiosfodnn7example", false},

		{"github valid", "github-token", "ghp_" + strings.Repeat("a", 36), true},
		{"github one short", "github-token", "ghp_" + strings.Repeat("a", 35), false},
		{"github wrong prefix", "github-token", "ghx_" + strings.Repeat("a", 36), false},

		{"slack valid", "slack-token", "xoxb-" + "123456789012-abcdefABCDEF", true},
		{"slack wrong type", "slack-token", "xoxz-12345678901234", false},

		{"google valid", "google-api-key", "AIza" + strings.Repeat("A", 35), true},
		{"google too short", "google-api-key", "AIza" + "short", false},

		{"jwt valid", "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk", true},
		{"jwt too short segments", "jwt", "eyJabc.def.ghi", false},

		{"pem rsa", "private-key-header", "-----BEGIN RSA PRIVATE KEY-----", true},
		{"pem plain", "private-key-header", "-----BEGIN PRIVATE KEY-----", true},
		{"pem openssh", "private-key-header", "-----BEGIN OPENSSH PRIVATE KEY-----", true},
		{"pem public key", "private-key-header", "-----BEGIN PUBLIC KEY-----", false},
		{"pem certificate", "private-key-header", "-----BEGIN CERTIFICATE-----", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := ruleByID(t, tc.ruleID)
			if got := rule.Pattern.MatchString(tc.input); got != tc.want {
				t.Errorf("rule %s on %q: got %v, want %v", tc.ruleID, tc.input, got, tc.want)
			}
		})
	}
}

func TestDefaultRulesAreWellFormed(t *testing.T) {
	seen := make(map[string]bool)
	for _, r := range DefaultRules() {
		if r.ID == "" || r.Description == "" || r.Pattern == nil {
			t.Errorf("rule is incomplete: %+v", r)
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
	}
}
