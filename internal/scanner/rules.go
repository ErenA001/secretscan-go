package scanner

import "regexp"

// Rule describes one pattern-based detector.
type Rule struct {
	// ID is a stable, machine-readable identifier (used in JSON output).
	ID string
	// Description is a short human-readable explanation.
	Description string
	// Pattern is the compiled expression that matches the secret itself.
	Pattern *regexp.Regexp
}

// DefaultRules returns the built-in detectors. Patterns are anchored on
// distinctive prefixes and fixed lengths to keep false positives low.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:          "aws-access-key-id",
			Description: "AWS Access Key ID",
			Pattern:     regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		},
		{
			ID:          "github-token",
			Description: "GitHub personal access / OAuth / app token",
			Pattern:     regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`),
		},
		{
			ID:          "slack-token",
			Description: "Slack API token",
			Pattern:     regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,72}`),
		},
		{
			ID:          "google-api-key",
			Description: "Google API key",
			Pattern:     regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`),
		},
		{
			ID:          "jwt",
			Description: "JSON Web Token",
			Pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
		},
		{
			ID:          "private-key-header",
			Description: "PEM private key header",
			Pattern:     regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`),
		},
	}
}
