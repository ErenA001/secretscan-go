package scanner

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"regexp"
)

const (
	// DefaultEntropyThreshold is the default minimum entropy (bits per
	// character) for the entropy stage. Random base64 of 32+ characters is
	// usually above 5; English words and identifiers are usually below 4.
	DefaultEntropyThreshold = 4.5

	// entropyMinTokenLen mirrors the {20,} quantifier in tokenPattern.
	entropyMinTokenLen = 20
	// hexMinTokenLen is the minimum length for a token to be treated as hex.
	hexMinTokenLen = 32
	// hexThresholdDelta lowers the threshold for hex strings: their alphabet
	// has only 16 symbols, so their entropy is capped at 4 bits.
	hexThresholdDelta = 1.5
	// entropyScale rounds reported entropy to two decimals.
	entropyScale = 100.0

	// initialBufBytes is the initial line buffer size.
	initialBufBytes = 64 * 1024
	// maxLineBytes bounds one line; minified bundles can be huge.
	maxLineBytes = 1 << 20

	entropyRuleID      = "high-entropy-string"
	entropyDescription = "High-entropy string (possible secret)"
)

// tokenPattern finds entropy candidates: runs of base64/base64url/hex
// characters. The {20,} must stay in sync with entropyMinTokenLen.
var tokenPattern = regexp.MustCompile(`[A-Za-z0-9+/_-]{20,}`)

// Finding is one detected secret. It never contains the raw secret: Match is
// always masked at creation time.
type Finding struct {
	File        string  `json:"file"`
	Line        int     `json:"line"`
	RuleID      string  `json:"rule"`
	Description string  `json:"description"`
	Match       string  `json:"match"`
	Entropy     float64 `json:"entropy,omitempty"`
}

// Options controls what a scan looks for.
type Options struct {
	// Rules are the regex detectors (first stage).
	Rules []Rule
	// EntropyEnabled turns the entropy stage (second stage) on or off.
	EntropyEnabled bool
	// EntropyThreshold is the minimum entropy in bits per character.
	EntropyThreshold float64
}

// DefaultOptions returns the built-in rules with the entropy stage enabled.
func DefaultOptions() Options {
	return Options{
		Rules:            DefaultRules(),
		EntropyEnabled:   true,
		EntropyThreshold: DefaultEntropyThreshold,
	}
}

// span is a half-open byte range [start, end) inside a line.
type span struct {
	start, end int
}

// ScanReader scans r line by line and labels findings with name. Findings
// found before an error (for example a line longer than maxLineBytes) are
// still returned together with the error.
func ScanReader(name string, r io.Reader, opts Options) ([]Finding, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, initialBufBytes), maxLineBytes)

	var out []Finding
	lineNo := 0
	for sc.Scan() {
		lineNo++
		out = append(out, scanLine(name, lineNo, sc.Text(), opts)...)
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("scan %s: line %d: %w", name, lineNo+1, err)
	}
	return out, nil
}

// scanLine runs both detection stages on one line.
func scanLine(file string, lineNo int, line string, opts Options) []Finding {
	if LineIgnored(line) {
		return nil
	}
	var out []Finding
	var spans []span
	for _, rule := range opts.Rules {
		for _, loc := range rule.Pattern.FindAllStringIndex(line, -1) {
			spans = append(spans, span{start: loc[0], end: loc[1]})
			out = append(out, Finding{
				File:        file,
				Line:        lineNo,
				RuleID:      rule.ID,
				Description: rule.Description,
				Match:       Mask(line[loc[0]:loc[1]]),
			})
		}
	}
	if opts.EntropyEnabled {
		out = append(out, entropyFindings(file, lineNo, line, spans, opts.EntropyThreshold)...)
	}
	return out
}

// entropyFindings is the second stage: it flags random-looking tokens that
// no rule already explained (covered spans are skipped to avoid duplicates).
func entropyFindings(file string, lineNo int, line string, covered []span, threshold float64) []Finding {
	var out []Finding
	for _, loc := range tokenPattern.FindAllStringIndex(line, -1) {
		if overlaps(covered, loc[0], loc[1]) {
			continue
		}
		token := line[loc[0]:loc[1]]
		if len(token) < entropyMinTokenLen || !containsDigit(token) {
			continue
		}
		h := ShannonEntropy(token)
		if h < thresholdFor(token, threshold) {
			continue
		}
		out = append(out, Finding{
			File:        file,
			Line:        lineNo,
			RuleID:      entropyRuleID,
			Description: entropyDescription,
			Match:       Mask(token),
			Entropy:     math.Round(h*entropyScale) / entropyScale,
		})
	}
	return out
}

// thresholdFor returns the effective threshold for token: long hex strings
// get a lower one because their alphabet is smaller.
func thresholdFor(token string, base float64) float64 {
	if len(token) >= hexMinTokenLen && isHex(token) {
		return base - hexThresholdDelta
	}
	return base
}

func overlaps(spans []span, start, end int) bool {
	for _, s := range spans {
		if start < s.end && s.start < end {
			return true
		}
	}
	return false
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}
