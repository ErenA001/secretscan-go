package scanner

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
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

	// readBufBytes is the size of one read chunk. Lines longer than this
	// (minified bundles are often a single huge line) are scanned in chunks
	// instead of being rejected, so a long line can never hide the rest of a
	// file from the scanner.
	readBufBytes = 64 * 1024
	// chunkOverlapBytes is how many trailing bytes of a chunk are prepended to
	// the next chunk of the same line, so a secret that straddles a chunk
	// boundary is still seen whole. It must exceed the longest fixed-length
	// secret any rule matches (GitHub tokens are at most 259 bytes).
	chunkOverlapBytes = 512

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

// ScanReader scans r line by line and labels findings with name. Lines longer
// than readBufBytes are processed in overlapping chunks that all report the
// same line number. Findings found before a read error are still returned
// together with the error.
//
// Limitation: the inline ignore marker applies to the chunk it appears in
// (plus its overlap), not to earlier chunks of the same very long line.
func ScanReader(name string, r io.Reader, opts Options) ([]Finding, error) {
	br := bufio.NewReaderSize(r, readBufBytes)

	var (
		out    []Finding
		lineNo int
		carry  string // tail of the previous chunk of the current long line
		inLine bool   // true while we are in the middle of a long line
	)
	for {
		// ReadSlice returns ErrBufferFull with a full buffer when the line is
		// longer than the buffer; the returned bytes are only valid until the
		// next read, so they are copied by the string conversion below.
		chunk, err := br.ReadSlice('\n')
		more := errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !more && !errors.Is(err, io.EOF) {
			return out, fmt.Errorf("scan %s: after line %d: %w", name, lineNo, err)
		}
		if len(chunk) == 0 {
			break // clean EOF
		}
		if !inLine {
			lineNo++
		}

		text := string(chunk)
		if !more {
			text = strings.TrimSuffix(text, "\n")
			text = strings.TrimSuffix(text, "\r")
		}
		line := carry + text
		out = append(out, scanLine(name, lineNo, line, len(carry), opts)...)

		if more {
			inLine = true
			carry = tail(line, chunkOverlapBytes)
			continue
		}
		inLine = false
		carry = ""
		if err != nil {
			break // EOF after a final line without trailing newline
		}
	}
	return out, nil
}

// tail returns the last n bytes of s (or all of s when it is shorter).
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// scanLine runs both detection stages on one line. Matches that end at or
// before byte offset skip were already examined in the previous chunk (they
// lie entirely inside the overlap) and are not reported again. Use skip 0 for
// a normal, complete line.
func scanLine(file string, lineNo int, line string, skip int, opts Options) []Finding {
	if LineIgnored(line) {
		return nil
	}
	var out []Finding
	var spans []span
	for _, rule := range opts.Rules {
		for _, loc := range rule.Pattern.FindAllStringIndex(line, -1) {
			// Always record the span so the entropy stage does not
			// re-report text that a rule explains.
			spans = append(spans, span{start: loc[0], end: loc[1]})
			if loc[1] <= skip {
				continue
			}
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
		out = append(out, entropyFindings(file, lineNo, line, spans, skip, opts.EntropyThreshold)...)
	}
	return out
}

// entropyFindings is the second stage: it flags random-looking tokens that
// no rule already explained (covered spans are skipped to avoid duplicates).
func entropyFindings(file string, lineNo int, line string, covered []span, skip int, threshold float64) []Finding {
	var out []Finding
	for _, loc := range tokenPattern.FindAllStringIndex(line, -1) {
		if loc[1] <= skip || overlaps(covered, loc[0], loc[1]) {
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
