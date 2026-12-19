package scanner

import "strings"

const (
	// maskSymbol replaces hidden characters.
	maskSymbol = "*"
	// maskVisibleEdge is how many characters stay visible at each end.
	maskVisibleEdge = 4
	// maskMinPartialLen is the minimum length for partial reveal. Shorter
	// values are fully masked because revealing 8 characters of a 10
	// character secret would give away most of it.
	maskMinPartialLen = 16
)

// Mask hides the middle of a secret so that the tool's own output cannot
// become a leak. Values shorter than maskMinPartialLen are fully masked;
// longer ones keep maskVisibleEdge characters at each end, which is enough
// for a human to recognise which credential it was.
func Mask(s string) string {
	runes := []rune(s)
	if len(runes) < maskMinPartialLen {
		return strings.Repeat(maskSymbol, len(runes))
	}
	hidden := len(runes) - 2*maskVisibleEdge
	var b strings.Builder
	b.WriteString(string(runes[:maskVisibleEdge]))
	b.WriteString(strings.Repeat(maskSymbol, hidden))
	b.WriteString(string(runes[len(runes)-maskVisibleEdge:]))
	return b.String()
}
