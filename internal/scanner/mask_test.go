package scanner

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"short is fully masked", "short", "*****"},
		{"just below threshold", strings.Repeat("x", maskMinPartialLen-1), strings.Repeat("*", maskMinPartialLen-1)},
		{"exactly at threshold", "ABCDEFGHIJKLMNOP", "ABCD********MNOP"},
		{"aws example key", "AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + strings.Repeat("*", 12) + "MPLE"},
		{"multibyte runes", strings.Repeat("é", 16), "éééé" + strings.Repeat("*", 8) + "éééé"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Mask(tc.in); got != tc.want {
				t.Errorf("Mask(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMaskPreservesLength(t *testing.T) {
	in := "ghp_" + strings.Repeat("a", 36)
	if got := Mask(in); len(got) != len(in) {
		t.Errorf("len(Mask) = %d, want %d", len(got), len(in))
	}
}
