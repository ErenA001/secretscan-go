package scanner

import (
	"math"
	"strings"
	"testing"
)

const entropyEpsilon = 1e-9

func TestShannonEntropy(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want float64
	}{
		{"empty string", "", 0},
		{"single repeated symbol", "aaaaaaaa", 0},
		{"two symbols evenly", "abab", 1},
		{"four symbols evenly", "abcd", 2},
		{"sixteen symbols evenly", "0123456789abcdef", 4},
		{"skewed distribution", "aaab", 0.8112781244591328},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ShannonEntropy(tc.in)
			if math.Abs(got-tc.want) > entropyEpsilon {
				t.Errorf("ShannonEntropy(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestShannonEntropyRandomBeatsRepetitiveText(t *testing.T) {
	random := ShannonEntropy("aZ3kP9xQ2mW7vB5nL8cR4tY6uH1jD0fG")
	plain := ShannonEntropy("passwordpasswordpasswordpassword")
	if random <= plain {
		t.Errorf("random entropy %v should exceed plain-text entropy %v", random, plain)
	}
}

func BenchmarkShannonEntropy(b *testing.B) {
	s := strings.Repeat("aZ3kP9xQ2mW7vB5nL8cR4tY6uH1jD0fG", 4)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ShannonEntropy(s)
	}
}
