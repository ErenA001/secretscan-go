package scanner

import "math"

// MaxEntropyBits is the theoretical maximum Shannon entropy per byte
// (log2 of the 256 possible byte values). It bounds the CLI threshold flag.
const MaxEntropyBits = 8.0

// ShannonEntropy returns the Shannon entropy of s in bits per byte:
//
//	H = -sum(p_i * log2(p_i))
//
// where p_i is the relative frequency of byte value i. An empty string and a
// string made of a single repeated byte both have entropy 0; random base64
// text approaches 6 bits and random hex approaches 4 bits.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}
