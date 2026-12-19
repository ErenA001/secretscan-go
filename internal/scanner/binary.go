package scanner

import "bytes"

// sniffLen is how many leading bytes are inspected to classify a file as
// binary. Git uses the same 8000-byte heuristic.
const sniffLen = 8000

// LooksBinary reports whether sample appears to come from a binary file.
// A NUL byte is the classic indicator: it essentially never occurs in text.
func LooksBinary(sample []byte) bool {
	return bytes.IndexByte(sample, 0) >= 0
}
