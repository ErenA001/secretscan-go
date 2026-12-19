package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Fake secrets are assembled at runtime so that this source file does not
// trigger other secret scanners.
const (
	fakeAWSKey       = "AKIA" + "IOSFODNN7EXAMPLE"
	highEntropyToken = "aZ3kP9xQ2mW7vB5nL8cR4tY6uH1jD0fG" // 32 distinct symbols: 5 bits
	hexToken         = "0123456789abcdef0123456789abcdef" // 4 bits, hex alphabet
)

var fakeGitHubToken = "ghp_" + strings.Repeat("a", 36)

func ruleIDs(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func lineNumbers(findings []Finding) []int {
	lines := make([]int, 0, len(findings))
	for _, f := range findings {
		lines = append(lines, f.Line)
	}
	return lines
}

func TestScanReaderDetection(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"aws key", "id = " + fakeAWSKey, []string{"aws-access-key-id"}},
		{"github token", "token: " + fakeGitHubToken, []string{"github-token"}},
		{"clean code", "just a normal line of code: x := 42", nil},
		{"high entropy token", `secret := "` + highEntropyToken + `"`, []string{"high-entropy-string"}},
		{"hex token uses lower threshold", "hash = " + hexToken, []string{"high-entropy-string"}},
		{"long but repetitive", strings.Repeat("a1", 20), nil},
		{"long without digits", strings.Repeat("a", 32), nil},
		{"inline ignore marker", fakeAWSKey + " // secretscan:ignore", nil},
		{"two keys on one line", fakeAWSKey + " " + fakeAWSKey, []string{"aws-access-key-id", "aws-access-key-id"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ScanReader("f.txt", strings.NewReader(tc.input), DefaultOptions())
			if err != nil {
				t.Fatalf("ScanReader: %v", err)
			}
			if ids := ruleIDs(got); !slices.Equal(ids, tc.want) {
				t.Errorf("rules = %v, want %v", ids, tc.want)
			}
		})
	}
}

func TestScanReaderReportsLineNumbersAndFile(t *testing.T) {
	input := "first\nsecond\nkey = " + fakeAWSKey + "\nlast\n"
	got, err := ScanReader("dir/app.env", strings.NewReader(input), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if got[0].Line != 3 || got[0].File != "dir/app.env" {
		t.Errorf("location = %s:%d, want dir/app.env:3", got[0].File, got[0].Line)
	}
}

func TestScanReaderHandlesCRLF(t *testing.T) {
	input := "key = " + fakeAWSKey + "\r\nnext line\r\n"
	got, err := ScanReader("f.txt", strings.NewReader(input), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
}

func TestScanReaderNeverLeaksRawSecret(t *testing.T) {
	lines := []string{
		"id = " + fakeAWSKey,
		"tok = " + fakeGitHubToken,
		`s = "` + highEntropyToken + `"`,
	}
	got, err := ScanReader("f.txt", strings.NewReader(strings.Join(lines, "\n")), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3", len(got))
	}
	dump := fmt.Sprintf("%+v", got)
	for _, raw := range []string{"IOSFODNN7EXA", strings.Repeat("a", 20), "P9xQ2mW7vB5nL8cR4tY6"} {
		if strings.Contains(dump, raw) {
			t.Errorf("findings leak raw secret fragment %q: %s", raw, dump)
		}
	}
}

func TestScanReaderEntropyCanBeDisabled(t *testing.T) {
	opts := DefaultOptions()
	opts.EntropyEnabled = false
	got, err := ScanReader("f.txt", strings.NewReader(`s = "`+highEntropyToken+`"`), opts)
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("entropy disabled but got findings: %+v", got)
	}
}

func TestScanReaderEntropyThresholdIsConfigurable(t *testing.T) {
	opts := DefaultOptions()
	opts.EntropyThreshold = 5.5 // above the token's 5.0 bits
	got, err := ScanReader("f.txt", strings.NewReader(`s = "`+highEntropyToken+`"`), opts)
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("threshold 5.5 should suppress the finding, got %+v", got)
	}

	opts.EntropyThreshold = 4.5
	got, err = ScanReader("f.txt", strings.NewReader(`s = "`+highEntropyToken+`"`), opts)
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 1 || got[0].Entropy < 4.9 {
		t.Errorf("expected one finding with entropy about 5, got %+v", got)
	}
}

// Regression test: a line longer than the read buffer used to abort the scan
// of the whole file (bufio.ErrTooLong), hiding every later secret.
func TestScanReaderVeryLongLineDoesNotHideLaterSecrets(t *testing.T) {
	filler := strings.Repeat("x ", 3*readBufBytes) // several chunks, no tokens
	input := filler + fakeAWSKey + "\nnext = " + fakeAWSKey + "\n"

	got, err := ScanReader("bundle.min.js", strings.NewReader(input), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if lines := lineNumbers(got); !slices.Equal(lines, []int{1, 2}) {
		t.Errorf("finding lines = %v, want [1 2]", lines)
	}
}

func TestScanReaderSecretStraddlingChunkBoundary(t *testing.T) {
	// The key starts 8 bytes before the end of the first chunk, so the first
	// chunk only sees "AKIAIOSF" and the second chunk must see it whole.
	input := strings.Repeat(" ", readBufBytes-8) + fakeAWSKey + "\n"

	got, err := ScanReader("f.txt", strings.NewReader(input), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if ids := ruleIDs(got); !slices.Equal(ids, []string{"aws-access-key-id"}) {
		t.Errorf("rules = %v, want exactly one aws-access-key-id", ids)
	}
}

func TestScanReaderSecretInOverlapIsNotReportedTwice(t *testing.T) {
	// The key lies fully inside the first chunk and also inside the overlap
	// that is carried into the second chunk. It must be reported only once.
	const trailing = 80
	input := strings.Repeat(" ", readBufBytes-len(fakeAWSKey)-trailing) +
		fakeAWSKey + strings.Repeat(" ", trailing+1000) + "\n"

	got, err := ScanReader("f.txt", strings.NewReader(input), DefaultOptions())
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("got %d findings, want 1: %+v", len(got), got)
	}
}
