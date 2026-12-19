package scanner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLineIgnored(t *testing.T) {
	tests := []struct {
		line string
		want bool
	}{
		{"key = abc // secretscan:ignore", true},
		{"# secretscan:ignore", true},
		{"key = abc", false},
		{"secretscan ignore", false},
	}
	for _, tc := range tests {
		if got := LineIgnored(tc.line); got != tc.want {
			t.Errorf("LineIgnored(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestIgnoreListMatches(t *testing.T) {
	list, err := ParseIgnore(strings.NewReader("# comment\n\n  \n*.md\nbuild/\ndocs/internal/\nsecrets.txt\n"))
	if err != nil {
		t.Fatalf("ParseIgnore: %v", err)
	}
	tests := []struct {
		rel  string
		want bool
	}{
		{"README.md", true},
		{"a/b/README.md", true},
		{"build/x.txt", true},
		{"src/build/x.txt", true},
		{"build/", true},
		{"rebuild/x.txt", false},
		{"docs/internal/a.txt", true},
		{"docs/other/a.txt", false},
		{"secrets.txt", true},
		{"deep/dir/secrets.txt", true},
		{"src/main.go", false},
	}
	for _, tc := range tests {
		t.Run(tc.rel, func(t *testing.T) {
			if got := list.Matches(tc.rel); got != tc.want {
				t.Errorf("Matches(%q) = %v, want %v", tc.rel, got, tc.want)
			}
		})
	}
}

func TestIgnoreListNilMatchesNothing(t *testing.T) {
	var list *IgnoreList
	if list.Matches("anything.txt") {
		t.Error("nil list must not match anything")
	}
}

func TestParseIgnoreRejectsBadPattern(t *testing.T) {
	if _, err := ParseIgnore(strings.NewReader("[abc\n")); err == nil {
		t.Fatal("expected an error for a malformed glob pattern")
	}
}

func TestLoadIgnoreFile(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "nope")
	if _, err := LoadIgnoreFile(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v, want fs.ErrNotExist", err)
	}

	existing := filepath.Join(dir, IgnoreFileName)
	if err := os.WriteFile(existing, []byte("*.log\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	list, err := LoadIgnoreFile(existing)
	if err != nil {
		t.Fatalf("LoadIgnoreFile: %v", err)
	}
	if !list.Matches("app.log") {
		t.Error("loaded list should match app.log")
	}
}
