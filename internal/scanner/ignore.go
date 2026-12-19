package scanner

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

const (
	// IgnoreFileName is the default name of the ignore file.
	IgnoreFileName = ".secretscanignore"
	// ignoreMarker suppresses every finding on the line that contains it.
	ignoreMarker = "secretscan:ignore"
	// ignoreCommentPrefix starts a comment line in the ignore file.
	ignoreCommentPrefix = "#"
	// dirPatternSuffix marks a pattern as a directory pattern.
	dirPatternSuffix = "/"
)

// LineIgnored reports whether the line carries the inline suppression marker
// (for example `// secretscan:ignore`).
func LineIgnored(line string) bool {
	return strings.Contains(line, ignoreMarker)
}

// IgnoreList holds path patterns loaded from a .secretscanignore file.
//
// Supported syntax, one pattern per line:
//
//	# comment
//	*.md             glob matched against the full relative path or the base name
//	secrets.txt      exact file name anywhere in the tree
//	build/           directory (at any depth) and everything below it
//	docs/internal/   nested directory path
type IgnoreList struct {
	patterns []string
}

// ParseIgnore reads patterns from r. Malformed glob patterns are rejected so
// that a typo does not silently disable protection.
func ParseIgnore(r io.Reader) (*IgnoreList, error) {
	list := &IgnoreList{}
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, ignoreCommentPrefix) {
			continue
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("ignore file line %d: invalid pattern %q: %w", lineNo, p, err)
		}
		list.patterns = append(list.patterns, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read ignore file: %w", err)
	}
	return list, nil
}

// LoadIgnoreFile parses the ignore file at p. The returned error wraps the
// underlying os error, so callers can use errors.Is(err, fs.ErrNotExist).
func LoadIgnoreFile(p string) (*IgnoreList, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("open ignore file: %w", err)
	}
	defer f.Close()
	return ParseIgnore(f)
}

// Matches reports whether rel (a slash-separated path relative to the scan
// root) is excluded. Directories should be passed with a trailing slash.
// A nil list matches nothing.
func (l *IgnoreList) Matches(rel string) bool {
	if l == nil {
		return false
	}
	for _, p := range l.patterns {
		if strings.HasSuffix(p, dirPatternSuffix) {
			dir := strings.TrimSuffix(p, dirPatternSuffix)
			if strings.HasPrefix(rel, dir+"/") || strings.Contains(rel, "/"+dir+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
		if ok, _ := path.Match(p, path.Base(rel)); ok {
			return true
		}
	}
	return false
}
