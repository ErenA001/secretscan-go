package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func scanDir(t *testing.T, cfg Config) Result {
	t.Helper()
	cfg.Options = DefaultOptions()
	res, err := Scan(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

func TestScanTestdataLeaky(t *testing.T) {
	res := scanDir(t, Config{Root: "testdata/leaky"})

	type loc struct {
		file string
		line int
		rule string
	}
	var got []loc
	for _, f := range res.Findings {
		got = append(got, loc{f.File, f.Line, f.RuleID})
	}
	want := []loc{
		{"config.env", 2, "aws-access-key-id"},
		{"config.env", 3, "github-token"},
		{"key.pem", 1, "private-key-header"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings = %+v, want %+v", got, want)
	}
	if res.FilesScanned != 3 {
		t.Errorf("FilesScanned = %d, want 3", res.FilesScanned)
	}
}

func TestScanTestdataClean(t *testing.T) {
	res := scanDir(t, Config{Root: "testdata/clean"})
	if len(res.Findings) != 0 {
		t.Errorf("clean testdata produced findings: %+v", res.Findings)
	}
	if res.FilesScanned != 1 {
		t.Errorf("FilesScanned = %d, want 1", res.FilesScanned)
	}
}

func TestScanSkipsBinaryAndSpecialDirs(t *testing.T) {
	dir := t.TempDir()
	leak := "key = " + fakeAWSKey + "\n"
	writeFile(t, dir, ".git/config", leak)
	writeFile(t, dir, "node_modules/lib/index.js", leak)
	writeFile(t, dir, "vendor/dep/dep.go", leak)
	writeFile(t, dir, "go.sum", leak)
	writeFile(t, dir, "image.bin", "\x00\x01\x02"+leak)
	writeFile(t, dir, "src/ok.go", "package src\n")

	res := scanDir(t, Config{Root: dir})
	if len(res.Findings) != 0 {
		t.Errorf("expected nothing, got %+v", res.Findings)
	}
	if res.FilesScanned != 1 {
		t.Errorf("FilesScanned = %d, want 1 (only src/ok.go)", res.FilesScanned)
	}
}

func TestScanExplicitVendorRootIsNotSkipped(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "vendor")
	writeFile(t, root, "a.txt", "key = "+fakeAWSKey+"\n")

	res := scanDir(t, Config{Root: root})
	if len(res.Findings) != 1 {
		t.Errorf("explicit root named vendor should be scanned, got %+v", res.Findings)
	}
}

func TestScanHonoursIgnoreList(t *testing.T) {
	dir := t.TempDir()
	leak := "key = " + fakeAWSKey + "\n"
	writeFile(t, dir, "notes.md", leak)
	writeFile(t, dir, "build/out.txt", leak)
	writeFile(t, dir, "keep.txt", leak)

	list, err := ParseIgnore(strings.NewReader("*.md\nbuild/\n"))
	if err != nil {
		t.Fatalf("ParseIgnore: %v", err)
	}
	res := scanDir(t, Config{Root: dir, Ignore: list})
	if len(res.Findings) != 1 || res.Findings[0].File != "keep.txt" {
		t.Errorf("findings = %+v, want only keep.txt", res.Findings)
	}
}

func TestScanSingleFileRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "one.txt", "key = "+fakeAWSKey+"\n")

	res := scanDir(t, Config{Root: filepath.Join(dir, "one.txt")})
	if len(res.Findings) != 1 || res.Findings[0].File != "one.txt" {
		t.Errorf("findings = %+v, want one finding in one.txt", res.Findings)
	}
}

func TestScanIsDeterministicAcrossRuns(t *testing.T) {
	dir := t.TempDir()
	const fileCount = 30
	for i := 0; i < fileCount; i++ {
		writeFile(t, dir, fmt.Sprintf("d%d/f%02d.txt", i%3, i), "\n\nkey = "+fakeAWSKey+"\n")
	}

	first := scanDir(t, Config{Root: dir, Workers: 8})
	second := scanDir(t, Config{Root: dir, Workers: 3})
	if len(first.Findings) != fileCount {
		t.Fatalf("got %d findings, want %d", len(first.Findings), fileCount)
	}
	if !reflect.DeepEqual(first.Findings, second.Findings) {
		t.Error("findings differ between runs with different worker counts")
	}
	for i := 1; i < len(first.Findings); i++ {
		if first.Findings[i-1].File > first.Findings[i].File {
			t.Fatalf("findings are not sorted by file at index %d", i)
		}
	}
}

func TestScanWarnsAboutOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "big.txt", strings.Repeat("x", 200))

	res := scanDir(t, Config{Root: dir, MaxFileSize: 100})
	if res.FilesScanned != 0 || len(res.Warnings) != 1 {
		t.Errorf("scanned=%d warnings=%v, want 0 scanned and one warning", res.FilesScanned, res.Warnings)
	}
}

func TestScanMissingRoot(t *testing.T) {
	_, err := Scan(context.Background(), Config{
		Root:    filepath.Join(t.TempDir(), "missing"),
		Options: DefaultOptions(),
	})
	if err == nil {
		t.Fatal("expected an error for a missing root")
	}
}

func TestScanCanceledContext(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "hello\n")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scan(ctx, Config{Root: dir, Options: DefaultOptions()})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}
