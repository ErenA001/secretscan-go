package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fake key is assembled at runtime so this file itself does not look
// like a leak to other scanners.
const fakeAWSKey = "AKIA" + "IOSFODNN7EXAMPLE"

const highEntropyToken = "aZ3kP9xQ2mW7vB5nL8cR4tY6uH1jD0fG"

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

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunFindingsExitCodeAndMasking(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config.env", "AWS_ACCESS_KEY_ID="+fakeAWSKey+"\n")

	code, out, _ := runCLI(dir)
	if code != exitFindings {
		t.Fatalf("exit code = %d, want %d", code, exitFindings)
	}
	if !strings.Contains(out, "aws-access-key-id") {
		t.Errorf("output missing rule id: %q", out)
	}
	if strings.Contains(out, "IOSFODNN7EXA") {
		t.Errorf("output leaks the raw secret: %q", out)
	}
}

func TestRunCleanDirectoryExitsZero(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n\nfunc main() {}\n")

	code, out, _ := runCLI(dir)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d (out=%q)", code, exitOK, out)
	}
}

func TestRunJSONOutput(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "key = "+fakeAWSKey+"\n")

	code, out, _ := runCLI("-format", "json", dir)
	if code != exitFindings {
		t.Fatalf("exit code = %d, want %d", code, exitFindings)
	}
	var rep struct {
		FilesScanned int `json:"files_scanned"`
		Findings     []struct {
			File  string `json:"file"`
			Line  int    `json:"line"`
			Rule  string `json:"rule"`
			Match string `json:"match"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != "aws-access-key-id" {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
	if rep.Findings[0].File != "a.txt" || rep.Findings[0].Line != 1 {
		t.Errorf("unexpected location: %+v", rep.Findings[0])
	}
	if strings.Contains(rep.Findings[0].Match, "IOSFODNN7EXA") {
		t.Errorf("JSON leaks the raw secret: %q", rep.Findings[0].Match)
	}
}

func TestRunUsageErrors(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name string
		args []string
	}{
		{"unknown format", []string{"-format", "xml", dir}},
		{"missing path", []string{filepath.Join(dir, "does-not-exist")}},
		{"zero threshold", []string{"-entropy-threshold", "0", dir}},
		{"threshold too high", []string{"-entropy-threshold", "9", dir}},
		{"unknown flag", []string{"-nope", dir}},
		{"too many paths", []string{dir, dir}},
		{"missing explicit ignore file", []string{"-ignore-file", filepath.Join(dir, "nope"), dir}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if code, _, _ := runCLI(tc.args...); code != exitError {
				t.Errorf("exit code = %d, want %d", code, exitError)
			}
		})
	}
}

func TestRunHelpExitsZero(t *testing.T) {
	code, _, errOut := runCLI("-h")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if !strings.Contains(errOut, "Usage") {
		t.Errorf("usage text missing: %q", errOut)
	}
}

func TestRunDefaultIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config.env", "KEY="+fakeAWSKey+"\n")
	writeFile(t, dir, ".secretscanignore", "# fixtures\nconfig.env\n")

	if code, out, _ := runCLI(dir); code != exitOK {
		t.Fatalf("exit code = %d, want %d (out=%q)", code, exitOK, out)
	}
}

func TestRunNoEntropyFlag(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.conf", "secret = \""+highEntropyToken+"\"\n")

	if code, _, _ := runCLI(dir); code != exitFindings {
		t.Errorf("with entropy: exit code = %d, want %d", code, exitFindings)
	}
	if code, _, _ := runCLI("-no-entropy", dir); code != exitOK {
		t.Errorf("without entropy: exit code = %d, want %d", code, exitOK)
	}
}
