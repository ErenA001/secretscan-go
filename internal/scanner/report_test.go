package scanner

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestWriteText(t *testing.T) {
	masked := "AKIA" + strings.Repeat("*", 12) + "MPLE"
	res := Result{
		FilesScanned: 2,
		Findings: []Finding{
			{File: "a.txt", Line: 3, RuleID: "aws-access-key-id", Match: masked},
			{File: "b.txt", Line: 1, RuleID: "high-entropy-string", Match: "aZ3k****", Entropy: 5},
		},
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, res); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	want := "a.txt:3: [aws-access-key-id] " + masked + "\n" +
		"b.txt:1: [high-entropy-string] aZ3k**** (entropy 5.00)\n" +
		"2 finding(s) in 2 file(s) scanned\n"
	if buf.String() != want {
		t.Errorf("output:\n%q\nwant:\n%q", buf.String(), want)
	}
}

func TestWriteTextEmptyResult(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, Result{FilesScanned: 4}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if got, want := buf.String(), "0 finding(s) in 4 file(s) scanned\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestWriteJSONEmptyListsAreNotNull(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, Result{}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded jsonReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Findings == nil || decoded.Warnings == nil {
		t.Errorf("empty lists must decode as [] not null: %s", buf.String())
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	res := Result{
		FilesScanned: 1,
		Findings:     []Finding{{File: "a.txt", Line: 7, RuleID: "jwt", Description: "JSON Web Token", Match: "eyJh****"}},
		Warnings:     []string{"x: skipped"},
	}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, res); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded jsonReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.FilesScanned != 1 || len(decoded.Findings) != 1 || decoded.Findings[0] != res.Findings[0] {
		t.Errorf("round trip mismatch: %+v", decoded)
	}
	if len(decoded.Warnings) != 1 || decoded.Warnings[0] != "x: skipped" {
		t.Errorf("warnings mismatch: %+v", decoded.Warnings)
	}
}
