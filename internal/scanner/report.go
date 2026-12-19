package scanner

import (
	"encoding/json"
	"fmt"
	"io"
)

// jsonReport is the stable JSON schema printed by WriteJSON.
type jsonReport struct {
	FilesScanned int       `json:"files_scanned"`
	Findings     []Finding `json:"findings"`
	Warnings     []string  `json:"warnings"`
}

// WriteJSON writes res as indented JSON. Empty lists are encoded as []
// rather than null so consumers never need a nil check.
func WriteJSON(w io.Writer, res Result) error {
	rep := jsonReport{
		FilesScanned: res.FilesScanned,
		Findings:     res.Findings,
		Warnings:     res.Warnings,
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	if rep.Warnings == nil {
		rep.Warnings = []string{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("encode json report: %w", err)
	}
	return nil
}

// WriteText writes one line per finding followed by a summary line.
// Warnings are not included; the CLI sends them to stderr.
func WriteText(w io.Writer, res Result) error {
	for _, f := range res.Findings {
		line := fmt.Sprintf("%s:%d: [%s] %s", f.File, f.Line, f.RuleID, f.Match)
		if f.Entropy > 0 {
			line += fmt.Sprintf(" (entropy %.2f)", f.Entropy)
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}
	if _, err := fmt.Fprintf(w, "%d finding(s) in %d file(s) scanned\n", len(res.Findings), res.FilesScanned); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
