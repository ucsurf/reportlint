// Package output renders findings as text, JSON or SARIF.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
	"github.com/ucsurf/reportlint/internal/lint"
)

// Report is everything one run produced.
type Report struct {
	Version    string
	Files      []string
	Findings   []lint.Finding
	Suppressed int
}

// Counts returns the number of errors and warnings.
func (r *Report) Counts() (errs, warns int) {
	for _, f := range r.Findings {
		if f.Severity == config.Error {
			errs++
		} else {
			warns++
		}
	}
	return
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Text writes the human format: file:line:col: severity [rule] message.
func Text(w io.Writer, r *Report) error {
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc += fmt.Sprintf(":%d", f.Line)
			if f.Column > 0 {
				loc += fmt.Sprintf(":%d", f.Column)
			}
		}
		if _, err := fmt.Fprintf(w, "%s: %s [%s] %s\n", loc, f.Severity, f.Rule, f.Message); err != nil {
			return err
		}
	}
	e, wn := r.Counts()
	var err error
	if e+wn == 0 {
		_, err = fmt.Fprintf(w, "reportlint: no problems found in %s\n", plural(len(r.Files), "file", "files"))
	} else {
		if len(r.Findings) > 0 {
			_, _ = fmt.Fprintln(w)
		}
		_, err = fmt.Fprintf(w, "reportlint: %s, %s in %s\n", plural(e, "error", "errors"), plural(wn, "warning", "warnings"), plural(len(r.Files), "file", "files"))
	}
	if err == nil && r.Suppressed > 0 {
		_, err = fmt.Fprintf(w, "reportlint: %s suppressed by reportlint-ignore comments\n", plural(r.Suppressed, "finding", "findings"))
	}
	return err
}

type jsonReport struct {
	Tool     string         `json:"tool"`
	Version  string         `json:"version"`
	Files    []string       `json:"files"`
	Findings []lint.Finding `json:"findings"`
	Summary  struct {
		Errors     int `json:"errors"`
		Warnings   int `json:"warnings"`
		Suppressed int `json:"suppressed"`
	} `json:"summary"`
}

// JSON writes the machine format.
func JSON(w io.Writer, r *Report) error {
	out := jsonReport{Tool: "reportlint", Version: r.Version, Files: r.Files, Findings: r.Findings}
	if out.Files == nil {
		out.Files = []string{}
	}
	if out.Findings == nil {
		out.Findings = []lint.Finding{}
	}
	out.Summary.Errors, out.Summary.Warnings = r.Counts()
	out.Summary.Suppressed = r.Suppressed
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type sarifMessage struct {
	Text string `json:"text"`
}
type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}
type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region sarifRegion `json:"region"`
	} `json:"physicalLocation"`
}
type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}
type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	DefaultConfig    struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

// SARIF writes SARIF 2.1.0 for GitHub code scanning. Whole-file findings are
// reported on line 1, because code scanning needs a region.
func SARIF(w io.Writer, r *Report, cfg *config.Config) error {
	var rules []sarifRule
	for _, e := range cfg.Entries() {
		sr := sarifRule{ID: e.ID, ShortDescription: sarifMessage{e.Desc}}
		sr.DefaultConfig.Level = level(e.Base.Severity)
		rules = append(rules, sr)
	}
	results := []sarifResult{}
	for _, f := range r.Findings {
		res := sarifResult{RuleID: f.Rule, Level: level(f.Severity), Message: sarifMessage{f.Message}}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = uri(f.File)
		loc.PhysicalLocation.Region = sarifRegion{StartLine: max(f.Line, 1), StartColumn: f.Column}
		res.Locations = []sarifLocation{loc}
		results = append(results, res)
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "reportlint",
				"version":        r.Version,
				"informationUri": "https://github.com/ucsurf/reportlint",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func level(sev string) string {
	if sev == config.Error {
		return "error"
	}
	return "warning"
}

func uri(p string) string {
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	return p
}
