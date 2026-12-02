package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ucsurf/reportlint/internal/lint"
)

func sample() *Report {
	return &Report{Version: "t", Files: []string{"a.md"}, Findings: []lint.Finding{
		{File: "a.md", Line: 3, Column: 7, Rule: "permalink", Severity: "error", Message: "m1"},
		{File: "a.md", Rule: "length", Severity: "warn", Message: "m2"},
	}}
}

func TestTextFormat(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, sample()); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"a.md:3:7: error [permalink] m1\n", "a.md: warn [length] m2\n", "1 error, 1 warning in 1 file"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestTextCleanAndSuppressed(t *testing.T) {
	var b bytes.Buffer
	_ = Text(&b, &Report{Files: []string{"a.md", "b.md"}, Suppressed: 2})
	if !strings.Contains(b.String(), "no problems found in 2 files") || !strings.Contains(b.String(), "2 findings suppressed") {
		t.Fatal(b.String())
	}
}
