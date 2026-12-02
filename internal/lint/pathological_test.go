package lint

import (
	"strings"
	"testing"
	"time"

	"github.com/ucsurf/reportlint/internal/config"
)

// Crafted input must not make the linter quadratic. Each case is one very long
// line (or many fences) full of matches; the limit is generous so a slow CI
// machine does not make this flaky, while a quadratic loop would take minutes.
func TestPathologicalInputsStayFast(t *testing.T) {
	cases := map[string]string{
		"overclaim-line": strings.Repeat("verified ", 20000),
		"ip-line":        strings.Repeat("10.0.0.1 ", 20000),
		"path-line":      strings.Repeat(" /tmp/x", 20000),
		"cvss-line":      strings.Repeat("CVSS:3.1/AV:N ", 13333),
		"link-line":      strings.Repeat("https://github.com/o/r/blob/main/a#L1 ", 5000),
		"token-line":     strings.Repeat("Zk3Jq9XvP2mT7wRb4Yh8NcLs1DfG6aQe1 ", 6666),
		"unicode-line":   strings.Repeat("é /tmp/x ", 13333),
		"fences":         strings.Repeat("```\nx\n```\nverified\n", 6666),
	}
	cfg := config.Defaults()
	for name, in := range cases {
		start := time.Now()
		res := Run(Parse(in), cfg)
		Fix(in, cfg, map[string]string{"": strings.Repeat("a", 40)})
		if el := time.Since(start); el > 20*time.Second {
			t.Errorf("%s took %v", name, el)
		}
		if len(res.Findings) > 20*maxPerRule {
			t.Errorf("%s produced %d findings", name, len(res.Findings))
		}
	}
}

func TestColumnsCountCharactersNotBytes(t *testing.T) {
	d := Parse("é€ /home/alice\n")
	for _, f := range Run(d, config.Defaults()).Findings {
		if f.Rule == "leak-path" && f.Column != 4 {
			t.Fatalf("column %d, want 4", f.Column)
		}
	}
}
