package lint

import (
	"fmt"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
)

func normHeading(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("*", "", "_", "", "`", "", ":", "").Replace(s)
	return strings.TrimSpace(s)
}

func checkSections(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.RequiredSections
	var out []Finding
	for _, sec := range cfg.Sections {
		found, filled := false, false
		firstLine := 0
		for _, h := range d.Headings {
			if h.Level == 7 && !cfg.AcceptBoldLabel {
				continue
			}
			t := normHeading(h.Text)
			match := false
			for _, w := range sec.Headings {
				if w != "" && strings.Contains(t, strings.ToLower(w)) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
			if !found {
				firstLine = h.Line + 1
			}
			found = true
			if h.Inline != "" {
				filled = true
			}
			for i := h.Line + 1; i <= h.EndLine && i < len(d.Lines); i++ {
				if strings.TrimSpace(d.Lines[i]) != "" {
					filled = true
					break
				}
			}
		}
		switch {
		case !found:
			out = append(out, Finding{Message: fmt.Sprintf("missing the %q section (accepted heading words: %s)", sec.Name, strings.Join(sec.Headings, ", "))})
		case cfg.RequireContent && !filled:
			out = append(out, Finding{Line: firstLine, Column: 1, Message: fmt.Sprintf("the %q section is empty", sec.Name)})
		}
	}
	return out
}
