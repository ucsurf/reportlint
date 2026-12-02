package lint

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ucsurf/reportlint/internal/config"
)

// signatureRegexp builds the matcher for the literal signature text. Parts
// separated by " / " may be joined by that slash or by one line break.
func signatureRegexp(text string, atEnd bool) *regexp.Regexp {
	parts := strings.Split(strings.TrimSpace(text), " / ")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(strings.TrimSpace(p))
	}
	re := `(?:\A|\n)[ \t]*` + strings.Join(parts, `(?: / |[ \t]*\r?\n[ \t]*)`)
	if atEnd {
		re += `\s*\z`
	}
	return regexp.MustCompile(re)
}

func checkSignature(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.Signature
	var re *regexp.Regexp
	switch {
	case cfg.Regex != "":
		re = regexp.MustCompile(cfg.Regex)
	case strings.TrimSpace(cfg.Text) != "":
		re = signatureRegexp(cfg.Text, cfg.AtEnd)
	default:
		return nil
	}
	if re.MatchString(d.Text) {
		return nil
	}
	where := ""
	if cfg.Regex == "" && cfg.AtEnd {
		where = " at the end of the report"
	}
	return []Finding{{Message: "expected signature not found" + where + "; it must match rules.signature exactly (text or regex)"}}
}

func checkSupportLink(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.SupportLink
	switch cfg.Mode {
	case "forbid":
		res := compileAll(cfg.Patterns)
		var out []Finding
		for i, line := range d.Lines {
			for _, re := range res {
				if loc := re.FindStringIndex(line); loc != nil {
					out = append(out, Finding{Line: i + 1, Column: d.col(i, loc[0]),
						Message: "support link in a report; the Buy Me a Coffee line belongs only in our own tool READMEs, never in reports to other projects"})
					break
				}
			}
		}
		return out
	case "require":
		want := strings.ToLower(cfg.URL)
		bare := strings.TrimPrefix(strings.TrimPrefix(want, "https://"), "http://")
		low := strings.ToLower(d.Text)
		if want != "" && (strings.Contains(low, want) || strings.Contains(low, bare)) {
			return nil
		}
		return []Finding{{Message: fmt.Sprintf("required support link %s is missing", cfg.URL)}}
	}
	return nil
}

func checkLength(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.Length
	var out []Finding
	if cfg.MaxLines > 0 && len(d.Lines) > cfg.MaxLines {
		out = append(out, Finding{Line: cfg.MaxLines + 1, Column: 1,
			Message: fmt.Sprintf("report has %d lines; the limit is %d (about one screen)", len(d.Lines), cfg.MaxLines)})
	}
	if n := utf8.RuneCountInString(d.Text); cfg.MaxChars > 0 && n > cfg.MaxChars {
		out = append(out, Finding{Message: fmt.Sprintf("report has %d characters; the limit is %d", n, cfg.MaxChars)})
	}
	return out
}

func checkCredit(d *Document, c *config.Config) []Finding {
	t := c.Rules.Credit.Text
	if t == "" || strings.Contains(d.Text, t) {
		return nil
	}
	return []Finding{{Message: fmt.Sprintf("credit line %q not found (the match is exact, including case)", t)}}
}

var negRe = regexp.MustCompile(`(?i)(?:\bnot|\bnever|\bno|n't|\bwithout|\bcannot)\s+(?:\w+\s+){0,2}$`)

func checkOverclaim(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.Overclaim
	type phrase struct {
		text string
		re   *regexp.Regexp
	}
	var ps []phrase
	for _, p := range cfg.Phrases {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if re, err := regexp.Compile(`(?i)\b` + regexp.QuoteMeta(p) + `\b`); err == nil {
			ps = append(ps, phrase{p, re})
		}
	}
	// Fences are in document order and do not overlap, so both Start and End are sorted.
	near := func(i int) bool {
		n := len(d.Fences)
		if k := sort.Search(n, func(k int) bool { return d.Fences[k].Start > i }); k < n && d.Fences[k].Start-i <= cfg.EvidenceDistance {
			return true
		}
		if k := sort.Search(n, func(k int) bool { return d.Fences[k].End >= i }); k > 0 && i-d.Fences[k-1].End <= cfg.EvidenceDistance {
			return true
		}
		return false
	}
	var out []Finding
	for i, line := range d.Lines {
		if d.InFence[i] {
			continue
		}
		for _, p := range ps {
			for _, loc := range p.re.FindAllStringIndex(line, maxPerLine) {
				if negRe.MatchString(line[max(0, loc[0]-40):loc[0]]) || near(i) {
					continue
				}
				out = append(out, Finding{Line: i + 1, Column: d.col(i, loc[0]),
					Message: fmt.Sprintf("%q claims work that is not shown; add the PoC output next to it or reword", line[loc[0]:loc[1]])})
			}
		}
	}
	return out
}
