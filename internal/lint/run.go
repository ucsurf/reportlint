package lint

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
)

// maxPerLine bounds how many matches of one pattern are examined on a single
// line, and maxPerRule bounds the findings one rule reports per file. Real
// reports are nowhere near either; they keep a crafted file from costing
// quadratic time or flooding the output.
const (
	maxPerLine = 200
	maxPerRule = 500
)

type rule struct {
	id    string
	check func(d *Document, c *config.Config) []Finding
}

func rules() []rule {
	return []rule{
		{"permalink", checkPermalink},
		{"required-sections", checkSections},
		{"cvss", checkCVSS},
		{"leak-secret", checkLeakSecret},
		{"leak-path", checkLeakPath},
		{"leak-host", checkLeakHost},
		{"signature", checkSignature},
		{"support-link", checkSupportLink},
		{"length", checkLength},
		{"credit", checkCredit},
		{"overclaim", checkOverclaim},
	}
}

// Result is the outcome of linting one document.
type Result struct {
	Findings   []Finding
	Suppressed int
}

// Run applies every enabled rule to d. File is left empty; the caller sets it.
func Run(d *Document, c *config.Config) Result {
	sev := map[string]string{}
	on := map[string]bool{}
	for _, e := range c.Entries() {
		sev[e.ID] = e.Base.Severity
		on[e.ID] = e.Base.Enabled
	}
	on["support-link"] = on["support-link"] && c.Rules.SupportLink.Mode != "off"

	ign := parseIgnores(d)
	var res Result
	for _, r := range rules() {
		if !on[r.id] {
			continue
		}
		found := r.check(d, c)
		if len(found) > maxPerRule {
			extra := len(found) - maxPerRule
			found = append(found[:maxPerRule], Finding{Message: fmt.Sprintf("%d more findings from this rule were not listed", extra)})
		}
		for _, f := range found {
			f.Rule, f.Severity = r.id, sev[r.id]
			if ign.suppressed(f) {
				res.Suppressed++
				continue
			}
			res.Findings = append(res.Findings, f)
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Column < b.Column
	})
	return res
}

var ignoreRe = regexp.MustCompile(`<!--\s*reportlint-ignore(-file)?\b[:\s]*([a-z0-9,\s-]*?)\s*-->`)

type ignores struct {
	file map[string]bool // rule id or "*" for the whole file
	line map[int]map[string]bool
}

func parseIgnores(d *Document) ignores {
	ig := ignores{file: map[string]bool{}, line: map[int]map[string]bool{}}
	for i, l := range d.Lines {
		for _, m := range ignoreRe.FindAllStringSubmatch(l, -1) {
			ids := splitIDs(m[2])
			if len(ids) == 0 {
				ids = []string{"*"}
			}
			if m[1] != "" {
				for _, id := range ids {
					ig.file[id] = true
				}
				continue
			}
			// A line comment covers its own line and the next one.
			for _, ln := range []int{i + 1, i + 2} {
				if ig.line[ln] == nil {
					ig.line[ln] = map[string]bool{}
				}
				for _, id := range ids {
					ig.line[ln][id] = true
				}
			}
		}
	}
	return ig
}

func splitIDs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

func (ig ignores) suppressed(f Finding) bool {
	if ig.file["*"] || ig.file[f.Rule] {
		return true
	}
	if m := ig.line[f.Line]; m != nil && (m["*"] || m[f.Rule]) {
		return true
	}
	return false
}
