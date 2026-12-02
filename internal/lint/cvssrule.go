package lint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
	"github.com/ucsurf/reportlint/internal/cvss"
)

var (
	vectorRe   = regexp.MustCompile("CVSS:[^\\s)\\]>\"'`,;|]+")
	bareVecRe  = regexp.MustCompile(`(?:^|[^A-Za-z:])(AV:[NALP]/AC:[LH]/[A-Za-z:/]+)`)
	labelRe    = regexp.MustCompile(`(?i)\b(none|low|medium|high|critical)\b`)
	scoreRe    = regexp.MustCompile(`\b(\d{1,2}\.\d)\b`)
	versionRe  = regexp.MustCompile(`(?i)cvss\s*:?\s*v?\s*\d\.\d`)
	contextKey = regexp.MustCompile(`(?i)severity|score|cvss|rating`)
)

// contextWindow is how many bytes on each side of a vector are searched for its label and score.
const contextWindow = 120

func checkCVSS(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.CVSS
	var out []Finding
	seen := 0
	for i, line := range d.Lines {
		if m := bareVecRe.FindStringSubmatchIndex(line); m != nil && !strings.Contains(line, "CVSS:") {
			out = append(out, Finding{Line: i + 1, Column: d.col(i, m[2]), Message: `CVSS vector has no "CVSS:3.1/" or "CVSS:4.0/" prefix`})
			seen++
		}
		for _, loc := range vectorRe.FindAllStringIndex(line, maxPerLine) {
			raw := strings.TrimRight(line[loc[0]:loc[1]], ".")
			seen++
			col := d.col(i, loc[0])
			v, err := cvss.Parse(raw)
			if err != nil {
				out = append(out, Finding{Line: i + 1, Column: col, Message: "invalid CVSS vector: " + err.Error()})
				continue
			}
			out = append(out, compareStated(d, i, loc[0], loc[0]+len(raw), col, v)...)
		}
	}
	if seen == 0 && cfg.Required {
		out = append(out, Finding{Message: "no CVSS vector found"})
	}
	return out
}

// compareStated checks the label and score written next to the vector against
// the computed score. The context is the text around the vector on its own
// line plus a neighbouring line that mentions severity, score or CVSS.
func compareStated(d *Document, i, start, end, col int, v *cvss.Vector) []Finding {
	// Only text within a window around the vector counts, which also keeps a
	// very long line from costing quadratic time.
	line := d.Lines[i]
	lo, hi := max(0, start-contextWindow), min(len(line), end+contextWindow)
	ctx := []string{line[lo:start] + " " + line[end:hi]}
	for _, j := range []int{i - 1, i + 1} {
		if j >= 0 && j < len(d.Lines) && contextKey.MatchString(d.Lines[j]) && !vectorRe.MatchString(d.Lines[j]) {
			ctx = append(ctx, d.Lines[j])
		}
	}
	text := versionRe.ReplaceAllString(strings.Join(ctx, "\n"), " ")

	labels := map[string]bool{}
	for _, m := range labelRe.FindAllStringSubmatch(text, -1) {
		labels[strings.ToLower(m[1])] = true
	}
	var stated []float64
	for _, m := range scoreRe.FindAllStringSubmatch(text, -1) {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil && f <= 10 {
			stated = append(stated, f)
		}
	}
	var out []Finding
	add := func(msg string) { out = append(out, Finding{Line: i + 1, Column: col, Message: msg}) }

	if !v.CanScore() {
		// CVSS 4.0: no score is computed, so only a stated score and label can be compared.
		if len(stated) == 1 && len(labels) == 1 {
			want := strings.ToLower(cvss.Rating(stated[0]))
			if !labels[want] {
				add(fmt.Sprintf("stated score %.1f is %s, but the report says %s", stated[0], cvss.Rating(stated[0]), joinKeys(labels)))
			}
		}
		return out
	}
	score, err := v.BaseScore()
	if err != nil {
		return out
	}
	rating := cvss.Rating(score)
	scoreBad := false
	if len(stated) > 0 {
		ok := false
		for _, s := range stated {
			if s == score {
				ok = true
			}
		}
		if !ok {
			scoreBad = true
			add(fmt.Sprintf("vector computes to a base score of %.1f (%s); the report states %s", score, rating, joinFloats(stated)))
		}
	}
	if !scoreBad && len(labels) > 0 && !labels[strings.ToLower(rating)] {
		add(fmt.Sprintf("vector computes to a base score of %.1f (%s); the report says %s", score, rating, joinKeys(labels)))
	}
	return out
}

func joinKeys(m map[string]bool) string {
	var ks []string
	for _, k := range []string{"none", "low", "medium", "high", "critical"} {
		if m[k] {
			ks = append(ks, strings.ToUpper(k[:1])+k[1:])
		}
	}
	return strings.Join(ks, "/")
}

func joinFloats(f []float64) string {
	var s []string
	for _, x := range f {
		s = append(s, strconv.FormatFloat(x, 'f', 1, 64))
	}
	return strings.Join(s, ", ")
}
