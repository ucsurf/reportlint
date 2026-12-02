package lint

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
)

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"private key", regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{"AWS access key id", regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"Slack webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+`)},
	{"Stripe key", regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{16,}`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"PyPI token", regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}`)},
	{"SendGrid key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{"OpenAI-style key", regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}`)},
	{"xAI key", regexp.MustCompile(`\bxai-[A-Za-z0-9]{32,}`)},
	{"DigitalOcean token", regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`)},
	{"JSON Web Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"credentials in URL", regexp.MustCompile(`https?://[^/\s:@]+:[^/\s:@]{3,}@[A-Za-z0-9.-]+`)},
}

var (
	assignRe   = regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password|pwd|auth[_-]?key|private[_-]?key)[a-z0-9_.-]*["']?\s*[:=]\s*["']?([^\s"'<>,;]{12,})`)
	bearerRe   = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+=-]{20,})`)
	tokenRe    = regexp.MustCompile(`[A-Za-z0-9+_=-]{20,}`)
	hexOnlyRe  = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	placeholds = []string{"example", "placeholder", "redacted", "changeme", "change-me", "xxxx", "your", "****", "....", "dummy", "sample", "<", "${", "{{", "$(", "[", "(", "fake", "test"}
)

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, p := range placeholds {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func hasLetterAndDigit(s string) bool {
	var l, d bool
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			d = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			l = true
		}
	}
	return l && d
}

// maxSpansPerLine keeps the overlap checks from going quadratic on a crafted line.
const maxSpansPerLine = 200

type span struct {
	start, end int
	kind       string
}

// redact keeps four characters so the finding is traceable without copying the secret into logs.
func redact(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + "…(" + fmt.Sprint(len(r)) + " chars)"
}

func compileAll(pats []string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range pats {
		if re, err := regexp.Compile(p); err == nil {
			out = append(out, re)
		}
	}
	return out
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func overlaps(spans []span, s, e int) bool {
	for _, x := range spans {
		if s < x.end && x.start < e {
			return true
		}
	}
	return false
}

func checkLeakSecret(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.LeakSecret
	allow := compileAll(cfg.Allow)
	extra := compileAll(cfg.ExtraPatterns)
	var out []Finding
	for i, line := range d.Lines {
		var spans []span
		add := func(s, e int, kind string) {
			if len(spans) >= maxSpansPerLine || anyMatch(allow, line[s:e]) || overlaps(spans, s, e) {
				return
			}
			spans = append(spans, span{s, e, kind})
		}
		for _, sp := range secretPatterns {
			for _, loc := range sp.re.FindAllStringIndex(line, maxPerLine) {
				if sp.name == "credentials in URL" {
					seg := line[loc[0]:loc[1]]
					colon := strings.Index(seg[len("https://"):], ":") + len("https://")
					pw := seg[colon+1 : strings.LastIndex(seg, "@")]
					if isPlaceholder(pw) || strings.EqualFold(pw, "pass") || strings.EqualFold(pw, "password") || strings.EqualFold(pw, "secret") {
						continue
					}
				}
				add(loc[0], loc[1], sp.name)
			}
		}
		for _, re := range extra {
			for _, loc := range re.FindAllStringIndex(line, maxPerLine) {
				add(loc[0], loc[1], "configured pattern")
			}
		}
		for _, m := range assignRe.FindAllStringSubmatchIndex(line, maxPerLine) {
			v := line[m[2]:m[3]]
			if isPlaceholder(v) || strings.ContainsAny(v, "([{$") || entropy(v) < 3.0 {
				continue
			}
			add(m[2], m[3], "hard-coded credential value")
		}
		for _, m := range bearerRe.FindAllStringSubmatchIndex(line, maxPerLine) {
			v := line[m[2]:m[3]]
			if isPlaceholder(v) || entropy(v) < 3.5 {
				continue
			}
			add(m[2], m[3], "bearer token")
		}
		for _, loc := range tokenRe.FindAllStringIndex(line, maxPerLine) {
			v := line[loc[0]:loc[1]]
			if len(v) < cfg.MinLength || hexOnlyRe.MatchString(v) || !hasLetterAndDigit(v) || entropy(v) < cfg.MinEntropy {
				continue
			}
			if loc[0] > 0 && (line[loc[0]-1] == '/' || line[loc[0]-1] == '.') { // path or URL segment
				continue
			}
			add(loc[0], loc[1], "high-entropy string")
		}
		sort.Slice(spans, func(a, b int) bool { return spans[a].start < spans[b].start })
		for _, sp := range spans {
			shown := redact(line[sp.start:sp.end])
			msg := fmt.Sprintf("possible %s (%s); remove or replace it with a placeholder", sp.kind, shown)
			if sp.kind == "private key" {
				msg = "private key block; remove it from the report"
			}
			out = append(out, Finding{Line: i + 1, Column: d.col(i, sp.start), Message: msg})
		}
	}
	return out
}

func checkLeakPath(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.LeakPath
	allow := compileAll(cfg.Allow)
	var out []Finding
	var res []*regexp.Regexp
	for _, p := range cfg.Patterns {
		if re, err := regexp.Compile(`(?:^|[^A-Za-z0-9_.\-/~])(` + p + `)`); err == nil {
			res = append(res, re)
		}
	}
	for i, line := range d.Lines {
		var spans []span
		for _, re := range res {
			for _, m := range re.FindAllStringSubmatchIndex(line, maxPerLine) {
				s, e := m[2], m[3]
				if len(spans) >= maxSpansPerLine || anyMatch(allow, line[s:e]) || overlaps(spans, s, e) {
					continue
				}
				spans = append(spans, span{s, e, ""})
				out = append(out, Finding{Line: i + 1, Column: d.col(i, s),
					Message: fmt.Sprintf("local file system path %q; replace it with a neutral path", line[s:e])})
			}
		}
	}
	return out
}

var ipRe = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)

func privateIPv4(m []string) bool {
	var o [4]int
	for i := 0; i < 4; i++ {
		n := 0
		for _, ch := range m[i+1] {
			n = n*10 + int(ch-'0')
		}
		if n > 255 || (len(m[i+1]) > 1 && m[i+1][0] == '0') {
			return false
		}
		o[i] = n
	}
	switch {
	case o[0] == 10:
		return true
	case o[0] == 172 && o[1] >= 16 && o[1] <= 31:
		return true
	case o[0] == 192 && o[1] == 168:
		return true
	case o[0] == 100 && o[1] >= 64 && o[1] <= 127:
		return true
	}
	return false
}

func checkLeakHost(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.LeakHost
	allow := compileAll(cfg.Allow)
	extra := compileAll(cfg.ExtraPatterns)
	var host *regexp.Regexp
	if len(cfg.HostnameSuffixes) > 0 {
		var q []string
		for _, s := range cfg.HostnameSuffixes {
			q = append(q, regexp.QuoteMeta(strings.Trim(s, ".")))
		}
		host = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9._-])((?:[a-z0-9][a-z0-9-]*\.)+(?:` + strings.Join(q, "|") + `))`)
	}
	var out []Finding
	for i, line := range d.Lines {
		report := func(s, e int, what string) {
			if anyMatch(allow, line[s:e]) {
				return
			}
			out = append(out, Finding{Line: i + 1, Column: d.col(i, s),
				Message: fmt.Sprintf("%s %q; internal details do not belong in a report to another project", what, line[s:e])})
		}
		for _, m := range ipRe.FindAllStringSubmatchIndex(line, maxPerLine) {
			sub := make([]string, 5)
			for k := 0; k < 5; k++ {
				sub[k] = line[m[2*k]:m[2*k+1]]
			}
			after := ""
			if m[1] < len(line) {
				after = line[m[1]:]
			}
			if strings.HasPrefix(after, ".") && len(after) > 1 && after[1] >= '0' && after[1] <= '9' { // looks like a version string
				continue
			}
			if m[0] > 0 && (line[m[0]-1] == '.' || line[m[0]-1] == '-') {
				continue
			}
			if privateIPv4(sub) {
				report(m[0], m[1], "private IP address")
			}
		}
		if host != nil {
			for _, m := range host.FindAllStringSubmatchIndex(line, maxPerLine) {
				s, e := m[2], m[3]
				if e < len(line)-1 && line[e] == '.' && isAlnum(line[e+1]) { // longer name or a file name like settings.local.json
					continue
				}
				report(s, e, "internal hostname")
			}
		}
		for _, re := range extra {
			for _, loc := range re.FindAllStringIndex(line, maxPerLine) {
				report(loc[0], loc[1], "internal name")
			}
		}
	}
	return out
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
