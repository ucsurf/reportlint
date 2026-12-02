package lint

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
)

var (
	urlRe     = regexp.MustCompile("https?://[^\\s<>\"'`\\]\\)]+")
	lineRefRe = regexp.MustCompile(`^L\d+(?:C\d+)?(?:-L?\d+(?:C\d+)?)?$`)
	shaRe     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	hexRe     = regexp.MustCompile(`^[0-9a-f]{4,39}$`)
	verTagRe  = regexp.MustCompile(`^v?\d+(?:\.\d+)+(?:[-+.][0-9A-Za-z.-]+)?$`)
)

// fileLink is a GitHub or GitLab blob link split into its parts.
type fileLink struct {
	raw     string
	start   int    // byte offset in the line
	repo    string // lowercase "owner/repo" (or the GitLab project path)
	ref     string
	hasLine bool
	prefix  string // "/blob/" or "/-/blob/"
	pinned  bool
	abbrev  bool
}

func trimURL(s string) string { return strings.TrimRight(s, ".,;:!?") }

// parseFileLink returns nil for anything that is not a blob link on a configured host.
func parseFileLink(raw string, hosts []string) *fileLink {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	okHost := false
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			okHost = true
		}
	}
	if !okHost {
		return nil
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	idx, prefix := -1, ""
	for i := 0; i+1 < len(segs); i++ {
		if segs[i] == "-" && segs[i+1] == "blob" && i >= 2 { // GitLab
			idx, prefix = i+2, "/-/blob/"
			break
		}
	}
	if idx < 0 && len(segs) >= 4 && segs[2] == "blob" { // GitHub
		idx, prefix = 3, "/blob/"
	}
	if idx < 0 || idx >= len(segs) || segs[idx] == "" {
		return nil
	}
	repoEnd := 2 // GitHub: owner/repo
	if prefix == "/-/blob/" {
		repoEnd = idx - 2 // GitLab: group/subgroup/project
	}
	l := &fileLink{
		raw:     raw,
		repo:    strings.ToLower(host + "/" + strings.Join(segs[:repoEnd], "/")),
		ref:     segs[idx],
		prefix:  prefix,
		hasLine: lineRefRe.MatchString(u.Fragment),
	}
	l.pinned = shaRe.MatchString(l.ref)
	l.abbrev = hexRe.MatchString(l.ref)
	return l
}

// repoKey returns the "owner/repo" part without the host, for --sha owner/repo=SHA.
func (l *fileLink) repoKey() string {
	_, rest, _ := strings.Cut(l.repo, "/")
	return rest
}

func linkMatches(line string, hosts []string) []*fileLink {
	var out []*fileLink
	for _, loc := range urlRe.FindAllStringIndex(line, maxPerLine) {
		raw := trimURL(line[loc[0]:loc[1]])
		if l := parseFileLink(raw, hosts); l != nil {
			l.start = loc[0]
			out = append(out, l)
		}
	}
	return out
}

func checkPermalink(d *Document, c *config.Config) []Finding {
	cfg := c.Rules.Permalink
	var out []Finding
	for i, line := range d.Lines {
		for _, l := range linkMatches(line, cfg.Hosts) {
			if l.pinned || (cfg.OnlyWithLineRef && !l.hasLine) {
				continue
			}
			msg := fmt.Sprintf("file link is pinned to %q, which can move; link to the full 40-character commit sha instead", l.ref)
			if l.abbrev {
				msg = fmt.Sprintf("file link uses the abbreviated sha %q; use the full commit sha", l.ref)
			}
			out = append(out, Finding{Line: i + 1, Column: d.col(i, l.start), Message: msg})
		}
	}
	return out
}

// Change describes one rewritten link.
type Change struct {
	Line int
	From string
	To   string
}

// Skipped describes a link --fix could not rewrite and why.
type Skipped struct {
	Line   int
	Link   string
	Reason string
}

// FixResult is what Fix returns.
type FixResult struct {
	Text    string
	Changes []Change
	Skipped []Skipped
}

// Fix rewrites unpinned file links to permalinks using only shas it is given or
// finds in the report. shas maps "owner/repo" to a full sha; the empty key is
// the default for every repo. Nothing is fetched.
func Fix(text string, c *config.Config, shas map[string]string) FixResult {
	cfg := c.Rules.Permalink
	res := FixResult{Text: text}
	lines := strings.Split(text, "\n")

	// Shas already in the report, per repo, taken from pinned links.
	found := map[string]map[string]bool{}
	for _, line := range lines {
		for _, l := range linkMatches(strings.TrimSuffix(line, "\r"), cfg.Hosts) {
			if l.pinned {
				if found[l.repoKey()] == nil {
					found[l.repoKey()] = map[string]bool{}
				}
				found[l.repoKey()][l.ref] = true
			}
		}
	}
	pick := func(l *fileLink) string {
		if s := shas[l.repoKey()]; s != "" {
			return s
		}
		if s := shas[""]; s != "" {
			return s
		}
		if m := found[l.repoKey()]; len(m) == 1 {
			for s := range m {
				return s
			}
		}
		return ""
	}
	fixable := map[string]bool{}
	for _, r := range cfg.FixableRefs {
		fixable[r] = true
	}

	for i, line := range lines {
		body := strings.TrimSuffix(line, "\r")
		links := linkMatches(body, cfg.Hosts)
		for j := len(links) - 1; j >= 0; j-- { // right to left keeps offsets valid
			l := links[j]
			if l.pinned || (cfg.OnlyWithLineRef && !l.hasLine) {
				continue
			}
			sha := pick(l)
			switch {
			case sha == "":
				res.Skipped = append(res.Skipped, Skipped{i + 1, l.raw, "no commit sha supplied (use --sha) and the report has no single pinned sha for this repo"})
				continue
			case !shaRe.MatchString(sha):
				res.Skipped = append(res.Skipped, Skipped{i + 1, l.raw, "the supplied sha is not a full commit sha"})
				continue
			case l.abbrev && !strings.HasPrefix(sha, l.ref):
				res.Skipped = append(res.Skipped, Skipped{i + 1, l.raw, "the abbreviated sha does not match the supplied sha"})
				continue
			case !l.abbrev && !fixable[l.ref] && !verTagRe.MatchString(l.ref):
				res.Skipped = append(res.Skipped, Skipped{i + 1, l.raw, "cannot tell where the ref name ends (branch names can contain slashes); fix it by hand"})
				continue
			}
			old := l.prefix + l.ref + "/"
			pos := strings.Index(l.raw, old)
			if pos < 0 {
				continue
			}
			newRaw := l.raw[:pos] + l.prefix + sha + "/" + l.raw[pos+len(old):]
			body = body[:l.start] + newRaw + body[l.start+len(l.raw):]
			res.Changes = append(res.Changes, Change{i + 1, l.raw, newRaw})
		}
		if strings.HasSuffix(line, "\r") {
			body += "\r"
		}
		lines[i] = body
	}
	res.Text = strings.Join(lines, "\n")
	// Changes were collected right to left per line; present them left to right.
	reverseWithinLines(res.Changes)
	return res
}

func reverseWithinLines(ch []Change) {
	for i := 0; i < len(ch); {
		j := i
		for j < len(ch) && ch[j].Line == ch[i].Line {
			j++
		}
		for a, b := i, j-1; a < b; a, b = a+1, b-1 {
			ch[a], ch[b] = ch[b], ch[a]
		}
		i = j
	}
}
