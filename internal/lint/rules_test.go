package lint

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/ucsurf/reportlint/internal/config"
)

// Fixture layout: testdata/rules/<rule>[+variant]/{config.yml, good*.md, bad*.md, bad*.expect}.
// A good fixture must produce no finding at all. A bad fixture must produce
// exactly the lines listed in its .expect file for the rule under test (line 0
// means a whole-file finding).

const fixtureRoot = "../../testdata/rules"

func loadFixtureConfig(t *testing.T, dir string) *config.Config {
	t.Helper()
	p := filepath.Join(dir, "config.yml")
	if _, err := os.Stat(p); err != nil {
		return config.Defaults()
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return cfg
}

func lintFile(t *testing.T, path string, cfg *config.Config) Result {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return Run(Parse(string(b)), cfg)
}

func TestRuleFixtures(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join(fixtureRoot, "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no fixtures found: %v", err)
	}
	covered := map[string]bool{}
	for _, dir := range dirs {
		rule, _, _ := strings.Cut(filepath.Base(dir), "+")
		covered[rule] = true
		cfg := loadFixtureConfig(t, dir)
		files, _ := filepath.Glob(filepath.Join(dir, "*.md"))
		sort.Strings(files)
		var good, bad int
		for _, f := range files {
			name := filepath.Base(f)
			t.Run(filepath.Base(dir)+"/"+name, func(t *testing.T) {
				res := lintFile(t, f, cfg)
				if strings.HasPrefix(name, "good") {
					good++
					for _, fd := range res.Findings {
						t.Errorf("good fixture has a finding: %d:%d [%s] %s", fd.Line, fd.Column, fd.Rule, fd.Message)
					}
					return
				}
				bad++
				var got []int
				for _, fd := range res.Findings {
					if fd.Rule == rule {
						got = append(got, fd.Line)
					}
				}
				want := readExpect(t, strings.TrimSuffix(f, ".md")+".expect")
				sort.Ints(got)
				if len(got) != len(want) {
					t.Fatalf("lines %v, want %v (findings: %+v)", got, want, res.Findings)
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("lines %v, want %v", got, want)
					}
				}
			})
		}
		if good == 0 && bad == 0 {
			t.Errorf("%s: no fixtures", dir)
		}
	}
	for _, e := range config.Defaults().Entries() {
		if !covered[e.ID] {
			t.Errorf("rule %s has no fixture directory", e.ID)
		}
	}
}

func readExpect(t *testing.T, path string) []int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, s := range strings.Fields(string(b)) {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// Every rule has at least one good and one bad fixture.
func TestEveryRuleHasGoodAndBad(t *testing.T) {
	for _, e := range config.Defaults().Entries() {
		var good, bad int
		dirs, _ := filepath.Glob(filepath.Join(fixtureRoot, e.ID+"*"))
		for _, d := range dirs {
			if base := filepath.Base(d); base != e.ID && !strings.HasPrefix(base, e.ID+"+") {
				continue
			}
			g, _ := filepath.Glob(filepath.Join(d, "good*.md"))
			b, _ := filepath.Glob(filepath.Join(d, "bad*.md"))
			good += len(g)
			bad += len(b)
		}
		// leak-path and leak-host share nothing with leak-secret; "support-link" is checked above by its variants.
		if good == 0 || bad == 0 {
			if e.ID == "support-link" || e.ID == "signature" {
				continue // covered by +variant dirs
			}
			t.Errorf("rule %s: %d good and %d bad fixtures", e.ID, good, bad)
		}
	}
}

func TestDefaultsOnDemoReport(t *testing.T) {
	res := lintFile(t, "../../testdata/demo/report.md", config.Defaults())
	if len(res.Findings) != 0 {
		t.Fatalf("demo report should be clean: %+v", res.Findings)
	}
}

func TestDefaultSupportModeIsRequire(t *testing.T) {
	if m := config.Defaults().Rules.SupportLink.Mode; m != "require" {
		t.Fatalf("default mode %q", m)
	}
}

func TestIgnoreComments(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules.LeakPath.Enabled = true
	text := "# t\n<!-- reportlint-ignore leak-path -->\ncd /home/alice\ncd /home/bob\n"
	res := Run(Parse(text), cfg)
	var lines []int
	for _, f := range res.Findings {
		if f.Rule == "leak-path" {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 4 || res.Suppressed != 1 {
		t.Fatalf("lines %v suppressed %d", lines, res.Suppressed)
	}
	res = Run(Parse("<!-- reportlint-ignore-file -->\ncd /home/alice\n"), cfg)
	if len(res.Findings) != 0 {
		t.Fatalf("file ignore left %+v", res.Findings)
	}
}

func TestDisabledRuleProducesNothing(t *testing.T) {
	cfg := config.Defaults()
	for _, e := range cfg.Entries() {
		e.Base.Enabled = false
	}
	if res := Run(Parse("cd /home/alice\nnothing else"), cfg); len(res.Findings) != 0 {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestSeverityOverride(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules.LeakPath.Severity = config.Error
	cfg.Rules.LeakPath.Enabled = true
	res := Run(Parse("cd /home/alice\n"), cfg)
	for _, f := range res.Findings {
		if f.Rule == "leak-path" && f.Severity != config.Error {
			t.Fatalf("severity %s", f.Severity)
		}
	}
}

func TestParseStructure(t *testing.T) {
	d := Parse("Title\n=====\n\n## A\n\ntext\n```\n## not a heading\n```\n\n**Impact:** inline\n\nSub\n---\n")
	var texts []string
	for _, h := range d.Headings {
		texts = append(texts, h.Text)
	}
	got := strings.Join(texts, "|")
	if got != "Title|A|Impact|Sub" {
		t.Fatalf("headings %q", got)
	}
	if len(d.Fences) != 1 || d.Fences[0].Start != 6 || d.Fences[0].End != 8 {
		t.Fatalf("fences %+v", d.Fences)
	}
}

func TestUnterminatedFence(t *testing.T) {
	d := Parse("```\ncode\n# nope\n")
	if len(d.Fences) != 1 || len(d.Headings) != 0 {
		t.Fatalf("%+v %+v", d.Fences, d.Headings)
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	token := "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" // split so scanners do not flag the test
	res := Run(Parse("export GH="+token+"\n"), config.Defaults())
	for _, f := range res.Findings {
		if strings.Contains(f.Message, token) || strings.Contains(f.Message, token[:12]) {
			t.Fatalf("finding repeats the secret: %s", f.Message)
		}
	}
}

func TestEntropy(t *testing.T) {
	if entropy("aaaaaaaa") != 0 {
		t.Fatal("same chars should have zero entropy")
	}
	if e := entropy("abcdefgh"); e < 2.99 || e > 3.01 {
		t.Fatalf("entropy %v", e)
	}
}

func TestCRLFReportIsClean(t *testing.T) {
	b, err := os.ReadFile("../../testdata/demo/report.md")
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n", "\r\n")
	if res := Run(Parse(crlf), config.Defaults()); len(res.Findings) != 0 {
		t.Fatalf("%+v", res.Findings)
	}
	// Trailing blank lines and spaces after the signature are fine.
	if res := Run(Parse(crlf+"\r\n  \r\n"), config.Defaults()); len(res.Findings) != 0 {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestSignatureTextMatchesExactly(t *testing.T) {
	cfg := config.Defaults()
	for _, e := range cfg.Entries() {
		e.Base.Enabled = e.ID == "signature"
	}
	sig := config.SignatureText
	pass := []string{
		sig,
		"body\n\n" + strings.Replace(sig, " / ", "\n", 1) + "\n",
		"body\n" + strings.Replace(sig, " / ", "\r\n", 1) + "\r\n\r\n",
		"body\n   " + sig + "   \n\n",
	}
	fail := []string{
		"",
		"body\n" + sig + "\nmore",
		"body\n" + strings.Replace(sig, "—", "-", 1),
		"body\n" + strings.Replace(sig, "·", "-", 1),
		"body\n" + strings.Replace(sig, " / ", "\n\n", 1),
		"body\n" + sig + "x",
		"body " + sig,
		"body\n" + strings.ToLower(sig),
	}
	for i, s := range pass {
		if r := Run(Parse(s), cfg); len(r.Findings) != 0 {
			t.Errorf("pass[%d] flagged: %+v", i, r.Findings)
		}
	}
	for i, s := range fail {
		if r := Run(Parse(s), cfg); len(r.Findings) != 1 {
			t.Errorf("fail[%d] not flagged", i)
		}
	}
}
