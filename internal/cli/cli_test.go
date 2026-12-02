package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const demoDir = "../../testdata/demo"

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCleanReportExitsZero(t *testing.T) {
	code, out, _ := run(t, "", "--no-config", filepath.Join(demoDir, "report.md"))
	if code != ExitClean || !strings.Contains(out, "no problems found") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestBadReportExitsOne(t *testing.T) {
	code, out, _ := run(t, "", "--no-config", filepath.Join(demoDir, "draft.md"))
	if code != ExitError || !strings.Contains(out, "[permalink]") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"--format", "xml", "x.md"},
		{"--bogus"},
		{"--disable", "nope", "x.md"},
		{"--no-config", "--support-link", "maybe", "x.md"},
		{"--no-config", "does-not-exist.md"},
		{"--sha", "abc", "--no-config", "x.md"},
	}
	for _, args := range cases {
		if code, _, _ := run(t, "", args...); code != ExitUsage {
			t.Errorf("%v: code %d, want 2", args, code)
		}
	}
}

func TestVersionAndList(t *testing.T) {
	code, out, _ := run(t, "", "--version")
	if code != 0 || !strings.HasPrefix(out, "reportlint ") {
		t.Fatalf("%d %q", code, out)
	}
	code, out, _ = run(t, "", "--no-config", "--list-rules")
	if code != 0 || !strings.Contains(out, "support-link") || !strings.Contains(out, "overclaim") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestJSONFormat(t *testing.T) {
	code, out, _ := run(t, "", "--no-config", "--format", "json", filepath.Join(demoDir, "draft.md"))
	if code != ExitError {
		t.Fatalf("code %d", code)
	}
	var doc struct {
		Tool     string
		Findings []struct {
			File, Rule, Severity, Message string
			Line, Column                  int
		}
		Summary struct{ Errors, Warnings int }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("bad json: %v\n%s", err, out)
	}
	if doc.Tool != "reportlint" || len(doc.Findings) == 0 || doc.Summary.Errors == 0 || doc.Summary.Warnings == 0 {
		t.Fatalf("%+v", doc)
	}
	if doc.Findings[len(doc.Findings)-1].Rule == "" {
		t.Fatal("missing rule id")
	}
}

func TestJSONEmptyArrays(t *testing.T) {
	_, out, _ := run(t, "", "--no-config", "--format", "json", filepath.Join(demoDir, "report.md"))
	if !strings.Contains(out, `"findings": []`) {
		t.Fatalf("expected an empty array: %s", out)
	}
}

func TestSARIFFormat(t *testing.T) {
	_, out, _ := run(t, "", "--no-config", "--format", "sarif", filepath.Join(demoDir, "draft.md"))
	var doc struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID    string
				Level     string
				Message   struct{ Text string }
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("bad sarif: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "reportlint" {
		t.Fatalf("%+v", doc)
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 11 || len(doc.Runs[0].Results) == 0 {
		t.Fatalf("rules/results: %d/%d", len(doc.Runs[0].Tool.Driver.Rules), len(doc.Runs[0].Results))
	}
	for _, r := range doc.Runs[0].Results {
		if r.Level != "error" && r.Level != "warning" {
			t.Errorf("level %q", r.Level)
		}
		l := r.Locations[0].PhysicalLocation
		if l.Region.StartLine < 1 || strings.Contains(l.ArtifactLocation.URI, `\`) {
			t.Errorf("bad location %+v", l)
		}
	}
}

func TestStrictTurnsWarningsIntoFailure(t *testing.T) {
	dir := t.TempDir()
	report, _ := os.ReadFile(filepath.Join(demoDir, "report.md"))
	p := filepath.Join(dir, "r.md")
	// A warning only: a local path in the report.
	writeFile(t, p, []byte(strings.Replace(string(report), "ls ..", "ls /home/alice/out", 1)), 0o600)
	if code, out, _ := run(t, "", "--no-config", p); code != ExitClean || !strings.Contains(out, "warn [leak-path]") {
		t.Fatalf("code %d %s", code, out)
	}
	if code, _, _ := run(t, "", "--no-config", "--strict", p); code != ExitError {
		t.Fatalf("strict code %d", code)
	}
}

func TestDisableFlag(t *testing.T) {
	code, _, _ := run(t, "", "--no-config", "--disable", "permalink,required-sections,signature,support-link,credit,cvss,leak-secret", filepath.Join(demoDir, "draft.md"))
	if code != ExitClean {
		t.Fatalf("code %d", code)
	}
}

func TestSupportLinkFlag(t *testing.T) {
	p := filepath.Join(demoDir, "report.md")
	if code, _, _ := run(t, "", "--no-config", "--support-link", "forbid", p); code != ExitError {
		t.Fatalf("forbid should fail the demo report, got %d", code)
	}
	if code, out, _ := run(t, "", "--no-config", "--support-link", "off", "--disable", "signature", p); code != ExitClean {
		t.Fatalf("off: %d %s", code, out)
	}
}

func TestStdin(t *testing.T) {
	report, _ := os.ReadFile(filepath.Join(demoDir, "report.md"))
	code, out, _ := run(t, string(report), "--no-config", "-")
	if code != ExitClean || !strings.Contains(out, "no problems") {
		t.Fatalf("%d %s", code, out)
	}
	code, out, _ = run(t, "# x\n", "--no-config", "-")
	if code != ExitError || !strings.Contains(out, "<stdin>") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := run(t, "", "--no-config", "--fix", "-"); code != ExitUsage {
		t.Fatalf("--fix with stdin: %d", code)
	}
}

func TestFlagsAfterFiles(t *testing.T) {
	code, out, _ := run(t, "", filepath.Join(demoDir, "draft.md"), "--no-config", "--format", "json")
	if code != ExitError || !strings.HasPrefix(out, "{") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestDirectoryWalk(t *testing.T) {
	code, out, _ := run(t, "", "--no-config", "--format", "json", demoDir)
	if code != ExitError || !strings.Contains(out, "report.md") || !strings.Contains(out, "draft.md") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestConfigFileDiscoveryAndErrors(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	report, _ := os.ReadFile(filepath.Join(demoDir, "..", "demo", "report.md"))
	_ = report
	writeFile(t, "r.md", []byte("# only a title\n"), 0o600)
	if code, _, _ := run(t, "", "r.md"); code != ExitError {
		t.Fatalf("defaults should fail: %d", code)
	}
	cfg := "rules:\n  required-sections: {enabled: false}\n  signature: {enabled: false}\n  support-link: {mode: off}\n  credit: {enabled: false}\n"
	writeFile(t, ".reportlint.yml", []byte(cfg), 0o600)
	if code, out, _ := run(t, "", "r.md"); code != ExitClean {
		t.Fatalf("config in cwd was not used: %d %s", code, out)
	}
	writeFile(t, ".reportlint.yml", []byte("rules:\n  permalnik: {enabled: false}\n"), 0o600)
	if code, _, errs := run(t, "", "r.md"); code != ExitUsage || !strings.Contains(errs, "permalnik") {
		t.Fatalf("typo in config: %d %s", code, errs)
	}
	writeFile(t, ".reportlint.yml", []byte("rules:\n  leak-path: {severity: fatal}\n"), 0o600)
	if code, _, _ := run(t, "", "r.md"); code != ExitUsage {
		t.Fatalf("bad severity: %d", code)
	}
	if code, _, _ := run(t, "", "--no-config", "r.md"); code != ExitError {
		t.Fatalf("--no-config: %d", code)
	}
}

func TestOutputFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.sarif")
	code, stdout, _ := run(t, "", "--no-config", "--format", "sarif", "-o", out, filepath.Join(demoDir, "draft.md"))
	if code != ExitError || stdout != "" {
		t.Fatalf("%d %q", code, stdout)
	}
	b, err := os.ReadFile(out)
	if err != nil || !json.Valid(b) {
		t.Fatalf("output file: %v", err)
	}
}

func TestFixRewritesFileAndNeverFetches(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.md")
	src, _ := os.ReadFile(filepath.Join(demoDir, "draft.md"))
	writeFile(t, p, src, 0o600)
	sha := "0123456789abcdef0123456789abcdef01234567"
	code, out, errs := run(t, "", "--no-config", "--fix", "--sha", sha, p)
	if code != ExitError { // other errors remain in the draft
		t.Fatalf("code %d", code)
	}
	if strings.Contains(out, "[permalink]") {
		t.Fatalf("permalink still reported:\n%s", out)
	}
	got, _ := os.ReadFile(p)
	if !strings.Contains(string(got), "blob/"+sha+"/src/examplelib/archive.py#L42-L58") || strings.Contains(string(got), "blob/main/") {
		t.Fatalf("file not fixed:\n%s", got)
	}
	if !strings.Contains(errs, "fixed ") {
		t.Fatalf("stderr %q", errs)
	}
	// Without a sha nothing changes and the link is reported as not fixed.
	writeFile(t, p, src, 0o600)
	_, _, errs = run(t, "", "--no-config", "--fix", p)
	got, _ = os.ReadFile(p)
	if string(got) != string(src) || !strings.Contains(errs, "not fixed") {
		t.Fatalf("file changed without a sha: %q", errs)
	}
}

func TestRepoSpecificSha(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.md")
	writeFile(t, p, []byte("https://github.com/o/r/blob/main/a.go#L1\n"), 0o600)
	sha := strings.Repeat("ab", 20)
	run(t, "", "--no-config", "--fix", "--sha", "O/R="+sha, p)
	got, _ := os.ReadFile(p)
	if !strings.Contains(string(got), sha) {
		t.Fatalf("%s", got)
	}
}

func TestOversizedReportIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.md")
	writeFile(t, p, bytes.Repeat([]byte("a\n"), maxReportSize), 0o600)
	if code, _, _ := run(t, "", "--no-config", p); code != ExitUsage {
		t.Fatalf("code %d", code)
	}
}

func TestFixKeepsSymlinkAndMode(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real.md")
	link := filepath.Join(dir, "link.md")
	writeFile(t, real, []byte("https://github.com/o/r/blob/main/a.go#L1\n"), 0o640)
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	sha := strings.Repeat("cd", 20)
	run(t, "", "--no-config", "--fix", "--sha", sha, link)
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v", err)
	}
	got, _ := os.ReadFile(real)
	if !strings.Contains(string(got), sha) {
		t.Fatalf("target not fixed: %s", got)
	}
	if st, _ := os.Stat(real); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}
