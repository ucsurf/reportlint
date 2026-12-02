package lint

import (
	"strings"
	"testing"

	"github.com/ucsurf/reportlint/internal/config"
)

const (
	shaA = "0123456789abcdef0123456789abcdef01234567"
	shaB = "89abcdef0123456789abcdef0123456789abcdef"
)

func TestFixWithSuppliedSha(t *testing.T) {
	in := "a [x](https://github.com/o/r/blob/main/a.go#L1) b [y](https://github.com/o/r/blob/v1.2.3/b.go#L2-L4).\r\nno line: https://github.com/o/r/blob/main/c.go\r\n"
	res := Fix(in, config.Defaults(), map[string]string{"": shaA})
	want := "a [x](https://github.com/o/r/blob/" + shaA + "/a.go#L1) b [y](https://github.com/o/r/blob/" + shaA + "/b.go#L2-L4).\r\nno line: https://github.com/o/r/blob/main/c.go\r\n"
	if res.Text != want {
		t.Fatalf("got %q", res.Text)
	}
	if len(res.Changes) != 2 || res.Changes[0].Line != 1 || !strings.Contains(res.Changes[0].From, "main") {
		t.Fatalf("changes %+v", res.Changes)
	}
}

func TestFixGitLab(t *testing.T) {
	in := "https://gitlab.com/g/s/p/-/blob/master/x.py#L3\n"
	res := Fix(in, config.Defaults(), map[string]string{"": shaA})
	if res.Text != "https://gitlab.com/g/s/p/-/blob/"+shaA+"/x.py#L3\n" {
		t.Fatalf("got %q", res.Text)
	}
}

func TestFixNeedsASha(t *testing.T) {
	in := "https://github.com/o/r/blob/main/a.go#L1\n"
	res := Fix(in, config.Defaults(), nil)
	if res.Text != in || len(res.Skipped) != 1 || len(res.Changes) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestFixUsesShaAlreadyInReport(t *testing.T) {
	in := "https://github.com/o/r/blob/" + shaA + "/a.go#L1 and https://github.com/o/r/blob/main/a.go#L9\n"
	res := Fix(in, config.Defaults(), nil)
	if len(res.Changes) != 1 || !strings.Contains(res.Text, "blob/"+shaA+"/a.go#L9") {
		t.Fatalf("%+v", res)
	}
}

func TestFixDoesNotGuessBetweenShas(t *testing.T) {
	in := "https://github.com/o/r/blob/" + shaA + "/a.go#L1 https://github.com/o/r/blob/" + shaB + "/a.go#L1 https://github.com/o/r/blob/main/a.go#L9\n"
	res := Fix(in, config.Defaults(), nil)
	if len(res.Changes) != 0 || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestFixPerRepoSha(t *testing.T) {
	in := "https://github.com/o/r/blob/main/a.go#L1 https://github.com/o/other/blob/main/a.go#L1\n"
	res := Fix(in, config.Defaults(), map[string]string{"o/r": shaA})
	if len(res.Changes) != 1 || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestFixRefusesAmbiguousBranchNames(t *testing.T) {
	in := "https://github.com/o/r/blob/feature/login/a.go#L1\n"
	res := Fix(in, config.Defaults(), map[string]string{"": shaA})
	if res.Text != in || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestFixAbbreviatedSha(t *testing.T) {
	in := "https://github.com/o/r/blob/0123456/a.go#L1 https://github.com/o/r/blob/fffffff/a.go#L1\n"
	res := Fix(in, config.Defaults(), map[string]string{"": shaA})
	if len(res.Changes) != 1 || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestFixRejectsBadSha(t *testing.T) {
	in := "https://github.com/o/r/blob/main/a.go#L1\n"
	res := Fix(in, config.Defaults(), map[string]string{"": "abc"})
	if res.Text != in || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestFixedTextPassesPermalinkRule(t *testing.T) {
	in := "# x\nhttps://github.com/o/r/blob/main/a.go#L1\n"
	res := Fix(in, config.Defaults(), map[string]string{"": shaA})
	for _, f := range Run(Parse(res.Text), config.Defaults()).Findings {
		if f.Rule == "permalink" {
			t.Fatalf("still flagged: %+v", f)
		}
	}
}
