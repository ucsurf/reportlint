package lint

import (
	"testing"
	"time"

	"github.com/ucsurf/reportlint/internal/config"
)

func FuzzRunAndFix(f *testing.F) {
	for _, s := range []string{
		"", "# t\n", "```\nunterminated", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H High 9.8",
		"https://github.com/o/r/blob/main/a.go#L1", "https://gitlab.com/-/blob/", "ghp_xxxxxxxx", "\r\n\r\n**a**:",
		"<!-- reportlint-ignore -->\n/home/a", "— Ugur Celik (ucsurf) · https://uc.surf\n",
	} {
		f.Add(s)
	}
	cfg := config.Defaults()
	shas := map[string]string{"": "0123456789abcdef0123456789abcdef01234567"}
	f.Fuzz(func(t *testing.T, s string) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			d := Parse(s)
			for _, fd := range Run(d, cfg).Findings {
				if fd.Line < 0 || fd.Line > len(d.Lines)+1 || fd.Column < 0 {
					panic("bad position")
				}
			}
			fixed := Fix(s, cfg, shas)
			_ = Run(Parse(fixed.Text), cfg)
		}()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Logf("slow input: %q", s)
			panic("input did not finish in 4s")
		}
	})
}
