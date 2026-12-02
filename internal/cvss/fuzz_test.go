package cvss

import "testing"

func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/", "CVSS:3.1//", "CVSS:3.1/AV:N:N"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Parse(s)
		if err != nil || !v.CanScore() {
			return
		}
		sc, err := v.BaseScore()
		if err != nil || sc < 0 || sc > 10 {
			t.Fatalf("score %v err %v for %q", sc, err, s)
		}
	})
}
