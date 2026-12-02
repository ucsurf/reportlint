package config

import (
	"os"

	"gopkg.in/yaml.v3"
	"strings"
	"testing"
)

func TestDefaultsAreValid(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultSupportAndSignature(t *testing.T) {
	d := Defaults()
	if d.Rules.SupportLink.Mode != "require" {
		t.Fatalf("mode %q", d.Rules.SupportLink.Mode)
	}
	if !strings.HasPrefix(d.Rules.Signature.Text, "— Ugur Celik (ucsurf) · https://uc.surf / ") || !strings.HasSuffix(d.Rules.Signature.Text, "https://buymeacoffee.com/ucsurf") {
		t.Fatalf("signature %q", d.Rules.Signature.Text)
	}
	if !d.Rules.Signature.AtEnd {
		t.Fatal("signature should be at the end by default")
	}
	if d.Rules.Length.MaxLines != 60 || d.Rules.Length.MaxChars != 3000 || d.Rules.Credit.Text != "Ugur Celik (ucsurf)" {
		t.Fatalf("%+v %+v", d.Rules.Length, d.Rules.Credit)
	}
}

func TestParseOverrides(t *testing.T) {
	cfg, err := Parse([]byte("rules:\n  length: {max_lines: 10}\n  leak-path: {enabled: false, severity: error}\n"), "t")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Rules.Length.MaxLines != 10 || cfg.Rules.Length.MaxChars != 3000 || cfg.Rules.LeakPath.Enabled || cfg.Rules.LeakPath.Severity != Error {
		t.Fatalf("%+v", cfg.Rules)
	}
}

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"unknown rule":    "rules:\n  nope: {}\n",
		"unknown option":  "rules:\n  length: {max_line: 1}\n",
		"bad severity":    "rules:\n  length: {severity: info}\n",
		"bad mode":        "rules:\n  support-link: {mode: sometimes}\n",
		"bad regex":       "rules:\n  leak-secret: {allow: ['(']}\n",
		"bad sig regex":   "rules:\n  signature: {regex: '['}\n",
		"negative length": "rules:\n  length: {max_lines: -1}\n",
		"empty section":   "rules:\n  required-sections: {sections: [{name: x, headings: []}]}\n",
		"not yaml":        "rules: [\n",
	}
	for name, y := range bad {
		if _, err := Parse([]byte(y), "t"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestEmptyFileKeepsDefaults(t *testing.T) {
	cfg, err := Parse(nil, "t")
	if err != nil || cfg.Rules.Length.MaxLines != 60 {
		t.Fatalf("%v", err)
	}
}

func TestEntriesCoverEveryRule(t *testing.T) {
	if n := len(Defaults().Entries()); n != 11 {
		t.Fatalf("%d entries", n)
	}
}

func TestExampleConfigMatchesDefaults(t *testing.T) {
	data, err := os.ReadFile("../../docs/reportlint.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data, "example")
	if err != nil {
		t.Fatal(err)
	}
	// Nil and empty slices decode differently; compare through a marshal round trip.
	a, _ := yaml.Marshal(cfg)
	b, _ := yaml.Marshal(Defaults())
	if string(a) != string(b) {
		t.Fatalf("docs/reportlint.example.yml has drifted from the defaults:\n%s\n---\n%s", a, b)
	}
}
