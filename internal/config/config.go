// Package config loads .reportlint.yml and holds the defaults for every rule.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileName is the config file reportlint looks for in the working directory.
const FileName = ".reportlint.yml"

// AltFileName is accepted too.
const AltFileName = ".reportlint.yaml"

const maxConfigSize = 256 << 10

// Severity values.
const (
	Error = "error"
	Warn  = "warn"
)

// Base is shared by every rule.
type Base struct {
	Enabled  bool   `yaml:"enabled"`
	Severity string `yaml:"severity"`
}

// Permalink pins file links with line references to a commit.
type Permalink struct {
	Base            `yaml:",inline"`
	Hosts           []string `yaml:"hosts"`
	OnlyWithLineRef bool     `yaml:"only_with_line_ref"`
	FixableRefs     []string `yaml:"fixable_refs"`
}

// Section is one required section and the heading words that satisfy it.
type Section struct {
	Name     string   `yaml:"name"`
	Headings []string `yaml:"headings"`
}

// RequiredSections checks for headings.
type RequiredSections struct {
	Base            `yaml:",inline"`
	Sections        []Section `yaml:"sections"`
	AcceptBoldLabel bool      `yaml:"accept_bold_labels"`
	RequireContent  bool      `yaml:"require_content"`
}

// CVSS validates vectors and compares the computed score to the stated label.
type CVSS struct {
	Base     `yaml:",inline"`
	Required bool `yaml:"required"`
}

// LeakSecret looks for tokens, keys and high-entropy strings.
type LeakSecret struct {
	Base          `yaml:",inline"`
	MinEntropy    float64  `yaml:"min_entropy"`
	MinLength     int      `yaml:"min_length"`
	ExtraPatterns []string `yaml:"extra_patterns"`
	Allow         []string `yaml:"allow"`
}

// LeakPath looks for local file system paths.
type LeakPath struct {
	Base     `yaml:",inline"`
	Patterns []string `yaml:"patterns"`
	Allow    []string `yaml:"allow"`
}

// LeakHost looks for internal hostnames and addresses.
type LeakHost struct {
	Base             `yaml:",inline"`
	HostnameSuffixes []string `yaml:"hostname_suffixes"`
	ExtraPatterns    []string `yaml:"extra_patterns"`
	Allow            []string `yaml:"allow"`
}

// Signature requires a signature block. Text is the expected block; " / " in it
// also matches a single line break. If Regex is set it is used instead of Text.
// AtEnd requires the block to be the last thing in the report (trailing
// whitespace allowed) when Text is used.
type Signature struct {
	Base  `yaml:",inline"`
	Text  string `yaml:"text"`
	Regex string `yaml:"regex"`
	AtEnd bool   `yaml:"at_end"`
}

// SignatureText is ucsurf's own house signature, the default for Signature.Text.
const SignatureText = "— Ugur Celik (ucsurf) · https://uc.surf / We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf"

// SupportLink controls the Buy Me a Coffee check.
type SupportLink struct {
	Base     `yaml:",inline"`
	Mode     string   `yaml:"mode"`
	Patterns []string `yaml:"patterns"`
	URL      string   `yaml:"url"`
}

// Length caps the size of a report.
type Length struct {
	Base     `yaml:",inline"`
	MaxLines int `yaml:"max_lines"`
	MaxChars int `yaml:"max_chars"`
}

// Credit requires an exact credit line.
type Credit struct {
	Base `yaml:",inline"`
	Text string `yaml:"text"`
}

// Overclaim flags claims of tested or confirmed work that sit far from evidence.
type Overclaim struct {
	Base             `yaml:",inline"`
	Phrases          []string `yaml:"phrases"`
	EvidenceDistance int      `yaml:"evidence_distance"`
}

// Rules holds all rules, keyed by rule id in the YAML.
type Rules struct {
	Permalink        Permalink        `yaml:"permalink"`
	RequiredSections RequiredSections `yaml:"required-sections"`
	CVSS             CVSS             `yaml:"cvss"`
	LeakSecret       LeakSecret       `yaml:"leak-secret"`
	LeakPath         LeakPath         `yaml:"leak-path"`
	LeakHost         LeakHost         `yaml:"leak-host"`
	Signature        Signature        `yaml:"signature"`
	SupportLink      SupportLink      `yaml:"support-link"`
	Length           Length           `yaml:"length"`
	Credit           Credit           `yaml:"credit"`
	Overclaim        Overclaim        `yaml:"overclaim"`
}

// Config is the whole file.
type Config struct {
	Rules Rules `yaml:"rules"`
}

// Defaults returns the built-in configuration.
func Defaults() *Config {
	on := func(sev string) Base { return Base{Enabled: true, Severity: sev} }
	return &Config{Rules: Rules{
		Permalink: Permalink{
			Base:            on(Error),
			Hosts:           []string{"github.com", "gitlab.com"},
			OnlyWithLineRef: true,
			FixableRefs:     []string{"main", "master", "HEAD", "develop", "dev", "trunk", "stable", "latest"},
		},
		RequiredSections: RequiredSections{
			Base: on(Error),
			Sections: []Section{
				{Name: "affected version", Headings: []string{"affected", "version", "commit"}},
				{Name: "proof of concept", Headings: []string{"poc", "proof of concept", "reproduc"}},
				{Name: "impact", Headings: []string{"impact"}},
			},
			AcceptBoldLabel: true,
			RequireContent:  true,
		},
		CVSS: CVSS{Base: on(Error)},
		LeakSecret: LeakSecret{
			Base:       on(Error),
			MinEntropy: 4.2,
			MinLength:  32,
		},
		LeakPath: LeakPath{
			Base: on(Warn),
			Patterns: []string{
				`/home/[^/\s]+`,
				`/Users/[^/\s]+`,
				`/root/`,
				`/tmp/`,
				`/var/tmp/`,
				`[A-Za-z]:\\Users\\[^\\\s]+`,
			},
		},
		LeakHost: LeakHost{
			Base:             on(Warn),
			HostnameSuffixes: []string{"internal", "corp", "lan", "intranet", "local", "home.arpa"},
		},
		Signature: Signature{Base: on(Error), Text: SignatureText, AtEnd: true},
		SupportLink: SupportLink{
			Base:     on(Error),
			Mode:     "require",
			Patterns: []string{`(?i)buymeacoffee\.com`, `(?i)buy\s*me\s*a\s*coffee`},
			URL:      "https://buymeacoffee.com/ucsurf",
		},
		Length: Length{Base: on(Warn), MaxLines: 60, MaxChars: 3000},
		Credit: Credit{Base: on(Error), Text: "Ugur Celik (ucsurf)"},
		Overclaim: Overclaim{
			Base: on(Warn),
			Phrases: []string{
				"verified", "confirmed exploitable", "confirmed vulnerable",
				"tested on", "tested against", "fully fixed", "fully patched",
				"all versions affected", "all versions are affected", "affects all versions",
				"every version", "works on every", "works on all",
				"100% reliable", "reliably exploitable",
			},
			EvidenceDistance: 5,
		},
	}}
}

// Entry is the id, description and base settings of a rule, used for listing and toggling.
type Entry struct {
	ID   string
	Desc string
	Base *Base
}

// Entries lists every rule in a stable order.
func (c *Config) Entries() []Entry {
	r := &c.Rules
	return []Entry{
		{"permalink", "file links with line references must point to a full commit sha", &r.Permalink.Base},
		{"required-sections", "affected version, reproduction steps and impact sections are present", &r.RequiredSections.Base},
		{"cvss", "CVSS vector is valid and its score matches the stated severity", &r.CVSS.Base},
		{"leak-secret", "no tokens, private keys or high-entropy strings", &r.LeakSecret.Base},
		{"leak-path", "no local file system paths", &r.LeakPath.Base},
		{"leak-host", "no internal hostnames or private addresses", &r.LeakHost.Base},
		{"signature", "the expected signature block is present (at the end of the report by default)", &r.Signature.Base},
		{"support-link", "Buy Me a Coffee link: require, forbid or off", &r.SupportLink.Base},
		{"length", "report fits roughly one screen", &r.Length.Base},
		{"credit", "credit line is present", &r.Credit.Base},
		{"overclaim", "claims of tested or confirmed work have evidence nearby", &r.Overclaim.Base},
	}
}

// Load reads path on top of the defaults. Unknown keys are an error.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is the user's own --config argument
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("%s: config file is larger than %d bytes", path, maxConfigSize)
	}
	return Parse(data, path)
}

// Parse decodes YAML on top of the defaults.
func Parse(data []byte, name string) (*Config, error) {
	cfg := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return cfg, nil
}

// Validate checks values and compiles every regular expression once.
func (c *Config) Validate() error {
	for _, e := range c.Entries() {
		switch e.Base.Severity {
		case Error, Warn:
		default:
			return fmt.Errorf("rules.%s.severity must be %q or %q, got %q", e.ID, Error, Warn, e.Base.Severity)
		}
	}
	r := &c.Rules
	switch r.SupportLink.Mode {
	case "require", "forbid", "off":
	default:
		return fmt.Errorf("rules.support-link.mode must be require, forbid or off, got %q", r.SupportLink.Mode)
	}
	if r.Length.MaxLines < 0 || r.Length.MaxChars < 0 {
		return errors.New("rules.length limits must not be negative")
	}
	if r.Signature.Regex != "" {
		if _, err := regexp.Compile(r.Signature.Regex); err != nil {
			return fmt.Errorf("rules.signature.regex: bad regular expression: %v", err)
		}
	}
	if r.Overclaim.EvidenceDistance < 0 {
		return errors.New("rules.overclaim.evidence_distance must not be negative")
	}
	if r.LeakSecret.MinEntropy < 0 || r.LeakSecret.MinLength < 0 {
		return errors.New("rules.leak-secret thresholds must not be negative")
	}
	groups := map[string][]string{
		"rules.leak-secret.extra_patterns": r.LeakSecret.ExtraPatterns,
		"rules.leak-secret.allow":          r.LeakSecret.Allow,
		"rules.leak-path.patterns":         r.LeakPath.Patterns,
		"rules.leak-path.allow":            r.LeakPath.Allow,
		"rules.leak-host.extra_patterns":   r.LeakHost.ExtraPatterns,
		"rules.leak-host.allow":            r.LeakHost.Allow,
		"rules.support-link.patterns":      r.SupportLink.Patterns,
	}
	for name, pats := range groups {
		for _, p := range pats {
			if _, err := regexp.Compile(p); err != nil {
				return fmt.Errorf("%s: bad regular expression %q: %v", name, p, err)
			}
		}
	}
	for _, s := range r.RequiredSections.Sections {
		if strings.TrimSpace(s.Name) == "" || len(s.Headings) == 0 {
			return errors.New("rules.required-sections.sections entries need a name and at least one heading word")
		}
	}
	return nil
}
