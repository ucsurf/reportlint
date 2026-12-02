// Package cvss parses CVSS vector strings and computes base scores offline.
//
// CVSS 3.0 and 3.1 vectors are validated and scored. CVSS 4.0 vectors are
// validated only: the 4.0 score needs the macro-vector lookup table, which this
// package does not carry.
package cvss

import (
	"fmt"
	"math"
	"strings"
)

// Vector is a parsed CVSS vector.
type Vector struct {
	Version string // "3.0", "3.1" or "4.0"
	Metrics map[string]string
}

type metricSpec struct {
	key    string
	values string // allowed single-letter values, or comma separated words for 4.0 "U"
	base   bool
}

var spec3 = []metricSpec{
	{"AV", "NALP", true}, {"AC", "LH", true}, {"PR", "NLH", true}, {"UI", "NR", true},
	{"S", "UC", true}, {"C", "HLN", true}, {"I", "HLN", true}, {"A", "HLN", true},
	{"E", "XUPFH", false}, {"RL", "XOTWU", false}, {"RC", "XURC", false},
	{"CR", "XLMH", false}, {"IR", "XLMH", false}, {"AR", "XLMH", false},
	{"MAV", "XNALP", false}, {"MAC", "XLH", false}, {"MPR", "XNLH", false}, {"MUI", "XNR", false},
	{"MS", "XUC", false}, {"MC", "XNLH", false}, {"MI", "XNLH", false}, {"MA", "XNLH", false},
}

var spec4 = []metricSpec{
	{"AV", "NALP", true}, {"AC", "LH", true}, {"AT", "NP", true}, {"PR", "NLH", true},
	{"UI", "NPA", true}, {"VC", "HLN", true}, {"VI", "HLN", true}, {"VA", "HLN", true},
	{"SC", "HLN", true}, {"SI", "HLN", true}, {"SA", "HLN", true},
	{"E", "XAPU", false}, {"CR", "XHML", false}, {"IR", "XHML", false}, {"AR", "XHML", false},
	{"MAV", "XNALP", false}, {"MAC", "XLH", false}, {"MAT", "XNP", false}, {"MPR", "XNLH", false},
	{"MUI", "XNPA", false}, {"MVC", "XHLN", false}, {"MVI", "XHLN", false}, {"MVA", "XHLN", false},
	{"MSC", "XHLN", false}, {"MSI", "XSHLN", false}, {"MSA", "XSHLN", false},
	{"S", "XNP", false}, {"AU", "XNY", false}, {"R", "XAUI", false}, {"V", "XDC", false},
	{"RE", "XLMH", false}, {"U", "X", false}, // U is checked by name below
}

var ratings4U = map[string]bool{"X": true, "Clear": true, "Green": true, "Amber": true, "Red": true}

// Parse validates s and returns the vector. The error lists the first problem.
func Parse(s string) (*Vector, error) {
	parts := strings.Split(s, "/")
	head := parts[0]
	if !strings.HasPrefix(head, "CVSS:") {
		return nil, fmt.Errorf("vector must start with CVSS:3.1/, CVSS:3.0/ or CVSS:4.0/")
	}
	ver := strings.TrimPrefix(head, "CVSS:")
	var spec []metricSpec
	switch ver {
	case "3.0", "3.1":
		spec = spec3
	case "4.0":
		spec = spec4
	default:
		return nil, fmt.Errorf("unsupported CVSS version %q (expected 3.0, 3.1 or 4.0)", ver)
	}
	known := map[string]metricSpec{}
	for _, m := range spec {
		known[m.key] = m
	}
	v := &Vector{Version: ver, Metrics: map[string]string{}}
	for _, p := range parts[1:] {
		if p == "" {
			return nil, fmt.Errorf("empty metric (stray or trailing slash)")
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return nil, fmt.Errorf("metric %q is not in KEY:VALUE form", p)
		}
		k, val := kv[0], kv[1]
		m, ok := known[k]
		if !ok {
			return nil, fmt.Errorf("unknown metric %q for CVSS %s", k, ver)
		}
		if _, dup := v.Metrics[k]; dup {
			return nil, fmt.Errorf("metric %s appears twice", k)
		}
		if ver == "4.0" && k == "U" {
			if !ratings4U[val] {
				return nil, fmt.Errorf("invalid value %q for metric U", val)
			}
		} else if len(val) != 1 || !strings.Contains(m.values, val) {
			return nil, fmt.Errorf("invalid value %q for metric %s (allowed: %s)", val, k, allowed(m.values))
		}
		v.Metrics[k] = val
	}
	var missing []string
	for _, m := range spec {
		if m.base {
			if _, ok := v.Metrics[m.key]; !ok {
				missing = append(missing, m.key)
			}
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing base metric(s): %s", strings.Join(missing, ", "))
	}
	return v, nil
}

func allowed(v string) string {
	return strings.Join(strings.Split(v, ""), ", ")
}

// CanScore reports whether BaseScore works for this version.
func (v *Vector) CanScore() bool { return v.Version == "3.0" || v.Version == "3.1" }

// BaseScore returns the CVSS 3.x base score. Temporal and environmental
// metrics are ignored.
func (v *Vector) BaseScore() (float64, error) {
	if !v.CanScore() {
		return 0, fmt.Errorf("base score is not computed for CVSS %s", v.Version)
	}
	m := v.Metrics
	changed := m["S"] == "C"
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if changed {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if changed {
			pr = 0.5
		}
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	iss := 1 - (1-cia[m["C"]])*(1-cia[m["I"]])*(1-cia[m["A"]])
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, nil
	}
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundUp(math.Min(impact+expl, 10)), nil
}

// roundUp is the CVSS 3.1 Roundup function. 3.0 used a plain ceiling; the
// 3.1 version only differs by avoiding floating point noise, so it is used for both.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return float64(i/10000+1) / 10.0
}

// Rating maps a score to its qualitative severity name.
func Rating(score float64) string {
	switch {
	case score <= 0:
		return "None"
	case score < 4.0:
		return "Low"
	case score < 7.0:
		return "Medium"
	case score < 9.0:
		return "High"
	default:
		return "Critical"
	}
}
