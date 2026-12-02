// Package lint holds the rules and the document model they run on.
package lint

import (
	"regexp"
	"strings"
)

// Finding is one problem in one file.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`   // 1-based; 0 means the whole file
	Column   int    `json:"column"` // 1-based, in characters; 0 when unknown
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// Heading is a markdown heading, or a bold label used as one.
type Heading struct {
	Line    int // 0-based index into Lines
	Level   int // 1-6 for headings, 7 for bold labels
	Text    string
	Inline  string // text after a bold label on the same line
	EndLine int    // 0-based index of the last line of the section body, inclusive
}

// Fence is a fenced code block. Start and End are 0-based line indexes of the fence lines.
type Fence struct{ Start, End int }

// Document is a report split into lines with the structure the rules need.
type Document struct {
	Text     string
	Lines    []string // no line terminators
	InFence  []bool   // true for fence lines and the lines between them
	Fences   []Fence
	Headings []Heading

	runeIdx map[int][]int32 // lazily built byte offset to column maps for lines with non-ASCII text
}

var (
	atxRe      = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$`)
	setextRe   = regexp.MustCompile(`^ {0,3}(=+|-+)[ \t]*$`)
	boldRe     = regexp.MustCompile(`^\s{0,3}(?:\*\*|__)([^*_]{1,60}?)(?:\*\*|__)[ \t]*:?[ \t]*(.*)$`)
	boldColRe  = regexp.MustCompile(`^\s{0,3}(?:\*\*|__)([^*_]{1,60}?):(?:\*\*|__)[ \t]*(.*)$`)
	fenceOpen  = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})")
	listLineRe = regexp.MustCompile(`^\s*([-*+]|\d+[.)])\s`)
)

// Parse builds a Document. Line endings may be \n or \r\n.
func Parse(text string) *Document {
	d := &Document{Text: text}
	raw := strings.Split(text, "\n")
	if len(raw) > 0 && raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	d.Lines = make([]string, len(raw))
	for i, l := range raw {
		d.Lines[i] = strings.TrimSuffix(l, "\r")
	}
	d.InFence = make([]bool, len(d.Lines))

	open := -1
	var marker string
	for i, l := range d.Lines {
		if open >= 0 {
			d.InFence[i] = true
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, marker[:1]) && len(strings.TrimLeft(t, marker[:1])) == 0 && len(t) >= len(marker) {
				d.Fences = append(d.Fences, Fence{open, i})
				open = -1
			}
			continue
		}
		if m := fenceOpen.FindStringSubmatch(l); m != nil {
			open, marker = i, m[1]
			d.InFence[i] = true
		}
	}
	if open >= 0 { // unterminated fence runs to the end
		d.Fences = append(d.Fences, Fence{open, len(d.Lines) - 1})
	}

	for i, l := range d.Lines {
		if d.InFence[i] {
			continue
		}
		if m := atxRe.FindStringSubmatch(l); m != nil {
			d.Headings = append(d.Headings, Heading{Line: i, Level: len(m[1]), Text: m[2]})
			continue
		}
		if i+1 < len(d.Lines) && !d.InFence[i+1] && strings.TrimSpace(l) != "" && !listLineRe.MatchString(l) &&
			(i == 0 || strings.TrimSpace(d.Lines[i-1]) == "") {
			if m := setextRe.FindStringSubmatch(d.Lines[i+1]); m != nil {
				lvl := 2
				if m[1][0] == '=' {
					lvl = 1
				}
				d.Headings = append(d.Headings, Heading{Line: i, Level: lvl, Text: strings.TrimSpace(l)})
				continue
			}
		}
		if m := boldColRe.FindStringSubmatch(l); m != nil {
			d.Headings = append(d.Headings, Heading{Line: i, Level: 7, Text: strings.TrimSpace(m[1]), Inline: strings.TrimSpace(m[2])})
		} else if m := boldRe.FindStringSubmatch(l); m != nil {
			d.Headings = append(d.Headings, Heading{Line: i, Level: 7, Text: strings.TrimSpace(m[1]), Inline: strings.TrimSpace(m[2])})
		}
	}
	for i := range d.Headings {
		end := len(d.Lines) - 1
		for j := i + 1; j < len(d.Headings); j++ {
			if d.Headings[j].Level <= d.Headings[i].Level {
				end = d.Headings[j].Line - 1
				break
			}
		}
		d.Headings[i].EndLine = end
	}
	return d
}

// col converts a byte offset in line i to a 1-based column counted in
// characters. Lines that are plain ASCII need no lookup; others build a map once.
func (d *Document) col(i, byteOff int) int {
	line := d.Lines[i]
	if byteOff > len(line) {
		byteOff = len(line)
	}
	if byteOff < 0 {
		byteOff = 0
	}
	if m, ok := d.runeIdx[i]; ok {
		return int(m[byteOff]) + 1
	}
	ascii := true
	for j := 0; j < len(line); j++ {
		if line[j] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return byteOff + 1
	}
	m := make([]int32, len(line)+1)
	n := int32(0)
	for j := range line {
		m[j] = n
		n++
	}
	// Continuation bytes map to the character they belong to.
	for j := 1; j <= len(line); j++ {
		if j == len(line) || line[j]&0xC0 != 0x80 {
			continue
		}
		m[j] = m[j-1]
	}
	m[len(line)] = n
	if d.runeIdx == nil {
		d.runeIdx = map[int][]int32{}
	}
	d.runeIdx[i] = m
	return int(m[byteOff]) + 1
}
