// Package cli implements the reportlint command line.
package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ucsurf/reportlint/internal/config"
	"github.com/ucsurf/reportlint/internal/lint"
	"github.com/ucsurf/reportlint/internal/output"
)

// Version is set at build time with -ldflags "-X github.com/ucsurf/reportlint/internal/cli.Version=...".
var Version = "0.1.0"

// Exit codes.
const (
	ExitClean = 0
	ExitError = 1
	ExitUsage = 2
)

// maxReportSize bounds what one report file may weigh.
const maxReportSize = 1 << 20

const usage = `reportlint checks security disclosure reports written in markdown. It never uses the network.

Usage:
  reportlint [flags] FILE|DIR|- ...

Flags:
  --config FILE        config file (default: ./.reportlint.yml if present)
  --no-config          ignore any config file and use the defaults
  --format FORMAT      text (default), json or sarif
  -o, --output FILE    write the result to FILE instead of stdout
  --strict             exit 1 on warnings as well as errors
  --fix                rewrite unpinned file links to permalinks (needs --sha or a sha in the report)
  --sha SHA            full commit sha for --fix; or owner/repo=SHA, repeatable
  --disable RULES      comma-separated rule ids to turn off for this run
  --support-link MODE  require, forbid or off (overrides the config)
  --list-rules         print the rule ids and exit
  --version            print the version and exit

A directory is searched for *.md files. "-" reads one report from stdin.
Exit codes: 0 clean, 1 errors found (or warnings with --strict), 2 usage or I/O error.
`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// Run executes the command and returns the exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsx := flag.NewFlagSet("reportlint", flag.ContinueOnError)
	fsx.SetOutput(io.Discard)
	var (
		cfgPath, format, outPath, disable, support string
		noConfig, strict, doFix, list, ver         bool
		shas                                       listFlag
	)
	fsx.StringVar(&cfgPath, "config", "", "")
	fsx.BoolVar(&noConfig, "no-config", false, "")
	fsx.StringVar(&format, "format", "text", "")
	fsx.StringVar(&outPath, "output", "", "")
	fsx.StringVar(&outPath, "o", "", "")
	fsx.BoolVar(&strict, "strict", false, "")
	fsx.BoolVar(&doFix, "fix", false, "")
	fsx.Var(&shas, "sha", "")
	fsx.StringVar(&disable, "disable", "", "")
	fsx.StringVar(&support, "support-link", "", "")
	fsx.BoolVar(&list, "list-rules", false, "")
	fsx.BoolVar(&ver, "version", false, "")

	// Flags may come before or after the files. Everything after "--" is a file.
	var paths []string
	rest := args
	for i, a := range args {
		if a == "--" {
			rest, paths = args[:i], append(paths, args[i+1:]...)
			break
		}
	}
	for len(rest) > 0 {
		if err := fsx.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(stdout, usage)
				return ExitClean
			}
			fmt.Fprintf(stderr, "reportlint: %v\n\n%s", err, usage)
			return ExitUsage
		}
		rest = fsx.Args()
		if len(rest) > 0 {
			paths = append(paths, rest[0])
			rest = rest[1:]
		}
	}

	if ver {
		fmt.Fprintf(stdout, "reportlint %s\n", Version)
		return ExitClean
	}
	cfg, code := loadConfig(cfgPath, noConfig, stderr)
	if cfg == nil {
		return code
	}
	if list {
		for _, e := range cfg.Entries() {
			fmt.Fprintf(stdout, "%-18s %-5s %s\n", e.ID, e.Base.Severity, e.Desc)
		}
		return ExitClean
	}
	if disable != "" {
		ids := map[string]*config.Base{}
		for _, e := range cfg.Entries() {
			ids[e.ID] = e.Base
		}
		for _, id := range strings.Split(disable, ",") {
			id = strings.TrimSpace(id)
			b, ok := ids[id]
			if !ok {
				fmt.Fprintf(stderr, "reportlint: unknown rule %q (see --list-rules)\n", id)
				return ExitUsage
			}
			b.Enabled = false
		}
	}
	if support != "" {
		cfg.Rules.SupportLink.Mode = support
		if err := cfg.Validate(); err != nil {
			fmt.Fprintf(stderr, "reportlint: --support-link: %v\n", err)
			return ExitUsage
		}
	}
	switch format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "reportlint: unknown --format %q (use text, json or sarif)\n", format)
		return ExitUsage
	}
	if len(paths) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	shaMap, err := parseShas(shas)
	if err != nil {
		fmt.Fprintf(stderr, "reportlint: %v\n", err)
		return ExitUsage
	}

	files, err := expand(paths)
	if err != nil {
		fmt.Fprintf(stderr, "reportlint: %v\n", err)
		return ExitUsage
	}
	if doFix {
		for _, f := range files {
			if f == "-" {
				fmt.Fprintln(stderr, "reportlint: --fix cannot be used with stdin")
				return ExitUsage
			}
		}
	}

	rep := &output.Report{Version: Version}
	for _, f := range files {
		text, err := readReport(f, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "reportlint: %v\n", err)
			return ExitUsage
		}
		name := f
		if f == "-" {
			name = "<stdin>"
		}
		if doFix {
			fr := lint.Fix(text, cfg, shaMap)
			for _, s := range fr.Skipped {
				fmt.Fprintf(stderr, "%s:%d: not fixed: %s (%s)\n", name, s.Line, s.Reason, s.Link)
			}
			if len(fr.Changes) > 0 {
				if err := writeFileAtomic(f, []byte(fr.Text)); err != nil {
					fmt.Fprintf(stderr, "reportlint: %v\n", err)
					return ExitUsage
				}
				for _, c := range fr.Changes {
					fmt.Fprintf(stderr, "%s:%d: fixed %s -> %s\n", name, c.Line, c.From, c.To)
				}
				text = fr.Text
			}
		}
		res := lint.Run(lint.Parse(text), cfg)
		for _, fd := range res.Findings {
			fd.File = name
			rep.Findings = append(rep.Findings, fd)
		}
		rep.Suppressed += res.Suppressed
		rep.Files = append(rep.Files, name)
	}

	var buf bytes.Buffer
	switch format {
	case "json":
		err = output.JSON(&buf, rep)
	case "sarif":
		err = output.SARIF(&buf, rep, cfg)
	default:
		err = output.Text(&buf, rep)
	}
	if err == nil {
		if outPath != "" {
			err = writeFileAtomic(outPath, buf.Bytes())
		} else {
			_, err = stdout.Write(buf.Bytes())
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "reportlint: %v\n", err)
		return ExitUsage
	}
	errs, warns := rep.Counts()
	if errs > 0 || (strict && warns > 0) {
		return ExitError
	}
	return ExitClean
}

func loadConfig(path string, none bool, stderr io.Writer) (*config.Config, int) {
	if none {
		return config.Defaults(), ExitClean
	}
	if path == "" {
		for _, n := range []string{config.FileName, config.AltFileName} {
			if _, err := os.Stat(n); err == nil {
				path = n
				break
			}
		}
	}
	if path == "" {
		return config.Defaults(), ExitClean
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "reportlint: %v\n", err)
		return nil, ExitUsage
	}
	return cfg, ExitClean
}

func parseShas(in []string) (map[string]string, error) {
	m := map[string]string{}
	for _, s := range in {
		key, sha := "", s
		if k, v, ok := strings.Cut(s, "="); ok {
			key, sha = strings.ToLower(k), v
		}
		if len(sha) != 40 && len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("--sha %q is not a full lowercase hex commit sha", s)
		}
		m[key] = sha
	}
	return m, nil
}

// expand turns arguments into report files. Directories are walked for *.md
// files; symbolic links found while walking are skipped.
func expand(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		if p == "-" {
			out = append(out, p)
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if !d.IsDir() && (strings.HasSuffix(strings.ToLower(path), ".md") || strings.HasSuffix(strings.ToLower(path), ".markdown")) {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no markdown files found")
	}
	return out, nil
}

func readReport(path string, stdin io.Reader) (string, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- the user names the report to lint
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxReportSize+1))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > maxReportSize {
		return "", fmt.Errorf("%s: larger than %d bytes, not a report", path, maxReportSize)
	}
	return string(data), nil
}

// writeFileAtomic writes next to the target and renames, keeping the old mode.
// A symbolic link is resolved first so the link itself is not replaced.
func writeFileAtomic(path string, data []byte) (err error) {
	if real, e := filepath.EvalSymlinks(path); e == nil {
		path = real
	}
	mode := os.FileMode(0o600)
	if st, e := os.Stat(path); e == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reportlint-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(name, mode); err != nil {
		return err
	}
	return os.Rename(name, path)
}
