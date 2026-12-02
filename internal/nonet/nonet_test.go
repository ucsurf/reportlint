// Package nonet holds the tests that keep reportlint offline. It has no code of its own.
package nonet

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The only net-ish packages the program may link: URL parsing and IP value types.
var allowedNet = map[string]bool{"net/url": true, "net/netip": true}

func forbiddenImport(p string) bool {
	switch p {
	case "net", "os/exec", "plugin", "syscall", "unsafe", "crypto/tls", "os/signal":
		return true
	}
	return (strings.HasPrefix(p, "net/") && !allowedNet[p]) || strings.HasPrefix(p, "golang.org/x/net")
}

// The binary must not link any package that can open a socket, on any platform we ship.
func TestBinaryDoesNotLinkNetworkPackages(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			cmd := exec.Command(goBin, "list", "-mod=vendor", "-deps", "-f", "{{.ImportPath}}", "./cmd/reportlint")
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go list for %s/%s: %v\n%s", goos, goarch, err, out)
			}
			for _, dep := range strings.Fields(string(out)) {
				// os pulls in syscall and friends on its own; only net-capable packages matter here.
				if dep == "syscall" || dep == "unsafe" || dep == "os/signal" {
					continue
				}
				if forbiddenImport(dep) {
					t.Errorf("%s/%s links %s", goos, goarch, dep)
				}
			}
		}
	}
}

// Our own source must not import anything that opens sockets or starts programs.
func TestSourceDoesNotImportNetworkPackages(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		checked++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if forbiddenImport(p) {
				t.Errorf("%s imports %s", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 8 {
		t.Fatalf("only %d source files checked; is the path right?", checked)
	}
}

// On Linux with strace installed, run the real binary over every fixture and
// fail if it so much as calls socket(2) or connect(2).
func TestRunningBinaryMakesNoSocketCalls(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("strace check is Linux only")
	}
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace not installed")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	bin := filepath.Join(t.TempDir(), "reportlint")
	build := exec.Command(goBin, "build", "-mod=vendor", "-o", bin, "./cmd/reportlint")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	trace := filepath.Join(t.TempDir(), "trace.txt")
	// -e signal=none keeps Go's preemption SIGURG out of the log. Without it
	// the file is full of signal lines and looks like a network call.
	cmd := exec.Command(strace, "-f", "-qq", "-e", "trace=socket,connect,bind,sendto,socketpair", "-e", "signal=none", "-o", trace,
		bin, "--no-config", "--format", "sarif", filepath.Join(root, "testdata"))
	cmd.Dir = root
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 { // 1 = findings in the bad fixtures
			t.Fatalf("run: %v", err)
		}
	}
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if hits := socketCalls(data); len(hits) > 0 {
		t.Fatalf("the binary made socket calls:\n%s", strings.Join(hits, "\n"))
	}
}

// socketCalls returns strace lines that are actual socket syscalls, ignoring
// Go runtime SIGURG (and other signals) that strace may still log.
func socketCalls(data []byte) []string {
	var hits []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "--- SIG") || strings.Contains(line, "+++ ") {
			continue
		}
		if strings.Contains(line, "socket(") || strings.Contains(line, "connect(") ||
			strings.Contains(line, "bind(") || strings.Contains(line, "sendto(") ||
			strings.Contains(line, "socketpair(") {
			hits = append(hits, line)
		}
	}
	return hits
}

func TestSocketCallsIgnoresSignals(t *testing.T) {
	log := []byte("4921  --- SIGURG {si_signo=SIGURG, si_code=SI_TKILL, si_pid=4921, si_uid=1001} ---\n" +
		"4925  --- SIGURG {si_signo=SIGURG, si_code=SI_TKILL, si_pid=4921, si_uid=1001} ---\n" +
		"\n")
	if hits := socketCalls(log); len(hits) != 0 {
		t.Fatalf("signal-only log should be clean, got %v", hits)
	}
	real := append(log, []byte("4921  socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3\n")...)
	if hits := socketCalls(real); len(hits) != 1 || !strings.Contains(hits[0], "socket(") {
		t.Fatalf("missed a real call: %v", hits)
	}
}
