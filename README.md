# reportlint

reportlint checks a security disclosure report before you send it. You point it at a markdown file and it tells you what a maintainer would have to ask you about: a file link that points at a branch, a missing proof of concept, a CVSS score that does not match the vector, a token or a `/home/you/...` path that slipped into the PoC.

It runs offline. It never opens a network connection, and a test checks that the program does not link any package that could. It reads the markdown files you name, plus an optional config file, and nothing else.

It is a single Go binary and also a GitHub Action.

## Demo

A report that passes (`testdata/demo/report.md`):

````markdown
# Path traversal in examplelib archive extraction

## Summary

`examplelib.archive.extract()` writes files outside the target directory when an archive member name contains `../`.

## Affected version

examplelib 2.4.1, commit `0123456789abcdef0123456789abcdef01234567`.

## Details

The member name is joined to the output directory without a check
([archive.py#L42-L58](https://github.com/example-org/examplelib/blob/0123456789abcdef0123456789abcdef01234567/src/examplelib/archive.py#L42-L58)).

## Reproduction

```sh
python make_archive.py evil.tar
python -c "import examplelib.archive as a; a.extract('evil.tar', 'out')"
ls ..
```

Output:

```text
pwned.txt
```

## Impact

A crafted archive can overwrite files the process may write to, for example a startup script in the user's profile.

## Severity

CVSS 3.1: 6.5 Medium. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`

— Ugur Celik (ucsurf) · https://uc.surf
We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf
````

```text
$ reportlint testdata/demo/report.md
reportlint: no problems found in 1 file
```

A draft with the usual mistakes (`testdata/demo/draft.md`):

````markdown
# Path traversal in examplelib

## Summary

Confirmed exploitable: `examplelib.archive.extract()` writes files outside the target directory. All versions affected.

## Reproduction

I ran this in /home/alice/work/examplelib against 10.0.4.12:

```sh
python make_archive.py evil.tar
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
python -c "import examplelib.archive as a; a.extract('evil.tar', '/tmp/out')"
```

The bug is here:
https://github.com/example-org/examplelib/blob/main/src/examplelib/archive.py#L42-L58

## Severity

CVSS 3.1: 9.8 Critical. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`

Thanks!
````

```text
$ reportlint testdata/demo/draft.md
testdata/demo/draft.md: error [required-sections] missing the "affected version" section (accepted heading words: affected, version, commit)
testdata/demo/draft.md: error [required-sections] missing the "impact" section (accepted heading words: impact)
testdata/demo/draft.md: error [signature] expected signature not found at the end of the report; it must match rules.signature exactly (text or regex)
testdata/demo/draft.md: error [support-link] required support link https://buymeacoffee.com/ucsurf is missing
testdata/demo/draft.md: error [credit] credit line "Ugur Celik (ucsurf)" not found (the match is exact, including case)
testdata/demo/draft.md:5:1: warn [overclaim] "Confirmed exploitable" claims work that is not shown; add the PoC output next to it or reword
testdata/demo/draft.md:5:98: warn [overclaim] "All versions affected" claims work that is not shown; add the PoC output next to it or reword
testdata/demo/draft.md:9:15: warn [leak-path] local file system path "/home/alice"; replace it with a neutral path
testdata/demo/draft.md:9:51: warn [leak-host] private IP address "10.0.4.12"; internal details do not belong in a report to another project
testdata/demo/draft.md:13:26: error [leak-secret] possible AWS access key id (AKIA…(20 chars)); remove or replace it with a placeholder
testdata/demo/draft.md:14:67: warn [leak-path] local file system path "/tmp/"; replace it with a neutral path
testdata/demo/draft.md:18:1: error [permalink] file link is pinned to "main", which can move; link to the full 40-character commit sha instead
testdata/demo/draft.md:22:26: error [cvss] vector computes to a base score of 6.5 (Medium); the report states 9.8

reportlint: 8 errors, 5 warnings in 1 file
```

The exit code is 1 because of the errors. The warnings alone would exit 0, unless you pass `--strict`.

`--fix` rewrites branch links to permalinks when you give it the commit sha. It does not look the sha up:

```text
$ reportlint --fix --sha 0123456789abcdef0123456789abcdef01234567 draft.md
draft.md:18: fixed https://github.com/example-org/examplelib/blob/main/src/examplelib/archive.py#L42-L58 -> https://github.com/example-org/examplelib/blob/0123456789abcdef0123456789abcdef01234567/src/examplelib/archive.py#L42-L58
```

The same findings as JSON (`--format json`), here the permalink one:

```json
{
  "file": "testdata/demo/draft.md",
  "line": 18,
  "column": 1,
  "rule": "permalink",
  "severity": "error",
  "message": "file link is pinned to \"main\", which can move; link to the full 40-character commit sha instead"
}
```

## Install

Pre-built archives for linux, darwin and windows (amd64 and arm64) are on the [Releases](https://github.com/ucsurf/reportlint/releases) page, with SHA256SUMS.

To build from source you need Go 1.27 or newer:

```sh
git clone https://github.com/ucsurf/reportlint
cd reportlint
go build -mod=vendor -trimpath -o reportlint ./cmd/reportlint
```

The dependency (`gopkg.in/yaml.v3`) is vendored, so the build needs no network either. `go test ./...` runs the tests.

## Usage

```sh
reportlint report.md
reportlint reports/                         # every *.md under the directory
reportlint --format sarif -o out.sarif report.md
reportlint --strict report.md               # warnings also exit 1
reportlint --fix --sha <full-sha> report.md
cat report.md | reportlint -
```

Flags can come before or after the files.

| Flag | What it does |
| --- | --- |
| `--config FILE` | Use this config. Without it, `./.reportlint.yml` (or `.yaml`) is used if it exists. |
| `--no-config` | Ignore config files and use the defaults. |
| `--format text\|json\|sarif` | Output format. Default `text`. |
| `-o, --output FILE` | Write the result to a file instead of stdout. |
| `--strict` | Exit 1 on warnings too. |
| `--fix` | Rewrite unpinned file links. See below. |
| `--sha SHA` | Full commit sha for `--fix`. `owner/repo=SHA` sets it for one repository. Repeatable. |
| `--disable a,b` | Turn off rules for this run. |
| `--support-link MODE` | `require`, `forbid` or `off`. Overrides the config. |
| `--list-rules` | Print the rule ids with their severity. |

Exit codes: `0` nothing at error level, `1` at least one error (or a warning with `--strict`), `2` bad usage, an unreadable file or a bad config. Reports over 1 MiB are refused.

Text output is `file:line:column: severity [rule] message`. A finding about the whole report (a missing section, say) has no line number. JSON has `file`, `line`, `column`, `rule`, `severity` and `message` for each finding, and a summary. SARIF 2.1.0 is meant for GitHub code scanning; findings about the whole report are placed on line 1 because code scanning needs a location.

## Rules

Every rule has an id, a severity (`error` or `warn`) and an `enabled` switch.

```text
permalink          error file links with line references must point to a full commit sha
required-sections  error affected version, reproduction steps and impact sections are present
cvss               error CVSS vector is valid and its score matches the stated severity
leak-secret        error no tokens, private keys or high-entropy strings
leak-path          warn  no local file system paths
leak-host          warn  no internal hostnames or private addresses
signature          error the expected signature block is present (at the end of the report by default)
support-link       error Buy Me a Coffee link: require, forbid or off
length             warn  report fits roughly one screen
credit             error credit line is present
overclaim          warn  claims of tested or confirmed work have evidence nearby
```

**permalink.** A GitHub or GitLab file link with a line reference (`#L42`, `#L42-L58`) must use a full 40-character commit sha, not a branch, a tag or a short sha. Links without a line reference are left alone unless you set `only_with_line_ref: false`.

**required-sections.** There has to be a heading for the affected version or commit, for the proof of concept or reproduction steps, and for the impact. A heading matches when it contains one of the listed words, ignoring case, so `## Steps to reproduce` and `## Affected versions` both pass. A bold label such as `**Impact:**` counts too. A heading with nothing under it does not count. All the names and words are configurable.

**cvss.** Every `CVSS:3.0/`, `CVSS:3.1/` and `CVSS:4.0/` vector must be syntactically valid: known metrics, valid values, no duplicates, all base metrics present. A string like `AV:N/AC:L/...` without the prefix is an error. For 3.x the base score is computed and compared with a score or a severity word (`Low`, `Medium`, `High`, `Critical`) written within about 120 characters of the vector on the same line, or on the line above or below if that line mentions severity, score or CVSS. The vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` is 6.5, so "High" next to it is an error. For 4.0 the vector is validated, but the score is not computed (see Limits). If a report states both a 4.0 score and a label, those two are compared with each other.

**leak-secret.** Private key headers, AWS keys, GitHub, GitLab, Slack, Stripe, Google, npm, PyPI, SendGrid, OpenAI-style and similar tokens, JSON web tokens, passwords in URLs, `api_key = ...` style assignments with a real-looking value, bearer tokens, and long high-entropy strings (32 characters or more, at least 4.2 bits per character, containing letters and digits). Pure hex strings are skipped because they look like commit hashes. Placeholders such as `<your token>`, `YOUR_API_KEY_HERE` and `$(cat token)` are skipped. The message shows only the first four characters, so the lint output does not copy the secret into your CI log.

**leak-path.** `/home/NAME`, `/Users/NAME`, `/root/`, `/tmp/`, `/var/tmp/` and `C:\Users\NAME`. This is a warning by default, since `/tmp/` is often just where a PoC writes its file. Use `allow` to ignore specific paths.

**leak-host.** Private IPv4 addresses (10/8, 172.16/12, 192.168/16, 100.64/10) and hostnames ending in `.internal`, `.corp`, `.lan`, `.intranet`, `.local` or `.home.arpa`. Loopback, `localhost` and documentation addresses are fine. Add your own names with `extra_patterns`.

**signature.** The report has to end with the signature text from the config. See [Signature and support link](#signature-and-support-link).

**support-link.** Whether the Buy Me a Coffee link has to be there, must not be there, or is not checked. See below.

**length.** At most 60 lines and 3000 characters by default, which is about one screen. Set a limit to `0` to turn it off.

**credit.** The report must contain `Ugur Celik (ucsurf)`, matched exactly, including case.

**overclaim.** Flags phrases that say work was done, such as "verified", "confirmed exploitable", "tested on", "fully fixed" and "all versions affected". A phrase is fine when a code block starts or ends within 5 lines of it (the PoC or its output), when it sits inside a code block, or when it is negated ("not verified"). The phrase list and the distance are configurable. This is a heuristic and it only warns.

## Signature and support link

The defaults are ucsurf's own house style. If you are not ucsurf, change them.

The default signature is this text, at the end of the report:

```text
— Ugur Celik (ucsurf) · https://uc.surf
We find and report security issues in open source before attackers do. If our work helped you, a small contribution keeps it going and makes the internet a little safer for everyone: https://buymeacoffee.com/ucsurf
```

The match is exact. The em dash and the middle dot are the literal characters. Only whitespace before and after is ignored, and the two parts may be separated by one line break or by ` / ` on one line. Anything after it, even one more line of text, fails the rule.

To use your own signature, set `rules.signature.text`:

```yaml
rules:
  signature:
    text: "Reported by Jane Doe <jane@example.org>"
    at_end: true
```

For a looser check use `regex`, which is matched against the whole report and replaces `text`. To not check a signature at all, set `enabled: false`.

`support-link` has three modes:

- `require` (the default): the report has to contain the URL in `rules.support-link.url`, `https://buymeacoffee.com/ucsurf` by default. The default signature contains it, so with the defaults both rules pass together.
- `forbid`: the report must not mention buymeacoffee.com or "Buy Me a Coffee". Use this when the report goes to a project that has nothing to do with your funding page. If you use `forbid`, also change the signature, because the default one contains the link.
- `off`: not checked.

```yaml
rules:
  support-link:
    mode: forbid
  signature:
    text: "Reported by Jane Doe <jane@example.org>"
  credit:
    text: "Jane Doe"
```

## Fixing permalinks

`--fix` replaces the ref in an unpinned link with a commit sha and writes the file back. It only uses a sha that it was given or that is already in the report. It never fetches anything.

The sha comes from, in this order: `--sha owner/repo=SHA` for that repository, a plain `--sha SHA`, or the one pinned sha already used in permalinks to the same repository in the report. If a report has two different pinned shas for a repository, it does not guess.

It only rewrites refs it can recognise: `main`, `master`, `HEAD`, `develop`, `dev`, `trunk`, `stable`, `latest` (the `fixable_refs` list), version tags like `v2.4.1`, and an abbreviated sha that is a prefix of the sha you gave. A branch like `feature/login` is left alone and reported, because a ref can contain slashes and the link does not say where it ends. Line endings in the file are kept. Check the result with `git diff`. A rewritten link points at the sha you supplied, so make sure it is the commit the line numbers refer to.

## Ignoring a finding

Put an HTML comment on the line before, or on the same line:

```markdown
<!-- reportlint-ignore leak-path -->
Run `cp poc.bin /tmp/poc.bin` first.
```

`<!-- reportlint-ignore -->` with no rule id ignores every rule on that line and the next. `<!-- reportlint-ignore-file leak-host -->` ignores a rule for the whole file. The number of ignored findings is printed at the end of the text output and included in the JSON summary.

## Config

Config is `.reportlint.yml` in the directory you run reportlint from, or the file given with `--config`. Anything you do not set keeps its default. Unknown keys are an error, so a typo does not silently turn a rule off. [docs/reportlint.example.yml](docs/reportlint.example.yml) lists every option with its default value; a test keeps it in sync with the code.

Common changes:

```yaml
rules:
  length:
    max_lines: 120          # 0 turns the limit off
    max_chars: 6000
  leak-path:
    severity: error
    allow: ['^/tmp/poc-']   # regular expressions matched against the flagged text
  required-sections:
    sections:
      - name: impact
        headings: [impact, consequences]
  overclaim:
    enabled: false
```

Regular expressions use Go's RE2 syntax, so a pattern cannot cause catastrophic backtracking.

## GitHub Action

```yaml
name: lint reports
on: [pull_request]
permissions:
  contents: read
jobs:
  reportlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: ucsurf/reportlint@v0.1.0
        with:
          paths: reports/
          strict: "true"
```

Pin the action to a commit sha if you want the strictest setup. It builds the program from the action's own checkout (vendored dependency, no download), then runs it.

| Input | Default | Meaning |
| --- | --- | --- |
| `paths` | required | Files or directories, separated by spaces or newlines. |
| `config` | empty | Config file. Empty uses `./.reportlint.yml` if present. |
| `format` | `text` | `text`, `json` or `sarif`. |
| `output` | empty | Write the result to this file. |
| `strict` | `false` | Fail on warnings too. |
| `disable` | empty | Comma-separated rule ids to skip. |

Output `exit-code` is 0, 1 or 2. With `format: text` the result also goes to the job summary.

To send findings to GitHub code scanning:

```yaml
      - uses: ucsurf/reportlint@v0.1.0
        continue-on-error: true
        with:
          paths: reports/
          format: sarif
          output: reportlint.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: reportlint.sarif
```

The upload step needs `security-events: write`.

## Limits

- CVSS 4.0 vectors are checked for syntax only. The 4.0 score comes from a large lookup table that reportlint does not include, so it does not compute it.
- For CVSS 3.x only the base score is computed. Temporal and environmental metrics are accepted and ignored.
- The secret check is pattern and entropy based. It will miss some secrets and flag some harmless strings. Use `allow` for the second case. It is a last check, not a replacement for reading the report.
- The overclaim check does not understand sentences. It looks at phrases and at how close a code block is.
- The signature and credit defaults are for ucsurf. Replace them in your config.
- To stay fast on hostile input, at most 200 matches of one pattern are examined per line, and one rule lists at most 500 findings per file. Real reports are nowhere near that.
- Markdown is read line by line. Headings, fenced code blocks and `**Bold:**` labels are understood; indented code blocks and HTML are not.

## Development

```sh
go test -mod=vendor ./...
go vet -mod=vendor ./...
```

Every rule has fixtures under `testdata/rules/<rule>/`: files named `good*.md` must produce no findings at all, files named `bad*.md` must produce the lines listed in the matching `.expect` file. All fixture data is made up.

`internal/nonet` keeps the program offline. It checks that the binary does not link `net`, `net/http`, `crypto/tls` or `os/exec` for any platform we build for, that no source file imports them, and, where `strace` is installed, that running the binary over every fixture makes no `socket` or `connect` call.

## License

Apache-2.0. See [LICENSE](LICENSE).

If this tool helps you, you can support the work on [Buy Me a Coffee](https://buymeacoffee.com/ucsurf).
