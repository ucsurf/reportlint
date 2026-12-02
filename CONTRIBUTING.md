# Contributing

```sh
go test -mod=vendor -count=1 ./...
go test -mod=vendor -race ./...
go vet -mod=vendor ./...
gofmt -l cmd internal
make fuzz
```

## Adding or changing a rule

1. Put the check in `internal/lint`, register it in `rules()` in `run.go`, and add its entry to `Config.Entries()` and the defaults in `internal/config`.
2. Add `testdata/rules/<rule-id>/` with at least one `good*.md` (must produce no findings at all) and one `bad*.md` with a `.expect` file listing the expected line numbers, one per finding, `0` for a whole-report finding. A directory named `<rule-id>+<variant>` can carry its own `config.yml`.
3. Add the option to `docs/reportlint.example.yml`. A test fails if it drifts from the defaults.
4. Describe it in the README.

Fixtures use made-up data only. Never paste a real token, path, host or finding. The one fixture that holds fake credentials, `testdata/rules/leak-secret/bad-secrets.md`, is allowlisted in `.gitleaks.toml`; do not widen that list.

## Staying offline

Non-test code must not import `net`, `net/http`, `crypto/tls`, `os/exec`, `plugin` or `syscall`. `net/url` and `net/netip` are allowed because they only parse. `internal/nonet` enforces this.

## Dependencies

The only dependency is `gopkg.in/yaml.v3`, vendored. After changing dependencies run `go mod tidy && go mod vendor` and commit the result.
