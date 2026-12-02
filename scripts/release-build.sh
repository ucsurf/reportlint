#!/usr/bin/env bash
# Build release archives.
# One pair: GOOS=linux GOARCH=amd64 scripts/release-build.sh 0.1.0 outdir
# All six:  scripts/release-build.sh 0.1.0 outdir
set -euo pipefail

cd "$(dirname "$0")/.."

version="${1:-0.1.0}"
version="${version#v}"
out="${2:-dist}"
mkdir -p "$out"
out=$(cd "$out" && pwd)

pack_windows() {
  local work="$1" dest="$2" bin="$3"
  if command -v zip >/dev/null 2>&1; then
    (cd "$work" && zip -q "$dest" "$bin")
    return
  fi
  python3 -c 'import sys, zipfile; from pathlib import Path
work, dest, bin = sys.argv[1:4]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(Path(work) / bin, bin)
' "$work" "$dest" "$bin"
}

build_one() {
  local goos="$1"
  local goarch="$2"
  local ext=""
  if [ "$goos" = "windows" ]; then
    ext=".exe"
  fi
  local work
  work=$(mktemp -d)
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -mod=vendor \
    -ldflags "-s -w -X github.com/ucsurf/reportlint/internal/cli.Version=${version}" \
    -o "${work}/reportlint${ext}" ./cmd/reportlint
  local name="reportlint_${version}_${goos}_${goarch}"
  if [ "$goos" = "windows" ]; then
    pack_windows "$work" "${out}/${name}.zip" "reportlint${ext}"
  else
    tar -C "$work" -czf "${out}/${name}.tar.gz" "reportlint${ext}"
  fi
  rm -rf "$work"
  echo "built ${name}"
}

if [ -n "${GOOS:-}" ] && [ -n "${GOARCH:-}" ]; then
  build_one "$GOOS" "$GOARCH"
else
  for goos in linux darwin windows; do
    for goarch in amd64 arm64; do
      build_one "$goos" "$goarch"
    done
  done
  (cd "$out" && sha256sum -- * > SHA256SUMS)
  echo "wrote ${out}/SHA256SUMS"
fi
