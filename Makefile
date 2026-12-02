.PHONY: build test race vet fmt demo fuzz release-archives

build:
	go build -mod=vendor -trimpath -o reportlint ./cmd/reportlint

test:
	go test -mod=vendor -count=1 ./...

race:
	go test -mod=vendor -race -count=1 ./...

vet:
	go vet -mod=vendor ./...

fmt:
	gofmt -l cmd internal

demo: build
	./reportlint --no-config testdata/demo/report.md
	-./reportlint --no-config testdata/demo/draft.md

fuzz:
	go test -mod=vendor ./internal/lint -run '^$$' -fuzz FuzzRunAndFix -fuzztime 10s -fuzzminimizetime 0
	go test -mod=vendor ./internal/cvss -run '^$$' -fuzz FuzzParse -fuzztime 5s -fuzzminimizetime 0

release-archives:
	bash scripts/release-build.sh 0.1.0 dist
