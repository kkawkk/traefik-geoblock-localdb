# Requires Go; yaegi is installed on demand (pinned to the version Traefik uses).
YAEGI_VERSION ?= v0.16.3
MODULE := github.com/kkawkk/traefik-geoblock-localdb

.PHONY: all lint test test-yaegi check-stdlib vuln

all: lint check-stdlib test test-yaegi

lint:
	test -z "$$(gofmt -l .)" || (gofmt -l . && false)
	go vet ./...

test:
	go test -race -count=1 -cover ./...

# Traefik runs plugins in the Yaegi interpreter, so the tests must pass there too.
test-yaegi:
	go install github.com/traefik/yaegi/cmd/yaegi@$(YAEGI_VERSION)
	tmp=$$(mktemp -d) && mkdir -p $$tmp/src/$(dir $(MODULE)) && cp -r . $$tmp/src/$(MODULE) && \
		cd $$tmp/src/$(MODULE) && GOPATH=$$tmp GO111MODULE=off yaegi test -v . ; rc=$$?; rm -rf $$tmp; exit $$rc

# The plugin must stay stdlib-only and must not use unsafe/cgo/syscall.
check-stdlib:
	./.github/check-stdlib.sh

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
