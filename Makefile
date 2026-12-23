GO ?= go
VERSION ?= dev
OUTPUT ?= dist
GOOS ?= linux
GOARCH ?= $(shell $(GO) env GOARCH)
CGO_ENABLED ?= 0
TAGS ?=
LDFLAGS ?= -s -w -X nativesso/internal/version.Version=$(VERSION)

.PHONY: deps build build-amd64 build-arm64 release test test-postgres fmt vet clean

deps:
	$(GO) mod tidy -diff
	$(GO) mod verify

build: deps
	mkdir -p $(OUTPUT)
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(GOARCH) \
		$(GO) build -mod=readonly -trimpath -buildvcs=true -tags "$(TAGS)" \
		-ldflags "$(LDFLAGS)" -o $(OUTPUT)/nativesso-$(GOOS)-$(GOARCH) ./cmd/nativesso

build-amd64:
	$(MAKE) build GOARCH=amd64

build-arm64:
	$(MAKE) build GOARCH=arm64

release: test build-amd64 build-arm64
	cd $(OUTPUT) && sha256sum nativesso-linux-amd64 nativesso-linux-arm64 > SHA256SUMS

test: deps
	$(GO) test ./...

test-postgres: deps
	@test -n "$$NATIVESSO_TEST_POSTGRES_URL" || (echo "NATIVESSO_TEST_POSTGRES_URL is required" >&2; exit 2)
	$(GO) test -count=1 -mod=readonly ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	$(GO) clean -cache -testcache
	python3 -c 'import pathlib,shutil; shutil.rmtree(pathlib.Path("$(OUTPUT)"), ignore_errors=True)'
