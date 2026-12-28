GO ?= go
VERSION ?= dev
OUTPUT ?= dist
GOOS ?= linux
GOARCH ?= $(shell $(GO) env GOARCH)
CGO_ENABLED ?= 0
TAGS ?=
LDFLAGS ?= -s -w -X nativesso/internal/version.Version=$(VERSION)

# Every platform a release is built for. All of them build with CGO_ENABLED=0 (the pure-Go SQLite driver and
# PostgreSQL), so a release needs no C toolchain and cross-compiles from one machine. Not here, because the
# SQLite driver does not support them: aix, dragonfly, illumos, solaris, big-endian MIPS and PPC64, 32-bit
# MIPS, NetBSD on 386/arm/arm64, and OpenBSD on 386/arm/ppc64/riscv64. Windows and macOS builds exist for
# development, testing and small installs: there is no systemd there, and the maintenance lock is a no-op
# on Windows. Keep this list the same as the matrix in .github/workflows/release.yml (tools/check-release.sh checks it).
PLATFORMS ?= \
	darwin/amd64 darwin/arm64 \
	freebsd/386 freebsd/amd64 freebsd/arm freebsd/arm64 \
	linux/386 linux/amd64 linux/arm linux/arm64 linux/loong64 linux/ppc64le linux/riscv64 linux/s390x \
	netbsd/amd64 \
	openbsd/amd64 openbsd/arm64 \
	windows/386 windows/amd64 windows/arm64
LINUX_PLATFORMS ?= linux/amd64 linux/arm64
EXE = $(if $(filter windows,$(GOOS)),.exe,)

.PHONY: deps build build-amd64 build-arm64 build-all release release-linux platforms test test-postgres fmt vet clean

deps:
	$(GO) mod tidy -diff
	$(GO) mod verify

build: deps
	mkdir -p $(OUTPUT)
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(GOARCH) \
		$(GO) build -mod=readonly -trimpath -buildvcs=true -tags "$(TAGS)" \
		-ldflags "$(LDFLAGS)" -o $(OUTPUT)/nativesso-$(GOOS)-$(GOARCH)$(EXE) ./cmd/nativesso

build-amd64:
	$(MAKE) build GOARCH=amd64

build-arm64:
	$(MAKE) build GOARCH=arm64

# Build every platform in PLATFORMS (GOARM=7 for 32-bit ARM).
build-all: deps
	@set -e; for p in $(PLATFORMS); do \
		$(MAKE) --no-print-directory build GOOS=$${p%/*} GOARCH=$${p#*/} GOARM=7; \
	done

# All platforms, with one SHA256SUMS file.
release: test build-all
	cd $(OUTPUT) && sha256sum $$(ls nativesso-* | grep -v SHA256SUMS) > SHA256SUMS

# The two Linux builds only (the previous release set).
release-linux: test
	@set -e; for p in $(LINUX_PLATFORMS); do \
		$(MAKE) --no-print-directory build GOOS=$${p%/*} GOARCH=$${p#*/}; \
	done
	cd $(OUTPUT) && sha256sum nativesso-linux-amd64 nativesso-linux-arm64 > SHA256SUMS

# One os/arch per line, for tools/check-release.sh.
platforms:
	@printf '%s\n' $(PLATFORMS)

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
