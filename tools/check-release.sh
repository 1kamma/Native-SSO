#!/usr/bin/env bash
# Run at the repository root under the release Go toolchain.
set -euo pipefail
go mod verify
go mod tidy -diff
unformatted=$(gofmt -l cmd internal)
if [[ -n "$unformatted" ]]; then
  printf 'Run gofmt on these files\n%s\n' "$unformatted" >&2
  exit 1
fi
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
"$(go env GOPATH)/bin/govulncheck" -show version ./...
(
  cd tools/swagger
  npm ci --ignore-scripts --no-fund
  npm audit --audit-level=low
  node build.mjs
)
(cd internal/httpserver/static/swagger && sha256sum -c ../../../../tools/swagger/SHA256SUMS)
git diff --exit-code -- go.mod go.sum tools/swagger internal/httpserver/static/swagger
