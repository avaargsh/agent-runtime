# Local Go toolchain

Use the exact patch version pinned by the [README](../README.md) and
[Go test workflow](../.github/workflows/go-tests.yml), not just the minimum
version in `go.mod`. The current verification pin is Go 1.26.12.
`GOTOOLCHAIN=local` does not download a toolchain.

## Install the pinned Go version

The following Linux amd64 example verifies the official archive digest
before extraction and never overwrites an existing SDK. Select the correct
archive for other platforms. Obtain the SHA-256 for the exact archive from
the [official Go downloads index](https://go.dev/dl/?mode=json&include=all).
Do not reuse a checksum from another version.

```sh
(
  set -eu
  version=go1.26.12 # Match the current README/workflow pin.
  archive="$version.linux-amd64.tar.gz"
  sdk="$HOME/sdk/$version"
  printf 'Official SHA-256 for %s: ' "$archive"
  read -r sha
  printf '%s\n' "$sha" | grep -Eq '^[0-9a-f]{64}$'
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  curl -fsSL -o "$tmp/$archive" "https://go.dev/dl/$archive"
  (cd "$tmp" && printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -)
  mkdir -p "$HOME/sdk"
  mkdir "$sdk"
  tar -C "$sdk" -xzf "$tmp/$archive"
  test "$(GOTOOLCHAIN=local "$sdk/go/bin/go" env GOVERSION)" = "$version"
)
```

Then select the verified installation:

```sh
export PATH="$HOME/sdk/go1.26.12/go/bin:$PATH"
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.12"
```

If the directory already exists, inspect and reuse a verified installation.
If extraction fails, inspect the partial installation before retrying.
This revised 1.26.12 installation procedure has not been executed in the
historical validation below.

## Historical validation (Go 1.26.11)

The original Ubuntu 24.04.5 LTS validation used the stock Go 1.22.2.
The README assertion for Go 1.26.11 then exited 1. After installing
Go 1.26.11, the recorded official Linux amd64 archive SHA-256 was
`9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec`.
This is historical evidence only, not the checksum for Go 1.26.12.

## README block after that install

From a clean checkout of `037888dddc6de90de3a9a18dead86efbe8fbf0fb`, with
`PATH` pointing at that Go 1.26.11 and `GOTOOLCHAIN=local`:

- `go mod verify` printed `all modules verified`.
- `go mod tidy` followed by `git diff --exit-code -- go.mod go.sum` exited 0.
- `go test -race -count=1 ./...` exited 0. The tested packages printed `ok`; packages without tests, including
  `cmd/decision-authority-api`, `cmd/starter` and `internal/startdispatch`,
  printed `[no test files]`. PostgreSQL and other opt-in service tests were
  not enabled in this local run.
- `go vet ./...` exited 0.
- `test -z "$(gofmt -l cmd internal)"` exited 0.

`go test -race` used the C compiler already installed at `/usr/bin/gcc`.
A machine without a C compiler was not tried.
