# Local Go toolchain

The [README](../README.md) verification block selects Go 1.26.11, sets
`GOTOOLCHAIN=local`, and checks `go env GOVERSION`. `GOTOOLCHAIN=local` does
not download a toolchain.

## Stock Go fails that check

On Ubuntu 24.04.5 LTS, the Go already on `PATH` was `/usr/bin/go`:

```text
go version go1.22.2 linux/amd64
```

Running the README assertion with that binary exited 1:

```sh
export PATH=/usr/bin:/bin
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.11"
```

## Install Go 1.26.11

The original Ubuntu 24.04.5 LTS validation recorded the following SHA-256
for `go1.26.11.linux-amd64.tar.gz` from the official
[Go downloads index](https://go.dev/dl/?mode=json&include=all):
`9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec`.
Confirm this checksum against the official index before installing. This example
is for Linux amd64 only; select the correct archive and published digest on
other platforms.

The following revised procedure checks the downloaded bytes before extracting
and uses a fresh versioned installation directory rather than deleting an
existing Go SDK. It requires `curl`, `sha256sum`, and `tar`.

```sh
(
  set -eu
  sdk="$HOME/sdk/go1.26.11"
  archive=go1.26.11.linux-amd64.tar.gz
  sha=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  curl -fsSL -o "$tmp/$archive" "https://go.dev/dl/$archive"
  (cd "$tmp" && printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -)
  mkdir -p "$HOME/sdk"
  # mkdir fails if this destination already exists; do not overwrite it.
  mkdir "$sdk"
  tar -C "$sdk" -xzf "$tmp/$archive"
  GOTOOLCHAIN=local "$sdk/go/bin/go" version
  test "$(GOTOOLCHAIN=local "$sdk/go/bin/go" env GOVERSION)" = go1.26.11
)
```

After a successful installation, select it in your current shell:

```sh
export PATH="$HOME/sdk/go1.26.11/go/bin:$PATH"
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.11"
```

If the versioned destination already exists, inspect it and reuse a verified
installation or choose a fresh destination. Do not delete an existing SDK
as part of these instructions. If extraction fails, the new directory may
contain a partial installation; inspect it before retrying.

The results below describe the original installation and verification, not
a rerun of this revised procedure.

Observed `go version` after that install:

```text
go version go1.26.11 linux/amd64
```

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
