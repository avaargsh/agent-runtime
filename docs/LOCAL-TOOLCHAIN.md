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

This archive matches the checksum published at
`https://go.dev/dl/?mode=json&include=all` for
`go1.26.11.linux-amd64.tar.gz`:
`9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec`.

```sh
curl -fsSL -o /tmp/go1.26.11.linux-amd64.tar.gz https://go.dev/dl/go1.26.11.linux-amd64.tar.gz
mkdir -p "$HOME/sdk"
rm -rf "$HOME/sdk/go"
tar -C "$HOME/sdk" -xzf /tmp/go1.26.11.linux-amd64.tar.gz
export PATH="$HOME/sdk/go/bin:$PATH"
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.11"
```

Observed `go version` after that install:

```text
go version go1.26.11 linux/amd64
```

## README block after that install

From a clean checkout of `037888dddc6de90de3a9a18dead86efbe8fbf0fb`, with
`PATH` pointing at that Go 1.26.11 and `GOTOOLCHAIN=local`:

- `go mod verify` printed `all modules verified`.
- `go mod tidy` followed by `git diff --exit-code -- go.mod go.sum` exited 0.
- `go test -race -count=1 ./...` exited 0. Every package under `cmd` and
  `internal` printed `ok`, except `cmd/decision-authority-api` and
  `cmd/starter`, which printed `[no test files]`.
- `go vet ./...` exited 0.
- `test -z "$(gofmt -l cmd internal)"` exited 0.

`go test -race` used the C compiler already installed at `/usr/bin/gcc`.
A machine without a C compiler was not tried.
