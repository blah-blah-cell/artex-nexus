# Contributing to ARTEX-Nexus

## Ways to contribute

- Pick a [good first issue](https://github.com/blah-blah-cell/artex-nexus/labels/good%20first%20issue) for a small, scoped task.
- Report a disclosed CVE or vulnerability found with ARTEX-Nexus in [TROPHIES.md](TROPHIES.md) once patched or publicly disclosed.
- Add or refine CWE playbooks in `knowledge/playbooks/` or skill playbooks in `skills/*/SKILL.md`.
- Improve the Rust workspace (`crates/nexus-sync`, `crates/cve-intel-mcp`, `crates/nexus-common`) or the Go MCP services (`go/cmd/`, `go/internal/`).

## Local development setup

### Prerequisites
- Rust `1.88+` (`rustup`)
- Go `1.26+`
- Git (clone with `--recurse-submodules` to include `vendor/ARTEX`)

### Build, lint, and test
```bash
# Rust formatting, lints, and tests
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Go lints and race-detector tests
cd go
go vet ./...
go test -race -v ./...
```

### Pull request checklist
1. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `go vet ./...` pass with zero warnings.
2. Unit or transport tests cover any new MCP tool, parser, or security boundary.
3. No hardcoded local paths, secrets, API tokens, private IPs, or undisclosed vulnerability details.
4. Keep `vendor/ARTEX` as a clean upstream git submodule. Send core ARTEX changes upstream to [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX).
