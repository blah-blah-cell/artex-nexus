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

### Adding a manifest or lockfile parser

The offline scanner (`nexus-sync scan`, also exposed as the
`scan_project_lockfiles` MCP tool) parses every supported file in one place:
`parse_manifest_file` in `crates/nexus-sync/src/scan.rs`. It dispatches on the
exact file name (`package-lock.json`, `requirements.txt`, `go.mod`, …) and
returns a `ParsedManifest`:

- `deps`: a list of `(ecosystem, package, version)` string tuples, for
  example `("PyPI", "flask-login", "0.6.2")`. Reuse an existing ecosystem
  spelling (`npm`, `PyPI`, `Go`, `crates.io`, `Packagist`, `Maven`) when one
  fits, because the tuple is matched against the CVE database as-is.
- `skipped_unpinned`: how many entries were dropped because they did not pin
  an exact version. Only pinned versions are reported: a range such as
  `requests>=2` in `requirements.txt`, a non-exact version in `package.json`,
  or an unresolved `${property}` in `pom.xml` increments `skipped_unpinned`
  instead of producing a dependency.

To add a format:

1. Add a match arm for the exact file name in `parse_manifest_file` and push
   one tuple per pinned dependency.
2. Add the same file name to the `WalkDir` filter in `cmd_scan` (also in
   `crates/nexus-sync/src/scan.rs`), or directory scans will never find it.
3. Bump every format count so the docs stay true: the `scan --path` help text
   in `crates/nexus-sync/src/main.rs` ("Target directory or lockfile
   (12 formats)"), the `scan_project_lockfiles` tool description in
   `crates/cve-intel-mcp/src/main.rs`, and the scanner line in `README.md`.
   Check `SETUP.md` for a format list too before opening the pull request.

Normalization rules the existing parsers follow, and new ones should match:

- PyPI names go through `normalize_pypi_name` (`crates/nexus-common`): they
  are lower-cased and runs of `-`, `_`, and `.` collapse to a single `-`
  (PEP 503), so `Flask_Login` becomes `flask-login`.
- Maven packages are named `groupId:artifactId`, with `${property}` versions
  resolved from the POM's `<properties>` block when possible.
- Go (`go.mod`) and Packagist (`composer.lock`) versions have their leading
  `v` stripped, so `v1.2.3` is reported as `1.2.3`.

Add a fixture-based unit test next to the existing parser tests in
`crates/nexus-sync/src/main.rs` (search for `parse_dependencies_from_file`):
write a small sample file with that exact name into a temporary directory,
parse it, and assert the expected tuples. Cover at least one pinned
dependency, one unpinned entry (assert `skipped_unpinned` via
`scan::parse_manifest_file`, as the `pom.xml` test does), and any
normalization your format needs. Then run:

```bash
cargo test --workspace
```

### Pull request checklist
1. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `go vet ./...` pass with zero warnings.
2. Unit or transport tests cover any new MCP tool, parser, or security boundary.
3. No hardcoded local paths, secrets, API tokens, private IPs, or undisclosed vulnerability details.
4. Keep `vendor/ARTEX` as a clean upstream git submodule. Send core ARTEX changes upstream to [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX).
