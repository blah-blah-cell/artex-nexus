# Vendor Hardening Patch Overlays

`vendor/ARTEX` and `vendor/sashiko` are tracked as clean upstream git submodules. To keep both submodules clean (no dirty submodule commits or fork drift) while still shipping hardened local binaries, build-time patches live here and are applied temporarily during build and automatically reverted on exit:

- `patches/sashiko/*.patch` — applied by `scripts/build-sashiko.sh` and `scripts/build-sashiko.ps1` before `cargo build`, then reverted via `git -C vendor/sashiko checkout -- .` on exit. (Currently empty: upstream `sashiko-dev/sashiko` PRs `#972` and `#973` merged the prior `0001-security-hardening.patch` fixes in `v0.9.7`–`v0.9.11`.)
- `patches/artex/*.patch` & `patches/artex/npm-security-overrides.json` — applied by `scripts/build-artex-ui.sh` and `scripts/build-artex-ui.ps1` before `next build` / `go build`, then reverted via `git -C vendor/ARTEX checkout -- .` on exit.

When bumping either submodule to a newer upstream commit:
1. Review upstream commits and run `nexus-sync scan` + static review on the diff.
2. Drop any patch here that upstream has already fixed.
3. Rebase remaining patches against the new submodule commit and verify `scripts/build-sashiko.sh` / `scripts/build-artex-ui.sh` leave `git submodule status` clean.
