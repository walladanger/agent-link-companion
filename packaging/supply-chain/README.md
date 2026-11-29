# Supply chain gates

The spec asks for pinned dependencies, `cargo deny`, and `npm audit`.

- Rust: `cargo deny check --config packaging/supply-chain/deny.toml` from the repo root. Allowed licenses are MIT, Apache-2.0, and the short permissive list in `deny.toml`. Copyleft other than MPL-2.0 is not on the list.
- npm: when `apps/tray/package.json` exists, `npm audit --audit-level=high` in that directory. The tray package is not on this branch, so the release workflow skips the step until the file appears.
- Updater manifests are signed with the Tauri minisign key once that key exists. See `packaging/updater/DESIGN.md`.

`deny.toml` matches cargo-deny 0.18.5 (`[advisories] version = 2`). `unmaintained` is `workspace`: only this repo's crates are checked for being unmaintained.

`cargo deny check licenses bans sources` passes. `cargo deny check advisories` does not, on this machine: cargo-deny 0.18.5 cannot parse CVSS 4.0 records in the current RustSec database (`RUSTSEC-2026-0209` for `libcrux-aesgcm`, a crate this project does not use). The release workflow runs the advisory check with `continue-on-error` until a cargo-deny release accepts that database. License, ban, and source checks stay required.
