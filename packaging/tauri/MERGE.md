# Tauri bundle settings

`apps/tray` is owned by the tray work. This directory does not edit it. When that package exists, merge `unsigned-override.json` into `apps/tray/src-tauri/tauri.conf.json`, or pass it on the CLI:

```text
npm --prefix apps/tray run tauri build -- --config packaging/tauri/unsigned-override.json
```

Tauri resolves `installerHooks` from the directory of `tauri.conf.json`. The hook path `../../../installer/nsis/hooks.nsh` is written for `apps/tray/src-tauri/`.

## Unsigned builds

`createUpdaterArtifacts` is false. An unsigned build must not emit a minisign signature or a `latest.json` that the app would install. The Release workflow builds the NSIS script in `installer/nsis/` itself, so an installer exists before the tray package does.

## When a signing key exists

Set `createUpdaterArtifacts` to true only in a job that has `TAURI_SIGNING_PRIVATE_KEY`. Publish `latest.json` only when the signature field is non-empty. See `packaging/updater/DESIGN.md`.

## Install mode

`currentUser` matches the spec: the installer does not need an administrator. Admin is asked later, and only for the firewall rule or optional OpenSSH, after the command is shown.
