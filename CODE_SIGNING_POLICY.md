# Code signing policy

Status: placeholder. This policy is not in effect while the repository is private. It exists so a later public release can apply to the SignPath Foundation (WP-14).

When that application is made:

- The project is MIT licensed.
- Signed builds contain only this repository and MIT or Apache-2.0 compatible dependencies. No proprietary components are added to get a signature.
- Release artifacts are produced by the public GitHub Actions workflows from a tagged commit.
- The SignPath signing key stays with SignPath. This repository does not store that certificate or its password.
- Installers and updates are never applied silently. The tray asks before installing, and the updater checks the artifact against the public key shipped in the app.

Replace this placeholder with the text SignPath requires before the first signed release.
