# Optional MSI

The spec asks for a per-user NSIS installer first and an MSI as optional. NSIS is `installer/nsis/agent-link-companion.nsi`. This directory is the MSI authoring.

`Package.wxs` targets WiX 4/5 (`Package` with `Scope="perUser"`). It has **not** been compiled. The release workflow tries `wix build` and continues if WiX is missing or the file does not compile. A green NSIS artifact does not mean the MSI is valid.

Until that build succeeds on `windows-latest`, do not attach an MSI to a release and do not point winget at one.

The package installs under the current user's local app data and does not remove logs, backups, or `%APPDATA%\AgentLink`.
