# The root Cargo.toml lists apps/tray/src-tauri as a workspace member.
# That directory belongs to the tray package and may not exist yet.
# Create a local placeholder so cargo can load the manifest. Do not commit it.

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$dest = Join-Path $root "apps\tray\src-tauri"
$manifest = Join-Path $dest "Cargo.toml"
if (Test-Path $manifest) {
  Write-Host "tray crate already present"
  exit 0
}
New-Item -ItemType Directory -Force -Path $dest | Out-Null
@'
[package]
name = "agentlink-tray-placeholder"
version = "0.0.0"
edition = "2021"
license = "MIT"
publish = false

[lib]
path = "lib.rs"
'@ | Set-Content -Path $manifest -Encoding utf8
'// Local placeholder so the workspace manifest loads before the tray crate exists.' |
  Set-Content -Path (Join-Path $dest "lib.rs") -Encoding utf8
Write-Host "wrote placeholder $manifest"
