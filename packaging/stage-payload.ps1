# Stage dist/payload for the NSIS installer.
# Copies release exes when they exist. Always includes a README and the
# signing policy so the installer has something to pack before the hub and
# tray binaries land.

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$payload = Join-Path $root "dist\payload"
if (Test-Path $payload) {
  Remove-Item -Recurse -Force $payload
}
New-Item -ItemType Directory -Force -Path $payload | Out-Null

$version = if ($env:APP_VERSION) { $env:APP_VERSION } else { "0.1.0" }
$release = Join-Path $root "target\release"
if (Test-Path $release) {
  Get-ChildItem $release -Filter *.exe -File | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $payload $_.Name)
  }
}

@"
Agent Link Companion $version
Unsigned build. Installs for the current user.
SmartScreen will show Windows protected your PC until the installer is signed.
Updater: do not publish latest.json from this build.
"@ | Set-Content (Join-Path $payload "README.txt") -Encoding utf8

Copy-Item (Join-Path $root "packaging\signing\CODE_SIGNING_POLICY.md") $payload
Copy-Item (Join-Path $root "packaging\signing\SIGNPATH.md") $payload
Copy-Item (Join-Path $root "crates\agentlink-security\THREAT_CHECKLIST.md") $payload

Write-Host "staged $payload"
