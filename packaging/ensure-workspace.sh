#!/bin/sh
# The root Cargo.toml lists apps/tray/src-tauri as a workspace member.
# That directory belongs to the tray package and may not exist yet.
# Create a local placeholder so cargo can load the manifest. Do not commit it.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dest="$root/apps/tray/src-tauri"
if [ -f "$dest/Cargo.toml" ]; then
  echo "tray crate already present"
  exit 0
fi
mkdir -p "$dest"
cat > "$dest/Cargo.toml" <<'EOF'
[package]
name = "agentlink-tray-placeholder"
version = "0.0.0"
edition = "2021"
license = "MIT"
publish = false

[lib]
path = "lib.rs"
EOF
printf '%s\n' '// Local placeholder so the workspace manifest loads before the tray crate exists.' > "$dest/lib.rs"
echo "wrote placeholder $dest/Cargo.toml"
