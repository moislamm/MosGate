#!/usr/bin/env bash
# Build MosGate Desktop for Linux (.deb + AppImage).
# Prerequisites (Debian/Ubuntu): Rust (rustup), Node 20+, and:
#   sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
#     libayatana-appindicator3-dev librsvg2-dev libssl-dev libxdo-dev build-essential
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || { echo "Install Rust first: https://rustup.rs"; exit 1; }
npm install --no-audit --no-fund
npx tauri build --bundles deb,appimage
echo "Artefacts:"
find src-tauri/target/release/bundle -type f \( -name '*.deb' -o -name '*.AppImage' \) -exec ls -lh {} \;
