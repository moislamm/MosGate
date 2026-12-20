# MosGate Desktop (Linux)

Native Linux desktop client for MosGate, built with [Tauri](https://tauri.app)
(Rust + system WebKitGTK — small download, no bundled Chromium). Windows is
parked for now; the code is structured cross-platform-friendly.

## How it works

The app is a native shell: first run asks for your MosGate server address,
tests it against the server's `/healthz` endpoint, remembers it, then loads
the MosGate UI **from the server**. That means UI updates deploy server-side
with no desktop rebuild, and sessions, recordings, RBAC, vault and audit all
stay on the server exactly as in the browser. The server-loaded page gets
**no IPC/native access** — native features (menus, tray, notifications) are
driven from Rust only.

Native features: native menu (File/Edit/View/Session/Help), system tray with
server status, desktop notification when the server becomes
reachable/unreachable, multi-window pop-outs, single-instance lock, remembered
window size/position, start-at-login toggle, fullscreen and zoom shortcuts.

## Install

Download the `.deb` or `.AppImage` from
[GitHub Releases](https://github.com/moislamm/MosGate/releases), or build:

```sh
# Debian/Ubuntu dependencies
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1
sudo apt install ./MosGate_*_amd64.deb     # .deb
# or
chmod +x MosGate_*_amd64.AppImage && ./MosGate_*_amd64.AppImage
```

Uninstall: `sudo apt remove mos-gate` (config in `~/.config/uk.mosgate.desktop`
can be deleted manually).

## Security notes

- Prefer HTTPS with a valid certificate. Self-signed certificates are never
  accepted silently: the app shows the SHA-256 fingerprint, you explicitly
  trust that exact certificate, and a later certificate change warns again.
  Note WebKitGTK may still refuse a self-signed page load — a proper
  certificate (e.g. Let's Encrypt via DNS-01) or plain HTTP on a trusted LAN
  is the reliable route today.
- No password is stored by the app; sign-in happens in the MosGate window and
  the session cookie lives in the webview store.
- Auto-update is via GitHub Releases for now (download the new .deb/AppImage);
  in-app updater is roadmap.

## Build from source

```sh
./build-linux.sh
```

Requires Rust (rustup), Node 20+ and the WebKitGTK dev packages listed in the
script. CI (`.github/workflows/desktop-linux.yml`) builds both artefacts on
tags and attaches them to the GitHub release.

CI workflow is in `desktop/ci/desktop-linux.yml` — copy it to
`.github/workflows/` in a clone with a token that has the `workflow`
scope to enable tag builds that attach .deb/AppImage to releases.
