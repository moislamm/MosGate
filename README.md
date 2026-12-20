# MosGate

Next-generation, mRemoteNG-class remote-access manager as a MosSuite web app.
RDP / SSH / VNC sessions in the browser via an internal gateway daemon
(Apache Guacamole `guacd` 1.5.5, pinned, no host port), with an enterprise
layer: encrypted credential vault, folder inheritance, local users + RBAC +
TOTP, session recording by policy (below), health checks, Wake-on-LAN, filterable
audit with CSV export, customisable RBAC profiles with folder/host
assignments, Super-Admin-only Telegram alert rules and syslog log
streaming, and enterprise reports (builder, preview, PDF/CSV).

v1.3.0 — RDP performance tuning + latency/FPS overlay: new
Turbo preset (16-bit, all effects off, caches on, audio/printing/
drive off, remote resolution capped 1920x1080) alongside
Efficient/Balanced/Quality, per connection/folder/Settings.
Perf button toggles a live overlay (browser-measured
input-to-paint latency avg/p95, FPS, bandwidth, display/preset/
recording state, RTT to the MosGate gateway via app ping) with
a compact latency/FPS/bandwidth readout in the session bar and
an FPS sparkline in the Inspector. Adaptive quality (per
connection, off by default) steps remote resolution scale
100/85/70/55% with hysteresis when laggy and back up with
headroom — preset parameters are fixed at guacd connect, so
live preset switching would need a reconnect and is not faked.
Per-session perf summaries (avg/p95 latency/RTT, FPS, bytes)
are stored, shown in session history and a Reports
"Session performance" section. Render path: DPR-capped remote
size (CSS pixels), mouse-move coalescing per animation frame,
coalesced resizes. Honest Citrix gap: guacd 1.5.5 has no RDP
Graphics Pipeline/GFX, H.264 or UDP transport (GFX arrived in
Guacamole 1.6.0; H.264 offering is a later proposal) and glyph
caching is disabled by FreeRDP regardless — MosGate squeezes
the existing path; it cannot match HDX UDP+H.264. Help includes
Windows-host GPO tuning guidance and Efficient-vs-Turbo test
steps.
v1.2.4 — session-log masking refined: passwords masked, commands
visible. Masking is a phase state machine (login -> shell -> auth
-> shell) driven by guacd output activity: commands echo back as
draw instructions while typing, password prompts do not echo, and
a shell-ready banner burst exits the credential phase. Login and
ssh/sudo password answers (including retries, 2FA and passwords
with spaces) store only as ********, while whoami / ls -la /
echo hi stay visible — including the first command after vault
or key auto-login. Remaining tradeoff: a command typed into a
no-echo prompt, or a custom single-word command immediately
after auth with only a small output burst, may still mask.
v1.2.3 — session-log password masking hardened (security fix):
fail-safe auth state machine; stored rows re-masked on upgrade.
v1.2.2 — split/fullscreen flicker fix: session viewports no longer
scroll (a toggling scrollbar fed a resize loop with guacd), the
session winbar has a fixed height and overlays the session in
fullscreen (revealed at the top edge, never resizing the remote
display), and display resizes are coalesced with hysteresis so a
layout change sends exactly one settled size. Input/focus behaviour
from 1.1.3 is unchanged. The main-section filter toolbar is removed
(header search + tree remain); Import / Export live in Manage ->
Data and are per user (export: mine/visible, all = Super Admin
only, credentials never exported; import: private to the importer).
Session-log passwords are stored only as fixed ******** asterisks
(prompt answers, inline password=/--password/URL credentials/
tokens), with stored rows re-masked on upgrade.
v1.2.0 — profile-gated bundle: session shadowing (Live sessions,
read-only watch or take control, Watched-by banner, Super Admin
by default), SFTP file transfer on SSH sessions (Files button,
Operator+), MP4 recording export (Super-Admin-only, queued with
progress/cancel), macros + scheduled commands (own macros
Operator+, scheduling Admin+), anomaly alerts (Super-Admin-only:
failed-login bursts, first-time host, off-hours, dormant, large
transfers, privilege changes…), session command log
(Super-Admin-only, password prompts masked), and Telnet as a
full protocol (tabs, recording, command log, import). MP4,
anomalies and session log can never be granted to other profiles.
v1.1.3 — main-page input fix: clicking a session pane reliably
focuses it (capture-phase; Guacamole mouse handling was swallowing
click-to-focus), keys/broadcast/snippets typed while connecting are
queued not dropped, dialogs keep focus, broadcast command box is
focused (Enter sends), snippets run with Enter and their menu is
no longer closed by tab re-renders. Manage nav grouped into
collapsible Sessions & recordings / Access / Monitoring /
Integrations / System sections (persisted, active group expands).
v1.1.2 — self-service + import: users with create-own permissions
(connections.create.own / folders.create.own / vault.create.own;
Operator + Admin by default, revocable per profile, Auditor/
Read-only do not get them) add and manage their OWN private
folders, hosts and vault credentials without an administrator —
private by default, Mine pill + owner filter, sharing still needs
assignments.manage, others' items are connect/inspect only, cap
500 own items per type. Import beside Export in the main toolbar:
mRemoteNG XML, CSV (template download; MosGate Export CSV imports
too) and .rdp files, with preview (new/duplicate/unsupported/
invalid), destination folder, dedupe skip/import/update-own, and
private-to-importer default. mRemoteNG passwords are encrypted
with its master password and are NOT imported; CSV passwords only
into the encrypted vault if ticked. Max 2 MB / 1000 items.
v1.1.1 — strict visibility: non-Super-Admins see folders/hosts/
credentials ONLY when linked to them/their profile, created by
them, or explicitly ticked "Visible to all users" (existing items
were NOT marked visible-to-all — link them or tick the box).
Folders show only when linked or as the path to a visible host;
Recent/Favourites are per-user. Settings fixed for Operator/
Auditor/Read-only (own settings page; the Loading spinner loop
was un-awaited async renderers swallowing a 403).
v1.1.0 — customisable RBAC profiles + folder/host/credential
linking to users/profiles; Telegram Super-Admin-only with customisable rules
(login/session/SSH-command/host/health/audit triggers, templates,
quiet hours, cooldown, history; command text matched in memory
only, never stored); MosVM-style enterprise reports (builder,
charts identical in preview/PDF, saved templates, PDF/CSV,
RBAC-scoped); syslog streaming out (UDP/TCP/TLS, RFC 5424/CEF,
queued retry, Super-Admin-only, off by default); snippets menu
fixed (was clipped by the scrolling tab strip); KPI stats moved
to a compact header strip; clean MosGate-only chrome.
Stage 1 (v1.0.0) — enterprise connection centre home screen.
v1.0.1 — recording download fixed (UI/API session_id mismatch) and
in-browser recording playback (Play button in Recordings; Download .guac
keeps the raw Guacamole-format file, which is not an MP4).
v1.0.2 — recording efficiency + policy: finished recordings are
gzip-compressed at rest (Play/Download decompress transparently; the
Recordings list shows stored vs original size and saving %; the disk
cap counts compressed bytes); mouse movement is excluded from new
recordings by default (Settings toggle; playback shows no cursor
motion); RDP quality presets Efficient (default, 16-bit, effects off),
Balanced (24-bit, font smoothing on) and Quality (24-bit — guacd's
maximum colour depth — all effects on, force-lossless), settable per
connection, per folder (inherited) or as the Settings default.
Recording policy: every non-Super-Admin session is recorded with no
opt-out; Super Admin sessions are NOT recorded by default (opt in via
Settings -> "Record my (Super Admin) sessions"); recordings are
available only to Super Admins. Audit metadata is logged for every
session, recorded or not.
Session tabs (mRemote-style): click a connection to open it in a tab;
clicking one that already has a tab focuses it (tab menu -> Duplicate
for a second tab); Alt+click / ⓘ inspects without connecting. Tabs
show protocol/state/REC, stay visible in Manage views, scroll when
many; Alt+]/Alt+[ cycle, Alt+1..9 jump, Alt+W closes.
Stage 2 (not yet): transcript search, approvals/JIT,
Screen Wall, inventory table, MosNIC/NetBox/MosVM sync, SFTP,
Telnet/HTTPS consoles, mRemoteNG/CSV import. LDAP/Entra later; Stage 1 is
local accounts only.

## Run

Docker stack (app + guacd), see `docker-compose.yml`. It publishes
**8081 (HTTP) / 8444 (HTTPS, self-signed)**. First visit creates the Super Admin — there is no default
password.

recreate, compose-plugin or docker build/run fallback).

## Desktop app (Linux)

Native Linux desktop client in `desktop/` (Tauri/Rust + WebKitGTK,
`.deb` + `.AppImage` on [GitHub Releases](https://github.com/moislamm/MosGate/releases)):
first-run server setup with connection test and explicit self-signed
certificate trust (SHA-256 fingerprint, never silent), then loads the UI
from the server — sessions, recordings, RBAC, vault and audit stay
server-side and the server page gets no native IPC. Native
menu/tray/notifications, multi-window pop-outs, single-instance,
remembered window state, start-at-login. Windows is parked for now;
the code is structured cross-platform-friendly. See `desktop/README.md`.

![MosGate Desktop first-run setup](screenshots/desktop-setup.png)

## Layout

- `app.py` — single-file stdlib Python backend (sqlite, MosVM pattern)
- `index.html` — single-file SPA (MosSuite themes, mo-icon)
- `guacamole-common.min.js` — vendored official Apache Guacamole
  guacamole-common-js 1.5.5 client (Apache-2.0; see LICENSE/NOTICE files;
  sha256 e07ae2dde89cf5dd23035062fafa864667b305a2811d0ee43d1c58590e5c559c)
- `tests/` — `python3 -m unittest discover -s tests` (bare Python, no deps)
- `proof/` — ephemeral SSH/VNC test targets + typed browser proof script
- `STATE.md` — what shipped, what was proven, what is still owed

## Security notes

- Vault secrets are write-only, Fernet-encrypted at rest, injected into
  guacd server-side at connect, never shown in the browser, URLs, logs or audit.
- guacd is reachable only from the MosGate app on the internal network.
- Recordings (Super-Admin-only access) live on the recordings volume,
  gzip-compressed at rest, retained 30 days under a hard size cap
  (default 512 MB on .17, whose disk is tight; cap counts compressed
  bytes), oldest deleted first, warning at 80% of cap.
- Nothing is installed on target hosts; targets must be reachable from
  the MosGate host. Drive redirection is off in Stage 1; smartcard/USB
  redirection is not available in a browser.
