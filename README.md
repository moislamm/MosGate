# MosGate

<p align="center"><img src="icon.png" width="120" alt="MosGate"></p>

**A self-hosted, enterprise-grade remote access gateway in the browser —
mRemoteNG-style connection management meets Apache Guacamole session
delivery, with RBAC, session recording, shadowing, audit and reporting
built in.**

RDP, SSH, VNC and Telnet sessions open in mRemote-style tabs in one web
UI. Nothing is installed on target hosts. Credentials live in an
encrypted, write-only vault and are injected server-side — users never
see the passwords they connect with. Every non-admin session is
recorded, command-logged, audited and shadowable, and the evidence is
visible only to Super Admins.

![Connection centre](screenshots/connection-centre.png)

## Why MosGate?

Desktop connection managers (mRemoteNG, Royal TS, SecureCRT) are great
for one person and poor for a team: shared passwords in files, no
central audit, no recording, no revocation. Raw Guacamole gives you
browser sessions but a minimal management experience. MosGate is the
missing middle: a proper connection centre with folders, inheritance,
search and tabs — plus the enterprise controls a team actually needs.

## Screenshots (Midnight Teal dark theme, demo data)

| Recordings & MP4 export | RBAC profiles |
|---|---|
| ![Recordings](screenshots/recordings.png) | ![RBAC profiles](screenshots/rbac-profiles.png) |

| Reports with charts | Import / Export (Manage -> Data, per user) |
|---|---|
| ![Reports](screenshots/reports.png) | ![Import / Export](screenshots/import-export.png) |

| Live sessions & shadowing | Session command log |
|---|---|
| ![Live sessions](screenshots/live-sessions.png) | ![Session log](screenshots/session-log.png) |

| Telegram alert rules | Syslog log streaming |
|---|---|
| ![Telegram](screenshots/telegram.png) | ![Log streaming](screenshots/log-streaming.png) |

| Anomaly alerts | Macros & scheduled commands |
|---|---|
| ![Anomalies](screenshots/anomalies.png) | ![Macros](screenshots/macros.png) |

![Login](screenshots/login.png)

## Features

### Sessions
- **RDP, SSH, VNC, Telnet** in browser tabs (mRemote-style: click to
  open/focus, duplicate session, split view, pop-out, reconnect,
  keyboard shortcuts), broadcast a command to several SSH tabs,
  personal + global snippets, Wake-on-LAN, health/latency checks.
- **Session shadowing**: watch a live session read-only or take
  control (separate permissions). The watched user always sees a
  "Watched by …" banner — no covert shadowing — and start/stop/control
  are audited.
- **SFTP file transfer** beside SSH sessions: browse, upload with
  progress, download, mkdir/rename/delete, 25 MB cap, fully audited.
- **Macros & scheduled commands**: named command sets with
  `{{variables}}`, run now across selected SSH hosts in parallel with
  per-host output, or schedule interval/daily/weekly. Destructive
  commands and plaintext secrets warn before they run.

### Security
- **Encrypted write-only credential vault** (Fernet): secrets are
  injected server-side at connect time and never shown in the browser,
  URLs, logs or audit.
- **Customisable RBAC profiles** with granular permission checkboxes —
  create, clone, edit, delete; changes apply immediately. Built-ins:
  Super Admin (locked, break-glass), Admin, Operator, Auditor,
  Read-only.
- **Strict object visibility**: folders, hosts and credentials are
  visible to a user only when linked to them/their profile, created by
  them, or explicitly marked visible-to-all. Hidden means hidden
  everywhere — tree, search, connect, export, reports, audit.
- **Self-service users**: Operators create their own private folders,
  hosts and credentials without an administrator, and cannot edit or
  publish anyone else's.
- **Super-Admin-only evidence**: recordings, MP4 export, session
  command log, anomaly alerts, Telegram and syslog config can never be
  granted to another profile — the server rejects it.
- **TOTP two-factor**, login lockout, full audit trail with filters
  and CSV export, secrets redacted everywhere.

### Recording & session logging
- Every non-Super-Admin session is recorded with no opt-out; Super
  Admins are not recorded unless they opt in. Audit metadata is always
  logged.
- Recordings are gzip-compressed at rest, mouse movement excluded by
  default, retention + hard size cap with oldest-first cleanup.
- **In-browser playback**, raw `.guac` download, and **MP4 export**
  (queued conversion with progress/cancel; 720p Efficient default).
- **Session command log** for SSH/Telnet: timestamped completed
  command lines, searchable, CSV export — passwords are never
  stored: masking is a fail-safe auth state machine, so the first
  lines of a session (login password/passphrase/2FA) and the lines
  after ssh/scp/sftp/sudo/su/login/enable-style auth commands
  (including nested ssh, host-key confirmations and retries) show
  only as fixed `********` asterisks.
- RDP quality presets (Efficient default / Balanced / Quality) shrink
  sessions and recordings.

### Management & monitoring
- **Import / Export** in Manage -> Data, per user: export is
  scoped to your own/visible connections (all = Super Admin only,
  credentials never exported); import mRemoteNG XML (`confCons.xml`), CSV with
  template download (MosGate's own export round-trips), and `.rdp`
  files — preview with per-item new/duplicate/unsupported/invalid,
  dedupe options, private to the importer by default. mRemoteNG
  passwords are encrypted with its master password and are honestly
  **not** imported.
- **Enterprise reports**: cover, KPIs, colourful charts identical in
  preview and PDF, wrapping tables, saved templates, PDF/CSV,
  RBAC-scoped data.
- **Anomaly alerts** (Super Admin only): failed-login bursts,
  first-time host access, mass sessions, off-hours/unusual login
  times, dormant users, large transfers, recording spikes, privilege
  changes — toggleable thresholds, acknowledge/dismiss.
- **Telegram alerts** with customisable rules (named-user login,
  failed login, session start/end, SSH command match in memory only,
  host health, audit text…) — templates, quiet hours, cooldown.
- **Syslog streaming out**: UDP/TCP/TLS, RFC 5424 or CEF, multiple
  destinations, persistent retry queue — never recording content or
  secrets.
- Three themes (Daylight, Midnight Teal, Graphite Violet), collapsible
  everything, grouped Manage menu, pinned filterable audit log,
  saved views, bulk actions, folder inheritance of credentials/policy.

## Quickstart

```bash
git clone https://github.com/moislamm/MosGate.git
cd MosGate
docker compose up -d --build
```

Open `http://<host>:8081/` (or `https://<host>:8444/`, self-signed)
and create your Super Admin on first run. The Guacamole daemon
(`guacd`) runs as an internal-only container — it is never published
to the host network. Target hosts just need to be reachable from the
MosGate host; nothing is installed on them.

Data lives in two Docker volumes: `mosgate-data` (database, vault)
and `mosgate-recordings`. Back both up together.

## Honest limits

- Browser sessions can't do smartcard/USB redirection; RDP drive
  redirection is off (use SFTP on SSH). VNC/Telnet have no file
  transfer.
- Local accounts + TOTP for now; LDAP/Entra sign-in is a later stage.
- Approvals/JIT access and a screen wall are on the roadmap, labelled
  in the UI as Stage 2 rather than faked.
- MP4 conversion of long recordings takes a while — it's queued with
  progress and cancel. The image includes ffmpeg, so it's larger than
  a minimal Python image.

## Tests

```bash
python3 -m unittest discover -s tests
```

131 tests covering auth/RBAC, strict visibility, self-service,
import, recording policy, shadowing/file/macro/anomaly/session-log
permission gates, masking, and the MP4 renderer.

## Changelog

- **1.2.4** — session-log masking refined: passwords masked,
  commands visible. Phase state machine (login -> shell -> auth ->
  shell) driven by gateway output activity — terminal echo while
  typing (password prompts do not echo) and output-burst size —
  so login/ssh/sudo prompt answers store only as `********` while
  real commands stay visible, including the first command after
  vault/key auto-login.
- **1.2.3** — session-log password masking hardened (security fix):
  masking is now a fail-safe auth state machine — the first lines of
  every SSH/Telnet session (initial login password/passphrase/2FA)
  and the lines following ssh/scp/sftp/sudo/su/login/enable-style
  auth commands (compound and nested ssh, host-key confirmations,
  retries) are stored only as `********`, with stored rows re-masked
  on upgrade; a harmless first command after key-based login may
  show as `********` rather than risk a leaked password. Also:
  Inspect (ⓘ / Alt+click / tab-menu Inspect) now expands a collapsed
  inspector and shows Details without connecting.
- **1.2.2** — split/fullscreen console flicker fixed (stable sizing,
  one settled resize, fullscreen toolbar overlays); filter toolbar
  removed, Import / Export moved to Manage -> Data and scoped per
  user; session-log passwords stored only as fixed `********`
  (prompt answers and inline secrets), stored rows re-masked.
- **1.2.1** — import paste auto-detect fix.
- **1.2.0** — session shadowing, SFTP file transfer, MP4 export,
  macros/scheduled commands, anomaly alerts, session command log,
  Telnet — all profile-gated.
- **1.1.3** — main-page input focus/queue fix (keyboard, broadcast,
  snippets), grouped collapsible Manage.
- **1.1.2** — self-service folders/hosts/credentials for Operators;
  Import (mRemoteNG XML, CSV, .rdp) beside Export.
- **1.1.1** — strict visibility; Settings fix for Operators.
- **1.1.0** — customisable RBAC profiles, object linking, Telegram
  rules, enterprise reports, syslog streaming, clean chrome.
- **1.0.2** — recording compression, mouse exclusion, RDP quality
  presets, Super-Admin-only recordings, mRemote-style tabs.
- **1.0.0** — first release: connection centre, vault, RDP/SSH/VNC,
  recording, audit, RBAC, TOTP.

## Licence

MIT — see [LICENSE](LICENSE). Bundled Apache Guacamole client
(`guacamole-common.min.js`) is Apache-2.0; see
`LICENSE-guacamole.txt` / `NOTICE-guacamole.txt`. The `guacd` daemon
is the official `guacamole/guacd` Docker image.

#MosGate #RemoteAccess #RDP #SSH #VNC #Telnet #Guacamole
#ApacheGuacamole #mRemoteNG #mRemoteNGAlternative #SelfHosted
#Homelab #HomeLab #RBAC #SessionRecording #AuditLog #ZeroTrust
#PrivilegedAccess #PAM #JumpServer #BastionHost #Docker
#DockerCompose #Python #OpenSource #SysAdmin #NetworkAdmin
#ITSecurity #CyberSecurity #SFTP #TelegramAlerts #Syslog
#AnomalyDetection #DarkMode
