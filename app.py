#!/usr/bin/env python3
"""MosGate — MosSuite browser connection gateway (RDP / SSH / VNC).

Stage 1: local users + RBAC + TOTP, folder tree with credential/policy
inheritance, encrypted credential vault, sessions through a server-side
guacd gateway, session recording (all non-Super-Admin sessions;
Super Admin off by default with opt-in; recordings Super-Admin-only),
audit log, health
checks, Wake-on-LAN, customisable RBAC profiles with folder/host
assignments, Super-Admin-only Telegram alert rules + syslog streaming,
and enterprise reports. Approvals/JIT, import,
sync and SFTP/Telnet/HTTPS consoles are Stage 2. Recording playback
is in-browser (Guacamole.SessionRecording) since 1.0.1. Since 1.0.2
recordings are gzip-compressed at rest (Play/Download decompress
transparently), mouse movement is excluded from new recordings by
default, and RDP connections have Efficient/Balanced/Quality presets.

Single-file stdlib HTTP app, following the MosVM pattern. argon2-cffi /
cryptography exist in the Docker image but are imported lazily so this
module compiles and unit-tests on a bare Python 3.12:
  * argon2 missing       -> hashlib.pbkdf2_hmac password hashes
  * cryptography missing -> clearly-marked XOR+HMAC *dev* secret fallback
                            (prefix "dev1:"); production uses Fernet, and
                            HTTPS is disabled honestly (no certificate).
Secrets (vault entries, TOTP seeds, Telegram tokens) are encrypted at
rest and never logged, audited or returned by the API. Connection
parameters (including vault passwords) are built server-side and sent
only to guacd on the internal network — never to the browser.

Guacamole WebSocket tunnel contract, verified against the vendored
official guacamole-common-js 1.5.5 (guacamole-common.min.js):
  * Client: ``new WebSocket(url + "?" + connectData, "guacamole")`` —
    subprotocol "guacamole", connect data appended as the query string.
  * ``Guacamole.Tunnel.INTERNAL_DATA_OPCODE`` is the empty string "".
  * On the FIRST instruction received, if the opcode is "" and it has
    exactly one argument, the client adopts that argument as the tunnel
    UUID (``setUUID``) and moves to state OPEN. The server must
    therefore send ``0.,<len>.<uuid>;`` as its first message.
  * Instructions with opcode "" are internal and are NOT forwarded to
    the Guacamole client; all others are. The client periodically
    sends ``0.,4.ping,<len>.<epoch-ms>;`` and expects traffic back —
    its receiveTimeout is 15s, after which it declares a server
    timeout. The server echoes internal ping instructions back to the
    browser (and never forwards them to guacd) so idle sessions stay
    alive.
  * Client messages are single Guacamole instructions as WebSocket
    text frames (``Guacamole.Parser.toInstruction``); element lengths
    are Unicode code-point counts. The client Parser accumulates
    across messages, so the server may batch several instructions per
    frame. On close, if a reason is present the client parses it as an
    integer Guacamole status code — close reasons are therefore sent
    as numeric strings (e.g. "0" success, "515" upstream error).
"""
import base64, csv, math, gzip, hashlib, hmac, io, ipaddress, json, os, re
import queue, secrets, select, socket, sqlite3, ssl, struct, threading, time
import urllib.parse, urllib.request, uuid
from codecs import getincrementaldecoder
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

VERSION = "1.3.0"
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("MOSGATE_DATA", "/data"))
DB_PATH = DATA_DIR / "mosgate.db"
RECORDINGS_DIR = Path(os.environ.get("MOSGATE_RECORDINGS", "/recordings"))
# Path guacd sees for recordings (inside its own container). The backend
# stats/retains the same files via RECORDINGS_DIR (shared volume).
GUACD_RECORDING_PATH = os.environ.get("MOSGATE_GUACD_RECORDING_PATH",
                                      "/recordings")
HOST = os.environ.get("MOSGATE_HOST", "0.0.0.0")
PORT = int(os.environ.get("MOSGATE_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("MOSGATE_HTTPS_PORT", "8443"))
GUACD_HOST = os.environ.get("MOSGATE_GUACD_HOST", "guacd")
GUACD_PORT = int(os.environ.get("MOSGATE_GUACD_PORT", "4822"))
# Background health-check interval override in seconds; 0 disables the
# thread (tests). Unset -> settings.health_interval_min (default 5).
HEALTH_INTERVAL_ENV = os.environ.get("MOSGATE_HEALTH_INTERVAL", "")
SESSION_COOKIE = "mosgate_session"
AUTH_SESSION_HOURS = 12
TUNNEL_TOKEN_TTL_S = 120
MAX_SESSIONS_PER_USER = 8
PROTOCOLS = ("rdp", "ssh", "vnc", "telnet")
DEFAULT_PORTS = {"rdp": 3389, "ssh": 22, "vnc": 5900, "telnet": 23}
TELEGRAM_EVENTS = ("host_down", "host_up", "approval", "session_started",
                   "disk_warning")
_db_lock = threading.RLock()

PERMISSIONS = [
    "dashboard.view", "connections.view", "connections.manage",
    "connections.delete", "connections.create.own", "folders.manage",
    "folders.create.own", "sessions.connect",
    "sessions.view", "sessions.manage", "vault.view", "vault.manage",
    "vault.create.own",
    "users.manage", "profiles.manage", "assignments.manage",
    "audit.view", "recordings.view", "reports.view", "reports.export",
    "reports.templates", "settings.manage", "snippets.use",
    "snippets.manage", "telegram.manage", "syslog.manage",
    # 1.2.1 bundle (Mo 2026-12-17): profile-gated per feature.
    "sessions.shadow", "sessions.shadow.control", "files.transfer",
    "recordings.export.mp4", "macros.manage.own", "macros.schedule",
    "anomalies.view", "anomalies.manage", "sessionlog.view",
]
# Mo's hard policy: these can NEVER be granted to a non-Super-Admin
# profile, however it is customised (enforced in validation + at
# permission-resolution time + endpoint checks).
SUPER_ONLY_PERMISSIONS = ("recordings.view", "telegram.manage",
                          "syslog.manage", "recordings.export.mp4",
                          "anomalies.view", "anomalies.manage",
                          "sessionlog.view")
# Self-service (1.1.2, Mo 2026-12-17): create + edit/move/duplicate/
# delete of the user's OWN folders/hosts/credentials, private by
# default. Granted to Operator/Admin built-ins; a Super Admin can
# revoke per profile. Sharing (linking / Visible to all) still
# needs assignments.manage.
OWN_PERMISSIONS = ("connections.create.own", "folders.create.own",
                   "vault.create.own")
MAX_OWN_OBJECTS = 500  # per user, per object type, self-service only
ROLES = {
    # Mo, 2026-12-16: recordings are available ONLY to Super Admins.
    # recordings.view is therefore in no other role; every recordings
    # endpoint enforces it server-side (403 for everyone else).
    "Super Admin": list(PERMISSIONS),
    # Admin: everything except user administration and recordings.
    "Admin": [p for p in PERMISSIONS
              if p not in ("users.manage", "profiles.manage",
                           "sessions.shadow", "sessions.shadow.control")
              + SUPER_ONLY_PERMISSIONS],
    "Operator": ["dashboard.view", "connections.view", "sessions.connect",
                 "sessions.view", "audit.view", "snippets.use",
                 "vault.view", "files.transfer",
                 "macros.manage.own"] + list(OWN_PERMISSIONS),
    "Auditor": ["dashboard.view", "connections.view", "audit.view",
                "reports.view", "reports.export", "sessions.view"],
    "Read-only": ["dashboard.view", "connections.view"],
}
HELP = {
    "Overview": "Connection tree with health dots, active sessions, gateway health and recording disk usage at a glance. Sessions run in the browser through the MosGate gateway — nothing is installed on target hosts, but targets must be reachable from the gateway host.",
    "Connections": "With the create-own permissions (Operator and Admin by default) you can add your own folders, hosts and vault credentials without an administrator: they are private to you (Super Admins can see everything for oversight), and only you can edit, move, duplicate or delete them. Sharing an item with other users, or ticking Visible to all, needs the assignments permission. Folders inherit credentials and policy (clipboard copy/paste, read-only, session minutes) down to child folders and connections; a connection's own credential/policy wins over its folder's. Use the header search and the tree (Recent, Favourites, Folders, Tags). Import and Export live under Manage -> Data -> Import / Export and are per user: export contains only your own or visible-to-you connections (Super Admins may export all), never credentials; import creates private items for the importer. Wake-on-LAN needs a MAC address in the connection options.",
    "Sessions & recording": "RDP, SSH and VNC sessions open in tabs, split view or a pop-out window. Recording policy: every non-Super-Admin session is recorded with no opt-out; Super Admin sessions are NOT recorded by default, but a Super Admin can opt in under Settings (Record my (Super Admin) sessions). Recordings are available only to Super Admins. Audit metadata (who connected where and when) is still logged for Super Admin sessions even when they are not recorded. Recordings are kept for the configured retention period under a hard size cap, oldest deleted first. A warning appears when recording disk usage reaches 80% of the cap. Finished recordings are gzip-compressed at rest to save disk; Play and Download decompress transparently, and the Recordings list shows stored vs original size. Mouse movement is excluded from new recordings by default (Settings can change this), so playback does not show cursor movement; existing recordings are unchanged. Recordings can be played back in the browser from the Recordings view (Play button), or downloaded as raw .guac files — .guac is the Guacamole recording format, not an MP4 video, so use Play to watch here. RDP connections have Turbo, Efficient (default), Balanced and Quality presets — Efficient uses 16-bit colour and turns desktop effects off to shrink sessions and recordings; changing a preset affects the next session only. Sessions are limited per user and by a maximum session length.",
    "Session tabs": "Click a connection in the tree, Recent/Favourites or the list to open it in a session tab in the main page (mRemote-style). Clicking a connection that already has a tab focuses that tab instead of opening a duplicate; use the tab menu (▾ or right-click) -> Duplicate session for a second tab to the same host. Alt+click or the \u24d8 button inspects a connection without connecting; the Inspector follows the opened/focused tab. Tabs show protocol, state (connecting/connected/ended/failed) and REC / Not recorded, stay visible while you use Manage views (sessions keep running), and scroll sideways when there are many. The tab menu also has Pop-out, Split with this tab, Inspect, Reconnect (ended/failed tabs reconnect in the same tab) and Disconnect & close; closing an active tab asks first, the Disconnect button in the session bar does not. Shortcuts: Alt+] / Alt+[ next/previous tab, Alt+1..9 jump to a tab, Alt+W close the active tab (Ctrl+Tab/Ctrl+W belong to the browser itself).",
    "Vault": "Operators can add and rotate their own credentials (vault.create.own); they stay private unless an administrator links them or ticks Visible to all. Credentials are write-only: once saved, a secret is encrypted at rest, injected into the session server-side at connect time, and never shown in the browser, URLs, logs or audit. Leaving the secret blank when editing keeps the existing one. A credential in use by a connection or folder cannot be deleted unless forced.",
    "Users, profiles & assignments": "RBAC profiles are customisable data (Manage -> RBAC profiles): create, clone, edit and delete profiles with granular permission checkboxes; changes apply immediately. Built-ins: Super Admin (locked, all permissions, break-glass — at least one active Super Admin always), Admin, Operator, Auditor, Read-only. Recordings, Telegram and log streaming are Super-Admin-only and can never be granted to another profile. Folders, hosts and vault credentials are visible to non-Super-Admins ONLY when linked to that user or their profile (folder links are inherited), when they created the item, or when explicitly ticked Visible to all users in the editor. There is no implicit everyone access: an item with no links is Super-Admin-only until linked. Folders appear only when linked or needed as the path to a visible host. Recent and Favourites are per-user and only ever show hosts still visible to you. Self-service: connections.create.own / folders.create.own / vault.create.own (Operator + Admin by default, revocable per profile; Auditor/Read-only do not get them) let a user create and manage their own private folders, hosts and credentials — up to 500 of each — without relying on an administrator. They cannot edit, move or delete other users\u2019 items (even ones linked to them or visible to all: connect/inspect only), cannot place items inside shared folders to publish them, and cannot link items to others or tick Visible to all without assignments.manage. Super Admins see everyone\u2019s items for oversight. Unlinked hosts are hidden everywhere — tree, list, search, connect, health, bulk, export, reports and audit. Any user can enrol TOTP two-factor; once enrolled, login requires a code.",
    "Audit & reports": "Logins, connections, sessions, vault, users, profiles, assignments, settings, health changes, Wake-on-LAN and recording downloads are audited with user, host, protocol, severity and IP. Filter and export CSV. Reports (Manage -> Reports) is an enterprise builder: cover, KPIs, colourful charts identical in preview and PDF, wrapping tables, sections/filters/chart type/theme/page options, saved templates, PDF and CSV export. Report data is RBAC-scoped: non-Super-Admins never see recordings or unassigned hosts. Secrets are never written to the audit log.",
    "Telegram (Super Admin only)": "Telegram is available only to Super Admins: one bot/chat plus customisable alert rules — user logs in (specific user or any), failed login, session start/end, SSH command matches, host down/up, health, recording, vault/user/profile/assignment changes, audit/log text match. Per rule: filters, message template with placeholders and preview, quiet hours, cooldown, test send and sent history. Command rules match completed SSH typed command lines in memory only; the command is never stored or logged (it may contain passwords). RDP/VNC keystrokes are not reliably a command line and are not claimed. Bot token encrypted, write-only, masked. Off until configured.",
    "Log streaming (Super Admin only)": "Stream audit, auth, session, health and recording-metadata events to syslog collectors: multiple destinations, UDP/TCP/TLS, RFC 5424 or CEF, facility/severity mapping, source and text filters, persistent queue with retry/backoff so a dead receiver never blocks MosGate, delivery stats/history and Send test. Never recording content or secrets. Off by default with zero destinations until a Super Admin adds one.",
    "Snippets": "Snippets button in the session tab bar: click a snippet to run it (typed with Enter) in the active SSH session; if that session is still connecting it is queued and runs on connect. Create/edit/delete personal snippets, and global snippets with the snippets.manage permission. Broadcast types a command, with Enter, into the SSH tabs you tick (connecting tabs are queued). Clicking a session pane focuses it for keyboard input; keys typed while a session connects are queued, not dropped. Manage in the left nav is grouped (Sessions & recordings, Access, Monitoring, Data, Integrations, System) and each group collapses; the group containing the open page stays expanded.",
    "Import": "Manage -> Data -> Import / Export (per user): mRemoteNG XML (confCons.xml), CSV (download the template; MosGate Export CSV also imports) and .rdp files (one or many). Preview first: each item shows new / duplicate / unsupported / invalid with a reason; RDP, SSH, VNC and Telnet import — HTTP and other mRemoteNG protocols are reported unsupported. Choose a destination folder and duplicate handling (skip by default, import anyway, or update your own existing hosts). Imports are private to you unless an administrator with the assignments permission shares them. mRemoteNG passwords are encrypted with its master password and are NOT imported — hosts arrive without passwords; optionally create vault entries from usernames only. If a CSV has a password column you may tick to import those passwords into the encrypted vault; they are never shown or logged. Max 2 MB / 1000 items per import.",
    "Shadowing, files, macros": "Live sessions (Manage -> Sessions & recordings) needs sessions.shadow (Super Admin by default, grantable per profile): watch a live session read-only in a tab, or take control with sessions.shadow.control. The watched user always sees a Watched-by banner — no covert shadowing — and start/stop/control are audited. Shadowing does not give recording access. Files button on an SSH session (files.transfer, Operator+ by default) opens SFTP browse/upload/download/mkdir/rename/delete (25 MB cap, audited); RDP drive redirection and VNC/Telnet file transfer are not available. Macros (macros.manage.own, Operator+ for your own) run a command set over SSH on selected hosts now, or on a schedule with macros.schedule (Admin+ by default; daily/weekly/interval, Europe/London default). Destructive-looking commands and plaintext secrets warn and need confirmation.",
    "Session log, MP4, anomalies (Super Admin only)": "Session log (Manage -> Sessions & recordings) lists completed SSH/Telnet command lines with timestamps \u2014 Super-Admin-only and ungrantable, like recordings. It follows recording policy: non-Super-Admin sessions always logged, Super Admin only when opted in. Passwords are never stored: login and ssh/scp/sftp/sudo/su/login/enable prompt answers (including retries and 2FA) are stored only as ******** (fixed asterisks, never plaintext or length), as are inline secrets. Masking uses terminal echo and output-burst signals from the gateway stream, so real commands stay visible — including the first command after vault/key auto-login. A command typed into a no-echo prompt may still mask rather than risk a password leaking. MP4 export of recordings (Recordings -> MP4) is Super-Admin-only and ungrantable: queued conversion with progress + cancel, download when done; long recordings take a while. Anomaly alerts (Manage -> Monitoring) are Super-Admin-only and ungrantable: failed-login bursts, first-time host, mass sessions, off-hours/unusual login time (baseline from your own login hours; silent until 5 prior logins), dormant user, large transfers, recording spike and privilege changes \u2014 toggleable thresholds, acknowledge/dismiss, Telegram/syslog feed, header count for Super Admins only.",
    "RDP performance": "Presets (connection/folder/Settings): Turbo (most aggressive: 16-bit colour, all effects off, caches on, audio/printing/drive off, remote resolution capped at 1920x1080), Efficient (default, 16-bit, effects off), Balanced (24-bit, font smoothing), Quality (24-bit, all effects, lossless). Changing a preset affects the next session only. Perf button in the session bar toggles a live overlay: browser-measured input-to-paint latency, FPS, bandwidth, resolution/preset/recording state, and RTT to the MosGate gateway (app ping). High RTT points at the browser-to-MosGate network; low RTT with low FPS/high latency points at the gateway host, the Windows host, or rendering. Adaptive quality (per connection, off by default) steps the remote resolution scale down when laggy and back up with headroom, with hysteresis; preset parameters are fixed when guacd connects, so live preset switching would need a reconnect and is not faked. Honest limits: guacd 1.5.5 has no RDP Graphics Pipeline/GFX, H.264 or UDP transport (GFX arrived in Guacamole 1.6.0; H.264 offering is a later proposal), and glyph caching is disabled by FreeRDP regardless of settings — so MosGate cannot match Citrix HDX (UDP + H.264/H.265 + client rendering). It squeezes the existing path instead. Windows-host tuning (your host, not applied by MosGate): enable the RDP Graphics Pipeline/RemoteFX via Group Policy (Computer Configuration -> Administrative Templates -> Windows Components -> Remote Desktop Services -> Remote Desktop Session Host -> Remote Session Environment: 'Use the hardware default graphics adapter', 'Prioritize H.264/AVC 444 graphics mode' where supported, 'Configure compression for RemoteFX data' = optimized for performance), allow UDP 3389 in Windows Firewall for native clients, cap frame rate via 'Limit the maximum color depth' 16-bit for VDI pools, disable visual effects/wallpaper via policy, and keep the host wired. Test steps: same host, same window size, note overlay RTT/latency/FPS on Efficient, reconnect on Turbo, compare; then enable Adaptive and watch the scale indicator.",
    "Limits": "Browser limits apply: smartcard/USB redirection is not available; RDP drive redirection is off (use SFTP on SSH). Approvals, Screen Wall and HTTPS consoles are Stage 2. LDAP/Entra sign-in is a later stage — local accounts plus TOTP for now.",
}

# ------------------------------------------------------------------ helpers
def now_ts():
    return int(time.time())

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class ApiError(Exception):
    def __init__(self, status, message, extra=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra or {}

ROLE_ALIASES = {"admin": "Admin", "administrator": "Admin",
                "super_admin": "Super Admin", "superadmin": "Super Admin",
                "operator": "Operator", "auditor": "Auditor",
                "viewer": "Read-only", "view-only": "Read-only",
                "readonly": "Read-only", "read_only": "Read-only"}

def canonical_role(role):
    role = str(role or "").strip()
    if role in ROLES:
        return role
    return ROLE_ALIASES.get(role.lower(), role)

def role_permissions(role):
    """Pure: permission list for a built-in role name ([] if unknown)."""
    return list(ROLES.get(role or "", []))

def is_super_admin(user):
    if not user:
        return False
    user = dict(user)
    return (user.get("role") == "Super Admin"
            or user.get("profile_name") == "Super Admin")

def sanitise_permissions(value, profile_name=""):
    """Validate a permission list from the API. Super-Admin-only
    permissions are stripped/rejected for every other profile."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ApiError(400, "permissions must be a list")
    out = []
    for perm in value:
        perm = str(perm or "").strip()
        if perm not in PERMISSIONS:
            raise ApiError(400, f"unknown permission: {perm}")
        if perm in SUPER_ONLY_PERMISSIONS and \
                profile_name != "Super Admin":
            raise ApiError(400, f"{perm} is Super-Admin-only and "
                                "cannot be granted to another profile")
        if perm not in out:
            out.append(perm)
    return out

def user_permissions(c, user):
    """Effective permissions, re-read from the profile row on every
    request so profile edits apply immediately. Super Admin always
    has everything; super-only permissions are stripped for others
    even if a legacy/hand-edited profile row contains them."""
    if not user:
        return []
    user = dict(user)
    if is_super_admin(user):
        return list(PERMISSIONS)
    perms = None
    if user.get("profile_id"):
        row = c.execute("SELECT permissions_json FROM profiles WHERE id=?",
                        (user["profile_id"],)).fetchone()
        if row:
            perms = _json_list(row[0])
    if perms is None:
        perms = role_permissions(user.get("role"))
    return [p for p in perms if p in PERMISSIONS
            and p not in SUPER_ONLY_PERMISSIONS]

def has_perm(c, user, perm):
    return perm in user_permissions(c, user)

def recording_enabled_for_user(user):
    """Mo's recording policy (2026-12-16): ON by default for every
    user EXCEPT Super Admins, who are not recorded unless they have
    explicitly opted in (Settings -> Record my (Super Admin)
    sessions, stored per user, default off). Non-Super-Admins have
    no opt-out."""
    user = dict(user)
    if user.get("role") == "Super Admin":
        return bool(user.get("record_own_sessions"))
    return True

def _int_range(value, lo, hi, label):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, f"{label} must be a whole number")
    if isinstance(value, bool) or not lo <= v <= hi:
        raise ApiError(400, f"{label} must be between {lo} and {hi}")
    return v

def _str(value, label, max_len=500, required=False, default=""):
    if value is None:
        value = default
    if not isinstance(value, str):
        raise ApiError(400, f"{label} must be text")
    value = value.strip()
    if required and not value:
        raise ApiError(400, f"{label} is required")
    if len(value) > max_len:
        raise ApiError(400, f"{label} is too long (max {max_len})")
    return value

def _bool(value, label, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in ("true", "false",
                                                    "1", "0", "yes", "no"):
        return value.lower() in ("true", "1", "yes")
    raise ApiError(400, f"{label} must be true or false")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")

def valid_username(name):
    return bool(isinstance(name, str) and _USERNAME_RE.match(name))

def valid_hostname(host):
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(host))

def valid_mac(mac):
    return bool(isinstance(mac, str) and _MAC_RE.match(mac.strip()))

def normalise_tags(value):
    """Accept a comma string or list -> de-duplicated list of tags."""
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, list):
        items = value
    else:
        raise ApiError(400, "tags must be a comma-separated string or list")
    out = []
    for item in items:
        tag = _str(item, "tag", 64).lower()
        if tag and tag not in out:
            out.append(tag)
    if len(out) > 32:
        raise ApiError(400, "too many tags (max 32)")
    return out

# ------------------------------------------------------- secrets / passwords
def master_key():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    env = os.environ.get("MOSGATE_MASTER_KEY", "")
    if env:
        return hashlib.sha256(env.encode()).digest()
    p = DATA_DIR / "master.key"
    if not p.exists():
        p.write_bytes(secrets.token_bytes(32))
        try:
            p.chmod(0o600)
        except OSError:
            pass
    return p.read_bytes()[:32].ljust(32, b"\0")

def _dev_stream(key, nonce, length):
    out, counter = b"", 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">I", counter),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]

def encrypt_secret(plain):
    if plain is None or plain == "":
        return ""
    key = master_key()
    try:
        from cryptography.fernet import Fernet
        return "fernet:" + Fernet(base64.urlsafe_b64encode(key)).encrypt(
            str(plain).encode()).decode()
    except Exception:
        # Dev fallback only (cryptography absent): XOR keystream + HMAC tag.
        nonce = secrets.token_bytes(16)
        data = str(plain).encode()
        cipher = bytes(a ^ b for a, b in
                       zip(data, _dev_stream(key, nonce, len(data))))
        tag = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
        return "dev1:" + base64.urlsafe_b64encode(nonce + tag + cipher).decode()

def decrypt_secret(token):
    if not token:
        return ""
    key = master_key()
    if token.startswith("fernet:"):
        from cryptography.fernet import Fernet
        return Fernet(base64.urlsafe_b64encode(key)).decrypt(
            token[7:].encode()).decode()
    if token.startswith("dev1:"):
        raw = base64.urlsafe_b64decode(token[5:].encode())
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        expect = hmac.new(key, b"tag" + nonce + cipher,
                          hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise ValueError("secret integrity check failed")
        return bytes(a ^ b for a, b in
                     zip(cipher, _dev_stream(key, nonce, len(cipher)))).decode()
    return ""

def hash_password(password):
    try:
        from argon2 import PasswordHasher
        return PasswordHasher().hash(password)
    except Exception:
        salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
        return "pbkdf2$600000$" + base64.b64encode(salt).decode() + "$" + \
            base64.b64encode(dk).decode()

def check_password(password, stored):
    if not stored:
        return False
    try:
        if stored.startswith("$argon2"):
            from argon2 import PasswordHasher
            from argon2.exceptions import VerifyMismatchError
            try:
                return PasswordHasher().verify(stored, password)
            except VerifyMismatchError:
                return False
        if stored.startswith("pbkdf2$"):
            _, iters, salt_b64, dk_b64 = stored.split("$", 3)
            dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     base64.b64decode(salt_b64), int(iters))
            return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except Exception:
        return False
    return False

MASK = "********"  # fixed length: never reveals secret length

_SECRET_SUBS = [
    # private keys
    (re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*"
                r"PRIVATE KEY-----", re.S), MASK),
    # URL credentials scheme://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)"),
     r"\g<1>" + MASK + r"\g<3>"),
    # Authorization headers / bearer + basic tokens
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)?\s*)"
                r"\S+"), r"\g<1>" + MASK),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
     r"\g<1> " + MASK),
    # assignments password=/pwd:/token=... quoted or bare
    (re.compile(r"(?i)\b(password|passwd|pwd|passphrase|secret|token|"
                r"api[_-]?key|access[_-]?key|secret[_-]?key|"
                r"client[_-]?secret|private[_-]?key|auth[_-]?token|"
                r"credential|aws_secret_access_key|session[_-]?key)"
                r"(\s*[:=]\s*)(\"[\^\"]*\"|'[^']*'|\S+)"),
     r"\g<1>\g<2>" + MASK),
    # long flags --password value / --token=value / --pass value
    (re.compile(r"(?i)(--(?:password|passwd|pass|pwd|token|secret|"
                r"api[-_]?key|auth|credential))(\s+|=)"
                r"(\"[\^\"]*\"|'[^']*'|\S+)"),
     r"\g<1>\g<2>" + MASK),
    # sshpass -p value, curl -u user:pass / --user user:pass
    (re.compile(r"(?i)\b(sshpass\s+-p\s*)\S+"), r"\g<1>" + MASK),
    (re.compile(r"(?i)(\s(?:-u|--user)\s+[^\s:]+:)\S+"),
     r"\g<1>" + MASK),
    # attached -p<value> (mysql-style); numeric-only is a port, keep it
    (re.compile(r"(?<![\w-])(-p)(?!\d+(?:\s|$))(\S{4,})"),
     r"\g<1>" + MASK),
    # well-known token shapes
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), MASK),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), MASK),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), MASK),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), MASK),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b"), MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
                r"[A-Za-z0-9_-]{4,}\b"), MASK),
]

def redact_text(text):
    """Mask secrets with fixed asterisks. Used for audit, syslog,
    Telegram, anomalies, reports, macro output and the session log —
    a secret must reach none of those sinks in plaintext."""
    out = str(text or "")
    for pattern, repl in _SECRET_SUBS:
        out = pattern.sub(repl, out)
    return out

# -------------------------------------------------------------------- TOTP
def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def _totp_key(secret_b32):
    s = re.sub(r"[\s-]", "", str(secret_b32 or "")).upper()
    s += "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s)

def totp_code(secret_b32, at_epoch=None, digits=6, period=30):
    counter = int(at_epoch if at_epoch is not None else now_ts()) // int(period)
    digest = hmac.new(_totp_key(secret_b32), struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** int(digits))).zfill(int(digits))

def verify_totp(secret_b32, code, at_epoch=None, window=1):
    code = re.sub(r"\s", "", str(code or ""))
    if not code.isdigit() or len(code) not in (6, 8):
        return False
    at = int(at_epoch if at_epoch is not None else now_ts())
    for step in range(-int(window), int(window) + 1):
        expect = totp_code(secret_b32, at + step * 30, digits=len(code))
        if hmac.compare_digest(expect, code):
            return True
    return False

def otpauth_uri(username, secret_b32, issuer="MosGate"):
    label = urllib.parse.quote(f"{issuer}:{username}")
    query = urllib.parse.urlencode(
        {"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
         "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{query}"

def generate_recovery_codes(count=8):
    return ["-".join(secrets.token_hex(2).upper() for _ in range(2))
            for _ in range(int(count))]

def hash_recovery_code(code):
    norm = re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()
    return hashlib.sha256(norm.encode()).hexdigest()

def check_recovery_code(code, hashed_codes):
    """(ok, remaining_hashes) — a used code is consumed."""
    digest = hash_recovery_code(code)
    remaining = [h for h in (hashed_codes or [])
                 if not hmac.compare_digest(str(h), digest)]
    return len(remaining) != len(hashed_codes or []), remaining

def mask_token(token):
    """Masked display for a stored bot token; never the secret itself."""
    token = str(token or "")
    if not token:
        return ""
    return "••••" + token[-4:] if len(token) > 4 else "••••"

# ----------------------------------------------------------------------- DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'Read-only', active INTEGER NOT NULL DEFAULT 1,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc TEXT NOT NULL DEFAULT '',
  totp_pending_enc TEXT NOT NULL DEFAULT '',
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_recovery_json TEXT NOT NULL DEFAULT '[]',
  record_own_sessions INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', last_login TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS auth_sessions(token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS folders(id INTEGER PRIMARY KEY,
  parent_id INTEGER, name TEXT NOT NULL DEFAULT '', credential_id INTEGER,
  policy_json TEXT NOT NULL DEFAULT '{}',
  visible_to_all INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'password',
  username TEXT NOT NULL DEFAULT '', secret_enc TEXT NOT NULL DEFAULT '',
  passphrase_enc TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
  visible_to_all INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  rotated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS connections(id INTEGER PRIMARY KEY,
  folder_id INTEGER, name TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT 'ssh', hostname TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 22, username TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '', credential_id INTEGER,
  tags TEXT NOT NULL DEFAULT '', favourite INTEGER NOT NULL DEFAULT 0,
  visible_to_all INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '', options_json TEXT NOT NULL DEFAULT '{}',
  health_status TEXT NOT NULL DEFAULT 'unknown', health_ms REAL,
  health_checked_at TEXT NOT NULL DEFAULT '',
  last_session_at TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '',
  connection_id INTEGER, connection_name TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  recording_name TEXT NOT NULL DEFAULT '',
  recording_bytes INTEGER NOT NULL DEFAULT 0,
  recording_original_bytes INTEGER NOT NULL DEFAULT 0,
  recording_stored_bytes INTEGER NOT NULL DEFAULT 0,
  recording_compressed INTEGER NOT NULL DEFAULT 0,
  recording_deleted INTEGER NOT NULL DEFAULT 0,
  recording_enabled INTEGER NOT NULL DEFAULT 1,
  client_ip TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
  width INTEGER NOT NULL DEFAULT 1280, height INTEGER NOT NULL DEFAULT 720,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  tunnel_token_hash TEXT NOT NULL DEFAULT '',
  tunnel_expires_at INTEGER NOT NULL DEFAULT 0,
  created_epoch INTEGER NOT NULL DEFAULT 0,
  perf_json TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '', obj TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
  protocol TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_rules(user_id INTEGER PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0, bot_token_enc TEXT NOT NULL DEFAULT '',
  chat_id TEXT NOT NULL DEFAULT '', events_json TEXT NOT NULL DEFAULT '[]',
  quiet_start TEXT NOT NULL DEFAULT '', quiet_end TEXT NOT NULL DEFAULT '',
  cooldown_min INTEGER NOT NULL DEFAULT 30,
  updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_history(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, event_key TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '', sent_at TEXT NOT NULL DEFAULT '',
  sent_epoch INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS saved_views(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '',
  filters_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS snippets(id INTEGER PRIMARY KEY,
  user_id INTEGER, name TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '', is_global INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL, description TEXT NOT NULL DEFAULT '',
  permissions_json TEXT NOT NULL DEFAULT '[]',
  builtin INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS assignments(id INTEGER PRIMARY KEY,
  object_type TEXT NOT NULL, object_id INTEGER NOT NULL,
  subject_type TEXT NOT NULL, subject_id INTEGER NOT NULL,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  UNIQUE(object_type,object_id,subject_type,subject_id));
CREATE TABLE IF NOT EXISTS user_favourites(user_id INTEGER NOT NULL,
  connection_id INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(user_id,connection_id));
CREATE TABLE IF NOT EXISTS telegram_config(id INTEGER PRIMARY KEY CHECK(id=1),
  enabled INTEGER NOT NULL DEFAULT 0, bot_token_enc TEXT NOT NULL DEFAULT '',
  chat_id TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS telegram_alert_rules(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  trigger_type TEXT NOT NULL DEFAULT 'login',
  filters_json TEXT NOT NULL DEFAULT '{}',
  template TEXT NOT NULL DEFAULT '',
  quiet_start TEXT NOT NULL DEFAULT '', quiet_end TEXT NOT NULL DEFAULT '',
  cooldown_min INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS syslog_destinations(id INTEGER PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  protocol TEXT NOT NULL DEFAULT 'udp', host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 514, format TEXT NOT NULL DEFAULT 'rfc5424',
  facility INTEGER NOT NULL DEFAULT 16,
  min_severity TEXT NOT NULL DEFAULT 'info',
  sources_json TEXT NOT NULL DEFAULT '[]',
  filters_json TEXT NOT NULL DEFAULT '{}',
  tls_verify INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS syslog_queue(id INTEGER PRIMARY KEY,
  destination_id INTEGER NOT NULL, payload TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_epoch INTEGER NOT NULL DEFAULT 0,
  created_epoch INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS syslog_history(id INTEGER PRIMARY KEY,
  destination_id INTEGER, destination_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
  sent_at TEXT NOT NULL DEFAULT '', sent_epoch INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS report_templates(id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '',
  config_json TEXT NOT NULL DEFAULT '{}',
  shared INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS session_commands(id INTEGER PRIMARY KEY,
  session_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
  connection_name TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT '', command TEXT NOT NULL DEFAULT '',
  masked INTEGER NOT NULL DEFAULT 0, ts TEXT NOT NULL DEFAULT '',
  epoch INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS macros(id INTEGER PRIMARY KEY,
  owner TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '', variables_json TEXT NOT NULL DEFAULT '[]',
  connection_ids_json TEXT NOT NULL DEFAULT '[]',
  schedule_type TEXT NOT NULL DEFAULT 'none',
  schedule_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 0,
  next_run_epoch INTEGER NOT NULL DEFAULT 0,
  last_run_at TEXT NOT NULL DEFAULT '', last_status TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS macro_runs(id INTEGER PRIMARY KEY,
  macro_id INTEGER, macro_name TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '', trigger TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '',
  results_json TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS anomalies(id INTEGER PRIMARY KEY,
  rule TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'warn',
  username TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '', dedupe_key TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', ts TEXT NOT NULL DEFAULT '',
  epoch INTEGER NOT NULL DEFAULT 0, ack_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mp4_jobs(id INTEGER PRIMARY KEY,
  session_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
  connection_name TEXT NOT NULL DEFAULT '',
  quality TEXT NOT NULL DEFAULT 'efficient',
  status TEXT NOT NULL DEFAULT 'queued', progress INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '', output_name TEXT NOT NULL DEFAULT '',
  output_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', finished_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS file_transfers(id INTEGER PRIMARY KEY,
  username TEXT NOT NULL DEFAULT '', connection_name TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '', direction TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL DEFAULT 0,
  ts TEXT NOT NULL DEFAULT '', epoch INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS session_commands_epoch ON session_commands(epoch);
CREATE INDEX IF NOT EXISTS anomalies_status ON anomalies(status, epoch);
CREATE INDEX IF NOT EXISTS macros_next ON macros(enabled, next_run_epoch);
CREATE INDEX IF NOT EXISTS assignments_obj ON assignments(object_type,object_id);
CREATE INDEX IF NOT EXISTS assignments_subj ON assignments(subject_type,subject_id);
CREATE INDEX IF NOT EXISTS syslog_queue_due ON syslog_queue(status,next_attempt_epoch);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id, status);
CREATE INDEX IF NOT EXISTS connections_folder ON connections(folder_id);
"""
DEFAULT_SETTINGS = {"sessionlog_retention_days": "30",
                    "anomaly_rules_json": "",
                    "recording_retention_days": "30",
                    "recording_cap_mb": "512",
                    "recording_exclude_mouse": "1",
                    "rdp_default_quality": "efficient",
                    "session_max_minutes": "120",
                    "health_interval_min": "5"}
RDP_QUALITY_PRESETS = ("turbo", "efficient", "balanced", "quality")

class DBConnection(sqlite3.Connection):
    def __exit__(self, *args):
        result = super().__exit__(*args)
        self.close()
        return result

def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30, factory=DBConnection)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=30000")
    return c

def init_db():
    RECORDINGS_DIR.mkdir(parents=True, exist_ok=True)
    with _db_lock, connect() as c:
        _fav_existed = bool(c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='user_favourites'").fetchone())
        c.executescript(SCHEMA)
        # 1.1.1 strict visibility: explicit visible_to_all opt-in,
        # default OFF, existing objects are NOT marked visible-to-all.
        for _tbl in ("folders", "connections", "credentials"):
            _cols = {r[1] for r in c.execute(
                f"PRAGMA table_info({_tbl})")}
            if "visible_to_all" not in _cols:
                c.execute(f"ALTER TABLE {_tbl} ADD COLUMN "
                          "visible_to_all INTEGER NOT NULL DEFAULT 0")
        if not _fav_existed:
            # Legacy global favourite flag becomes Super Admins' own
            # favourites only — never everyone's.
            c.execute(
                "INSERT OR IGNORE INTO user_favourites(user_id,"
                "connection_id,created_at) SELECT u.id, cn.id, ? "
                "FROM users u JOIN connections cn ON cn.favourite=1 "
                "WHERE u.role='Super Admin'", (now_iso(),))
        # 1.0.2 recording-compression columns on pre-existing DBs.
        cols = {r[1] for r in c.execute("PRAGMA table_info(sessions)")}
        for col in ("recording_original_bytes", "recording_stored_bytes",
                    "recording_compressed"):
            if col not in cols:
                c.execute(f"ALTER TABLE sessions ADD COLUMN {col} "
                          "INTEGER NOT NULL DEFAULT 0")
        if "recording_enabled" not in cols:
            # Pre-1.0.2 sessions were all recorded.
            c.execute("ALTER TABLE sessions ADD COLUMN recording_enabled "
                      "INTEGER NOT NULL DEFAULT 1")
        if "perf_json" not in cols:
            c.execute("ALTER TABLE sessions ADD COLUMN perf_json "
                      "TEXT NOT NULL DEFAULT ''")
        for _col, _ddl in (("shadow_of", "TEXT NOT NULL DEFAULT ''"),
                           ("shadow_control",
                            "INTEGER NOT NULL DEFAULT 0")):
            if _col not in cols:
                c.execute(f"ALTER TABLE sessions ADD COLUMN {_col} {_ddl}")
        user_cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        if "record_own_sessions" not in user_cols:
            # Super Admin opt-in; default OFF for everyone.
            c.execute("ALTER TABLE users ADD COLUMN record_own_sessions "
                      "INTEGER NOT NULL DEFAULT 0")
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)", (k, v))
        # --- 1.1.0: customisable RBAC profiles -------------------
        ucols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        if "profile_id" not in ucols:
            c.execute("ALTER TABLE users ADD COLUMN profile_id INTEGER")
        hcols = {r[1] for r in c.execute(
            "PRAGMA table_info(telegram_history)")}
        for col, ddl in (("rule_id", "INTEGER"),
                         ("rule_name", "TEXT NOT NULL DEFAULT ''"),
                         ("message", "TEXT NOT NULL DEFAULT ''")):
            if col not in hcols:
                c.execute(f"ALTER TABLE telegram_history ADD COLUMN "
                          f"{col} {ddl}")
        seed_profiles(c)
        # Telegram becomes Super-Admin-only: migrate a Super Admin's
        # existing per-user bot/chat into the singleton config, then
        # disable + wipe every non-Super-Admin telegram config so no
        # token lingers for a role that may no longer use it.
        if not c.execute("SELECT 1 FROM telegram_config WHERE id=1").fetchone():
            row = c.execute(
                "SELECT t.*, u.username FROM telegram_rules t "
                "JOIN users u ON u.id=t.user_id "
                "WHERE u.role='Super Admin' AND t.bot_token_enc<>'' "
                "ORDER BY t.enabled DESC LIMIT 1").fetchone()
            if row:
                c.execute("INSERT INTO telegram_config(id,enabled,"
                          "bot_token_enc,chat_id,updated_by,updated_at) "
                          "VALUES(1,?,?,?,?,?)",
                          (row["enabled"], row["bot_token_enc"],
                           row["chat_id"], row["username"], now_iso()))
        c.execute("UPDATE telegram_rules SET enabled=0, bot_token_enc='', "
                  "chat_id='' WHERE user_id IN (SELECT id FROM users "
                  "WHERE role<>'Super Admin')")
        # 1.2.3: session log must never hold a plaintext password —
        # re-mask stored rows with the auth state machine.
        try:
            remask_session_commands(c)
        except Exception:
            pass
        # Event poller watermark: never replay history on upgrade.
        if not get_setting(c, "event_audit_watermark"):
            top = c.execute("SELECT COALESCE(MAX(id),0) FROM audit").fetchone()[0]
            set_setting(c, "event_audit_watermark", top)
        c.commit()

def get_setting(c, key, default=""):
    row = c.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return row[0] if row else default

def set_setting(c, key, value):
    c.execute("INSERT INTO settings(k,v) VALUES(?,?) "
              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))

def get_setting_int(c, key, default):
    try:
        return int(get_setting(c, key, str(default)))
    except (TypeError, ValueError):
        return default

def audit(c, username, action, obj="", detail="", ip="", severity="info",
          protocol="", host=""):
    """Insert one audit row. Secrets must never be passed in; detail is
    redacted defensively. Caller commits."""
    if severity not in ("info", "warn", "critical"):
        severity = "info"
    c.execute("INSERT INTO audit(ts,username,action,obj,detail,severity,"
              "protocol,host,ip) VALUES(?,?,?,?,?,?,?,?,?)",
              (now_iso(), username or "", action, str(obj)[:300],
               redact_text(detail)[:1000], severity, protocol or "",
               str(host or "")[:300], ip or ""))

def setup_required(c):
    return c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

def _json_obj(text, default=None):
    try:
        value = json.loads(text or "{}")
        return value if isinstance(value, dict) else (default or {})
    except (ValueError, TypeError):
        return default or {}

def _json_list(text):
    try:
        value = json.loads(text or "[]")
        return value if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []

# ------------------------------------------------------------- policy/folders
POLICY_DEFAULTS = {"clipboard_copy": True, "clipboard_paste": True,
                   "read_only": False, "session_minutes": None,
                   "adaptive_quality": False}
_POLICY_ALIASES = {"disable_copy": ("clipboard_copy", True),
                   "disable_paste": ("clipboard_paste", True),
                   "readonly": ("read_only", False),
                   "read-only": ("read_only", False)}

def validate_policy(value, label="policy"):
    """Normalise a policy dict; unknown keys are rejected."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ApiError(400, f"{label} must be an object")
    out = {}
    for key, val in value.items():
        if val is None:
            continue  # null = inherit / unset (frontend tri-state)
        if key in _POLICY_ALIASES:
            canon, invert = _POLICY_ALIASES[key]
            out[canon] = (not _bool(val, key)) if invert else _bool(val, key)
        elif key in ("clipboard_copy", "clipboard_paste", "read_only"):
            out[key] = None if val is None else _bool(val, key)
        elif key == "session_minutes":
            out[key] = None if val is None else _int_range(
                val, 1, 1440, "session_minutes")
        elif key == "rdp_quality":
            quality = _str(val, "rdp_quality", 16).lower()
            if quality not in RDP_QUALITY_PRESETS:
                raise ApiError(400, "rdp_quality must be turbo, efficient, "
                                    "balanced or quality")
            out[key] = quality
        elif key == "adaptive_quality":
            out[key] = _bool(val, key)
        else:
            raise ApiError(400, f"unknown policy key: {key}")
    return {k: v for k, v in out.items() if v is not None}

def policy_public(policy):
    """Canonical policy plus disable_* aliases (frontend shape)."""
    out = dict(policy or {})
    if "clipboard_copy" in out:
        out["disable_copy"] = not out["clipboard_copy"]
    if "clipboard_paste" in out:
        out["disable_paste"] = not out["clipboard_paste"]
    return out

def folder_chain(c, folder_id):
    """Folder rows from root down to folder_id ([] if none/missing).
    Cycle-safe."""
    chain, seen, current = [], set(), folder_id
    while current and current not in seen:
        seen.add(current)
        row = c.execute("SELECT * FROM folders WHERE id=?",
                        (current,)).fetchone()
        if not row:
            break
        chain.append(dict(row))
        current = row["parent_id"]
    chain.reverse()
    return chain

def effective_for_folder(c, folder_id):
    """(credential_id, policy) inherited through the folder chain."""
    credential_id, policy = None, dict(POLICY_DEFAULTS)
    for folder in folder_chain(c, folder_id):
        if folder.get("credential_id"):
            credential_id = folder["credential_id"]
        policy.update(validate_policy(_json_obj(folder.get("policy_json"))))
    return credential_id, policy

def effective_connection(c, conn):
    """Effective credential/policy/RDP quality for a connection row.

    Connection's own credential wins, else nearest folder ancestor's.
    Policy merges defaults -> root folder -> ... -> connection options.
    RDP quality: connection options.rdp_quality wins, else connection
    policy, else folder policy (nearest ancestor), else the global
    Settings default (efficient unless changed). Returns dict with
    credential_id, credential_source, policy, rdp_quality,
    rdp_quality_source."""
    conn = dict(conn)
    options = _json_obj(conn.get("options_json"))
    folder_cred, policy = effective_for_folder(c, conn.get("folder_id"))
    folder_quality = policy.get("rdp_quality")
    policy.update(validate_policy(options.get("policy")))
    own_quality = options.get("rdp_quality")
    if own_quality in RDP_QUALITY_PRESETS:
        quality, quality_source = own_quality, "connection"
    elif policy.get("rdp_quality") and \
            policy.get("rdp_quality") != folder_quality:
        quality, quality_source = policy["rdp_quality"], "connection"
    elif folder_quality:
        quality, quality_source = folder_quality, "folder"
    else:
        quality = get_setting(c, "rdp_default_quality", "efficient")
        if quality not in RDP_QUALITY_PRESETS:
            quality = "efficient"
        quality_source = "default"
    policy["rdp_quality"] = quality
    # Adaptive quality (1.3.0): connection option wins, else policy
    # (folder -> connection), default off. Resolution-scale only:
    # guacd preset params are fixed at connect, so live preset
    # switching would need a reconnect and is not faked.
    if "adaptive_quality" in options:
        adaptive = bool(options.get("adaptive_quality"))
        adaptive_source = "connection"
    elif policy.get("adaptive_quality"):
        adaptive, adaptive_source = True, "policy"
    else:
        adaptive, adaptive_source = False, "default"
    policy["adaptive_quality"] = adaptive
    if conn.get("credential_id"):
        credential_id, source = conn["credential_id"], "connection"
    elif folder_cred:
        credential_id, source = folder_cred, "folder"
    else:
        credential_id, source = None, "none"
    return {"credential_id": credential_id, "credential_source": source,
            "policy": policy, "rdp_quality": quality,
            "rdp_quality_source": quality_source,
            "adaptive_quality": adaptive,
            "adaptive_quality_source": adaptive_source}

def connection_is_critical(conn):
    conn = dict(conn)
    tags = normalise_tags(conn.get("tags") or "")
    options = _json_obj(conn.get("options_json"))
    return "critical" in tags or bool(options.get("critical"))


# ------------------------------------------- profiles / assignments (1.1.0)
PROFILE_DESCRIPTIONS = {
    "Super Admin": "Full access including recordings, Telegram and syslog. Locked.",
    "Admin": "Manage connections, folders, vault, assignments and settings.",
    "Operator": "Connect to assigned hosts; create and manage own private folders, hosts and credentials; snippets.",
    "Auditor": "Audit and reports (no recordings).",
    "Read-only": "View assigned hosts only.",
}

def seed_profiles(c):
    """Seed built-in profiles once; link existing users by role name.
    Existing customised profiles are never overwritten on upgrade,
    except Super Admin which is always re-locked to all permissions."""
    for name, perms in ROLES.items():
        row = c.execute("SELECT id FROM profiles WHERE name=?",
                        (name,)).fetchone()
        if not row:
            c.execute("INSERT INTO profiles(name,description,"
                      "permissions_json,builtin,locked,created_by,"
                      "created_at,updated_at) VALUES(?,?,?,?,?,'system',?,?)",
                      (name, PROFILE_DESCRIPTIONS.get(name, ""),
                       json.dumps(perms), 1,
                       1 if name == "Super Admin" else 0,
                       now_iso(), now_iso()))
        elif name == "Super Admin":
            c.execute("UPDATE profiles SET permissions_json=?, builtin=1, "
                      "locked=1 WHERE name='Super Admin'",
                      (json.dumps(list(PERMISSIONS)),))
    # 1.1.2 self-service migration (one-time, marker-guarded so a
    # later revocation by Mo is never undone on restart): add the
    # create-own permissions (+ vault.view for Operator, so they can
    # list/attach their own credentials) to the Admin/Operator
    # BUILT-IN profiles only. Custom profiles are unchanged until
    # edited; Auditor/Read-only do not get create-own.
    if not get_setting(c, "self_service_112_migrated"):
        for name, extra in (("Admin", list(OWN_PERMISSIONS)),
                            ("Operator", list(OWN_PERMISSIONS)
                             + ["vault.view"])):
            row = c.execute(
                "SELECT id, permissions_json FROM profiles "
                "WHERE name=? AND builtin=1", (name,)).fetchone()
            if row:
                perms = _json_list(row[1])
                merged = perms + [x for x in extra if x not in perms]
                if merged != perms:
                    c.execute(
                        "UPDATE profiles SET permissions_json=?, "
                        "updated_at=? WHERE id=?",
                        (json.dumps(merged), now_iso(), row[0]))
        set_setting(c, "self_service_112_migrated", "1")
    # 1.2.1 bundle migration (one-time, marker-guarded): default
    # grants to built-ins only; custom profiles unchanged; shadow
    # stays Super-Admin-only by default (grantable); super-only
    # permissions are never added to other profiles.
    if not get_setting(c, "bundle_120_migrated"):
        for name, extra in (
                ("Admin", ["files.transfer", "macros.manage.own",
                           "macros.schedule"]),
                ("Operator", ["files.transfer", "macros.manage.own"])):
            row = c.execute(
                "SELECT id, permissions_json FROM profiles "
                "WHERE name=? AND builtin=1", (name,)).fetchone()
            if row:
                perms = _json_list(row[1])
                merged = perms + [x for x in extra if x not in perms]
                if merged != perms:
                    c.execute(
                        "UPDATE profiles SET permissions_json=?, "
                        "updated_at=? WHERE id=?",
                        (json.dumps(merged), now_iso(), row[0]))
        set_setting(c, "bundle_120_migrated", "1")
    for user in c.execute("SELECT id, role FROM users "
                          "WHERE profile_id IS NULL").fetchall():
        prof = c.execute("SELECT id FROM profiles WHERE name=?",
                         (canonical_role(user["role"]),)).fetchone()
        if not prof:
            prof_id = c.execute(
                "INSERT INTO profiles(name,description,permissions_json,"
                "builtin,locked,created_by,created_at,updated_at) "
                "VALUES(?,?,?,0,0,'migration',?,?)",
                (user["role"] or "Custom", "Migrated from legacy role",
                 json.dumps([x for x in role_permissions(user["role"])
                             if x not in SUPER_ONLY_PERMISSIONS]),
                 now_iso(), now_iso())).lastrowid
        else:
            prof_id = prof[0]
        c.execute("UPDATE users SET profile_id=? WHERE id=?",
                  (prof_id, user["id"]))

def public_profile(c, row):
    row = dict(row)
    count = c.execute("SELECT COUNT(*) FROM users WHERE profile_id=?",
                      (row["id"],)).fetchone()[0]
    return {"id": row["id"], "name": row["name"],
            "description": row.get("description", ""),
            "permissions": _json_list(row.get("permissions_json")),
            "builtin": bool(row.get("builtin")),
            "locked": bool(row.get("locked")),
            "user_count": count,
            "created_by": row.get("created_by", ""),
            "created_at": row.get("created_at", ""),
            "updated_at": row.get("updated_at", "")}

def assignment_rows(c, object_type, object_id):
    return [dict(r) for r in c.execute(
        "SELECT * FROM assignments WHERE object_type=? AND object_id=? "
        "ORDER BY subject_type, subject_id", (object_type, object_id))]

def public_assignments(c, object_type, object_id):
    out = []
    for a in assignment_rows(c, object_type, object_id):
        label = ""
        if a["subject_type"] == "user":
            r = c.execute("SELECT username FROM users WHERE id=?",
                          (a["subject_id"],)).fetchone()
            label = r[0] if r else f"user {a['subject_id']}"
        else:
            r = c.execute("SELECT name FROM profiles WHERE id=?",
                          (a["subject_id"],)).fetchone()
            label = r[0] if r else f"profile {a['subject_id']}"
        out.append({"id": a["id"], "subject_type": a["subject_type"],
                    "subject_id": a["subject_id"], "label": label})
    return out

def _subject_matches(c, user, rows):
    uid, pid = user.get("id"), user.get("profile_id")
    return any((r["subject_type"] == "user" and r["subject_id"] == uid)
               or (r["subject_type"] == "profile"
                   and r["subject_id"] == pid) for r in rows)

_OBJECT_TABLES = {"folder": "folders", "connection": "connections",
                  "credential": "credentials"}

def _object_row(c, object_type, object_id):
    table = _OBJECT_TABLES.get(object_type)
    if not table:
        return None
    row = c.execute(f"SELECT * FROM {table} WHERE id=?",
                    (object_id,)).fetchone()
    return dict(row) if row else None

def _object_visible(c, user, object_type, object_id,
                    ancestor_folder_ids=()):
    """Strict visibility (1.1.1, Mo 2026-12-17): a non-Super-Admin
    sees an object ONLY if it (or an ancestor folder) is explicitly
    visible_to_all, they created it, or it/an ancestor folder is
    linked to them or their profile. No links = Super-Admin-only.
    Super Admin sees everything."""
    if is_super_admin(user):
        return True
    row = _object_row(c, object_type, object_id)
    if row is None:
        return False
    if row.get("visible_to_all"):
        return True
    if row.get("created_by") and \
            row["created_by"] == user.get("username"):
        return True
    rows = assignment_rows(c, object_type, object_id)
    for fid in ancestor_folder_ids:
        frow = _object_row(c, "folder", fid)
        if frow and frow.get("visible_to_all"):
            return True
        if frow and frow.get("created_by") == user.get("username"):
            # Creator of a folder keeps access to its contents only
            # when they also created/linked them? No: folder creator
            # manages the folder; contents follow their own rules
            # unless the folder is linked/visible-to-all. Keep strict.
            pass
        rows += assignment_rows(c, "folder", fid)
    return _subject_matches(c, user, rows)

def can_access_connection(c, user, conn):
    conn = dict(conn)
    ancestors = [f["id"] for f in folder_chain(c, conn.get("folder_id"))]
    return _object_visible(c, user, "connection", conn["id"], ancestors)

def can_access_folder(c, user, folder_id):
    if is_super_admin(user):
        return True
    chain = folder_chain(c, folder_id)
    if not chain:
        return False
    ancestors = [f["id"] for f in chain[:-1]]
    if _object_visible(c, user, "folder", folder_id, ancestors):
        return True
    # A folder stays visible only as the path to a visible
    # descendant folder/host. Empty/unlinked folders are hidden.
    kids = [r[0] for r in c.execute(
        "SELECT id FROM folders WHERE parent_id=?", (folder_id,))]
    if any(can_access_folder(c, user, k) for k in kids):
        return True
    return any(can_access_connection(c, user, r) for r in c.execute(
        "SELECT * FROM connections WHERE folder_id=?", (folder_id,)))

def can_access_credential(c, user, credential_id):
    return _object_visible(c, user, "credential", credential_id)

# ------------------------------------------------- ownership (1.1.2)
_MANAGE_PERM = {"folder": "folders.manage",
                "connection": "connections.manage",
                "credential": "vault.manage"}
_OWN_PERM = {"folder": "folders.create.own",
             "connection": "connections.create.own",
             "credential": "vault.create.own"}

def is_owner(user, row):
    return bool(user) and bool(row) and \
        dict(row).get("created_by") == user.get("username")

def can_edit_object(c, user, object_type, row):
    """Super Admin / manage-permission holders edit anything they can
    see; self-service users edit only their OWN objects. Linked or
    visible-to-all items belonging to someone else are connect/
    inspect only. Caller checks visibility (hidden = 404) first."""
    if not user or not row:
        return False
    if is_super_admin(user):
        return True
    perms = user_permissions(c, user)
    if _MANAGE_PERM[object_type] in perms:
        return True
    return _OWN_PERM[object_type] in perms and is_owner(user, row)

def require_create(c, user, object_type):
    """Create gate: full manage permission OR create-own."""
    perms = user_permissions(c, user)
    if is_super_admin(user) or _MANAGE_PERM[object_type] in perms \
            or _OWN_PERM[object_type] in perms:
        return perms
    raise ApiError(403, "Permission required: "
                        + _OWN_PERM[object_type]
                        + " (or " + _MANAGE_PERM[object_type] + ")")

def check_own_cap(c, user, object_type, perms):
    """Sanity cap for self-service creation (manage holders exempt)."""
    if is_super_admin(user) or _MANAGE_PERM[object_type] in perms:
        return
    table = _OBJECT_TABLES[object_type]
    count = c.execute(f"SELECT COUNT(*) FROM {table} "
                      "WHERE created_by=?",
                      (user["username"],)).fetchone()[0]
    if count >= MAX_OWN_OBJECTS:
        raise ApiError(409, f"You already have {count} of your own "
                            f"{object_type}s (limit "
                            f"{MAX_OWN_OBJECTS}) — delete some or ask "
                            "a Super Admin")

def folder_confers_visibility(c, folder_id):
    """True when placing an item in this folder would publish it:
    the folder or an ancestor is visible-to-all or linked to a
    user/profile (assignments are inherited by contents)."""
    for f in folder_chain(c, folder_id):
        if f.get("visible_to_all"):
            return True
        if assignment_rows(c, "folder", f["id"]):
            return True
    return False

def check_parent_folder(c, user, perms, folder_id, object_type):
    """Placement guard for create/move into a folder. Hidden folder
    = 404 (existing rule). Without assignments.manage nobody may
    publish by placing an item inside a shared folder; self-service
    users (no manage permission) may use only their own folders."""
    if not folder_id:
        return
    if not can_access_folder(c, user, folder_id):
        raise ApiError(404, "folder not found")
    if is_super_admin(user):
        return
    if _MANAGE_PERM[object_type] not in perms:
        row = _object_row(c, "folder", folder_id)
        if not is_owner(user, row):
            raise ApiError(403, "You can only add items to your own "
                                "folders — create a folder first, or "
                                "ask an administrator to link one")
    if "assignments.manage" not in perms and \
            folder_confers_visibility(c, folder_id):
        raise ApiError(403, "That folder is shared with other users; "
                            "placing an item in it would publish it. "
                            "Sharing needs the assignments "
                            "permission — use a private folder")

def visible_connections(c, user, rows):
    return [r for r in rows if can_access_connection(c, user, r)]

def visible_folders(c, user, rows):
    return [r for r in rows if can_access_folder(c, user, r["id"])]

def set_visible_to_all(c, actor, object_type, object_id, value):
    """Explicit everyone opt-in; caller checks assignments.manage
    and audits. Returns bool or None when value is None."""
    if value is None:
        return None
    flag = 1 if _bool(value, "visible_to_all") else 0
    table = _OBJECT_TABLES[object_type]
    c.execute(f"UPDATE {table} SET visible_to_all=? WHERE id=?",
              (flag, object_id))
    return bool(flag)

def user_favourite_ids(c, user):
    if not user:
        return set()
    return {r[0] for r in c.execute(
        "SELECT connection_id FROM user_favourites WHERE user_id=?",
        (user["id"],))}

def set_user_favourite(c, user, connection_id, favourite):
    if favourite:
        c.execute("INSERT OR IGNORE INTO user_favourites(user_id,"
                  "connection_id,created_at) VALUES(?,?,?)",
                  (user["id"], connection_id, now_iso()))
    else:
        c.execute("DELETE FROM user_favourites WHERE user_id=? "
                  "AND connection_id=?", (user["id"], connection_id))

def set_assignments(c, actor, object_type, object_id, value):
    """Replace assignments for one object from [{subject_type,
    subject_id}]. Validates subjects exist. Caller commits/audits."""
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 500:
        raise ApiError(400, "assignments must be a list (max 500)")
    wanted = []
    for item in value:
        if not isinstance(item, dict):
            raise ApiError(400, "each assignment must be an object")
        stype = str(item.get("subject_type") or "").strip()
        sid = _int_range(item.get("subject_id"), 1, 10 ** 9, "subject_id")
        table = {"user": "users", "profile": "profiles"}.get(stype)
        if not table:
            raise ApiError(400, "subject_type must be user or profile")
        if not c.execute(f"SELECT 1 FROM {table} WHERE id=?",
                         (sid,)).fetchone():
            raise ApiError(400, f"{stype} {sid} not found")
        if (stype, sid) not in wanted:
            wanted.append((stype, sid))
    c.execute("DELETE FROM assignments WHERE object_type=? AND object_id=?",
              (object_type, object_id))
    for stype, sid in wanted:
        c.execute("INSERT INTO assignments(object_type,object_id,"
                  "subject_type,subject_id,created_by,created_at) "
                  "VALUES(?,?,?,?,?,?)",
                  (object_type, object_id, stype, sid,
                   actor["username"], now_iso()))
    return wanted

def apply_assignment_fields(c, user, object_type, object_id, body,
                            ip="", obj_name=""):
    """Assignments + visible_to_all from an editor body. Both are
    visibility changes: require assignments.manage. Audited."""
    if body.get("assignments") is None and \
            body.get("visible_to_all") is None:
        return
    if "assignments.manage" not in user_permissions(c, user):
        raise ApiError(403, "Permission required: assignments.manage")
    parts = []
    if body.get("assignments") is not None:
        wanted = set_assignments(c, user, object_type, object_id,
                                 body.get("assignments"))
        parts.append(f"linked to {len(wanted)} user(s)/profile(s)"
                     if wanted else "links cleared (Super-Admin-only "
                     "unless visible to all)")
    if body.get("visible_to_all") is not None:
        flag = set_visible_to_all(c, user, object_type, object_id,
                                  body.get("visible_to_all"))
        parts.append("visible to all users" if flag
                     else "not visible to all users")
    audit(c, user["username"], "assignment.update", obj_name,
          f"{object_type} " + "; ".join(parts), ip, severity="warn")

def audit_visible_to(c, user, row):
    """Non-Super-Admins don't see recording audit rows, Telegram/
    syslog admin rows, or rows about folders/hosts/credentials not
    visible to them — including their own past sessions on a host
    that has since been unlinked."""
    if is_super_admin(user):
        return True
    action = row["action"] or ""
    if action.startswith(("recording.", "telegram.", "syslog.")):
        return False
    obj = (row["obj"] or "").lower()
    if obj:
        matched = False
        for conn in c.execute("SELECT * FROM connections").fetchall():
            if conn["name"].lower() == obj:
                matched = True
                if can_access_connection(c, user, conn):
                    return True
        for folder in c.execute("SELECT * FROM folders").fetchall():
            if folder["name"].lower() == obj:
                matched = True
                if can_access_folder(c, user, folder["id"]):
                    return True
        for cred in c.execute("SELECT * FROM credentials").fetchall():
            if cred["name"].lower() == obj:
                matched = True
                if can_access_credential(c, user, cred["id"]):
                    return True
        if matched:
            return False
    host = (row["host"] or "").lower()
    if host:
        matches = [conn for conn in
                   c.execute("SELECT * FROM connections").fetchall()
                   if conn["hostname"].lower() == host]
        if matches:
            return all(can_access_connection(c, user, conn)
                       for conn in matches)
    return True

# ------------------------------------------------------------ public shapes
def public_user(user, c=None):
    user = dict(user)
    perms = user_permissions(c, user) if c is not None else \
        [p for p in role_permissions(user["role"])
         if is_super_admin(user) or p not in SUPER_ONLY_PERMISSIONS]
    return {"id": user["id"], "username": user["username"],
            "display_name": user.get("display_name", ""),
            "email": user.get("email", ""), "role": user["role"],
            "profile_id": user.get("profile_id"),
            "profile_name": user.get("profile_name") or user["role"],
            "active": bool(user.get("active", 1)),
            "must_change_password": bool(user.get("must_change_password")),
            "totp_enabled": bool(user.get("totp_enabled")),
            "record_own_sessions": bool(user.get("record_own_sessions")),
            "permissions": perms,
            "created_at": user.get("created_at", ""),
            "last_login": user.get("last_login", "")}

def _can_see_assignments(c, user):
    return bool(user) and (is_super_admin(user) or
                           "assignments.manage" in
                           user_permissions(c, user))

def public_folder(c, row, user=None):
    row = dict(row)
    cred_id, policy = effective_for_folder(c, row["id"])
    super_admin = is_super_admin(user) if user else True
    if user and not super_admin:
        child_folders = [r for r in c.execute(
            "SELECT * FROM folders WHERE parent_id=?", (row["id"],))
            if can_access_folder(c, user, r["id"])]
        child_conns = [r for r in c.execute(
            "SELECT * FROM connections WHERE folder_id=?", (row["id"],))
            if can_access_connection(c, user, r)]
        counts = (len(child_folders), len(child_conns))
        if cred_id and not can_access_credential(c, user, cred_id):
            cred_id = None
        own_cred = row.get("credential_id")
        if own_cred and not can_access_credential(c, user, own_cred):
            own_cred = None
    else:
        counts = c.execute(
            "SELECT (SELECT COUNT(*) FROM folders WHERE parent_id=?),"
            "(SELECT COUNT(*) FROM connections WHERE folder_id=?)",
            (row["id"], row["id"])).fetchone()
        own_cred = row.get("credential_id")
    return {"id": row["id"], "parent_id": row.get("parent_id"),
            "name": row["name"], "credential_id": own_cred,
            "effective_credential_id": cred_id,
            "policy": policy_public(validate_policy(
                _json_obj(row.get("policy_json")))),
            "effective_policy": policy_public(policy),
            "child_folder_count": counts[0], "connection_count": counts[1],
            "visible_to_all": bool(row.get("visible_to_all")),
            "assignments": public_assignments(c, "folder", row["id"])
            if _can_see_assignments(c, user) else [],
            "mine": is_owner(user, row),
            "can_edit": can_edit_object(c, user, "folder", row)
            if user else False,
            "created_by": row.get("created_by", ""),
            "created_at": row.get("created_at", "")}

def public_connection(c, row, user=None):
    row = dict(row)
    eff = effective_connection(c, row)
    options = _json_obj(row.get("options_json"))
    tags = normalise_tags(row.get("tags") or "")
    folder_name = ""
    if row.get("folder_id"):
        f = c.execute("SELECT name FROM folders WHERE id=?",
                      (row["folder_id"],)).fetchone()
        folder_name = f[0] if f else ""
    super_admin = is_super_admin(user) if user else True
    eff_cred = eff["credential_id"]
    own_cred = row.get("credential_id")
    if user and not super_admin:
        if eff_cred and not can_access_credential(c, user, eff_cred):
            eff_cred = None
        if own_cred and not can_access_credential(c, user, own_cred):
            own_cred = None
    cred_name = ""
    if eff_cred:
        cr = c.execute("SELECT name FROM credentials WHERE id=?",
                       (eff_cred,)).fetchone()
        cred_name = cr[0] if cr else ""
    if user:
        favourite = row["id"] in user_favourite_ids(c, user)
        if super_admin:
            last_session = row.get("last_session_at", "")
        else:
            # Recent is per-user: only my own sessions count.
            r = c.execute("SELECT MAX(started_at) FROM sessions "
                          "WHERE connection_id=? AND user_id=?",
                          (row["id"], user["id"])).fetchone()
            last_session = (r[0] or "") if r else ""
    else:
        favourite = bool(row.get("favourite"))
        last_session = row.get("last_session_at", "")
    return {"id": row["id"], "folder_id": row.get("folder_id"),
            "folder_name": folder_name, "name": row["name"],
            "protocol": row["protocol"], "hostname": row["hostname"],
            "port": row["port"], "username": row.get("username", ""),
            "domain": row.get("domain", ""),
            "credential_id": own_cred,
            "effective_credential_id": eff_cred,
            "credential_source": eff["credential_source"]
            if eff_cred else None,
            "credential_name": cred_name,
            "effective_policy": policy_public(eff["policy"]),
            "policy": policy_public(validate_policy(
                options.get("policy"))),
            "rdp_quality": options.get("rdp_quality"),
            "effective_rdp_quality": eff.get("rdp_quality", "efficient"),
            "rdp_quality_source": eff.get("rdp_quality_source",
                                           "default"),
            "adaptive_quality": bool(eff.get("adaptive_quality")),
            "adaptive_quality_source":
                eff.get("adaptive_quality_source", "default"),
            "tags": tags, "tags_csv": ",".join(tags),
            "favourite": favourite,
            "visible_to_all": bool(row.get("visible_to_all")),
            "critical": connection_is_critical(row),
            "notes": row.get("notes", ""), "options": options,
            "health_status": row.get("health_status", "unknown"),
            "health_ms": row.get("health_ms"),
            "health_checked_at": row.get("health_checked_at", ""),
            "last_session_at": last_session,
            "assignments": public_assignments(c, "connection", row["id"])
            if _can_see_assignments(c, user) else [],
            "mine": is_owner(user, row),
            "can_edit": can_edit_object(c, user, "connection", row)
            if user else False,
            "created_by": row.get("created_by", ""),
            "created_at": row.get("created_at", "")}

def public_credential(row, c=None, user=None):
    """Metadata only — secret/passphrase are never returned."""
    row = dict(row)
    return {"id": row["id"], "name": row["name"], "kind": row["kind"],
            "username": row.get("username", ""),
            "has_secret": bool(row.get("secret_enc")),
            "has_passphrase": bool(row.get("passphrase_enc")),
            "notes": row.get("notes", ""),
            "visible_to_all": bool(row.get("visible_to_all")),
            "assignments": public_assignments(c, "credential", row["id"])
            if c is not None and _can_see_assignments(c, user) else [],
            "mine": is_owner(user, row),
            "can_edit": can_edit_object(c, user, "credential", row)
            if c is not None and user else False,
            "created_by": row.get("created_by", ""),
            "created_at": row.get("created_at", ""),
            "rotated_at": row.get("rotated_at", "")}

def public_session(row, include_recording=True):
    row = dict(row)
    out = {"id": row["id"], "session_id": row["id"],
            "user_id": row["user_id"],
            "username": row.get("username", ""),
            "connection_id": row.get("connection_id"),
            "connection_name": row.get("connection_name", ""),
            "hostname": row.get("hostname", ""),
            "protocol": row.get("protocol", ""),
            "started_at": row.get("started_at", ""),
            "ended_at": row.get("ended_at", ""),
            "status": row.get("status", ""),
            "recording_name": row.get("recording_name", ""),
            "recording_bytes": row.get("recording_bytes", 0),
            "recording_original_bytes":
                row.get("recording_original_bytes", 0) or
                row.get("recording_bytes", 0),
            "recording_stored_bytes":
                row.get("recording_stored_bytes", 0) or
                row.get("recording_bytes", 0),
            "recording_compressed": bool(row.get("recording_compressed")),
            "recording_deleted": bool(row.get("recording_deleted")),
            "recording_enabled": bool(row.get("recording_enabled", 1)),
            "client_ip": row.get("client_ip", ""),
            "detail": row.get("detail", ""),
            "perf": _json_obj(row.get("perf_json")) or None}
    if not include_recording:
        # Recordings are Super-Admin-only: other roles get session
        # metadata but no recording name/sizes/state.
        for key in ("recording_name", "recording_bytes",
                    "recording_original_bytes", "recording_stored_bytes",
                    "recording_compressed", "recording_deleted"):
            out.pop(key, None)
    return out

def public_audit(row):
    row = dict(row)
    return {"id": row["id"], "ts": row.get("ts", ""),
            "username": row.get("username", ""), "user": row.get("username", ""),
            "action": row.get("action", ""), "object": row.get("obj", ""),
            "obj": row.get("obj", ""), "detail": row.get("detail", ""),
            "severity": row.get("severity", "info"),
            "protocol": row.get("protocol", ""), "host": row.get("host", ""),
            "ip": row.get("ip", "")}

# ------------------------------------------------- recordings / retention
# Since 1.0.2 finished recordings are gzip-compressed at rest:
# guacd writes <recording_name> (raw .guac instructions); on session
# finish / startup migration the file becomes <recording_name>.gz
# (a legacy <name>.guac becomes <name>.guac.gz). Play/Download always
# decompress transparently and deliver the raw .guac bytes unchanged.
def recording_file_path(recording_name):
    """Local path for a recording name, traversal-safe (basename only)."""
    name = Path(str(recording_name or "")).name
    if not name or name in (".", ".."):
        return None
    return RECORDINGS_DIR / name

def recording_candidates(recording_name):
    """(raw_paths, compressed_paths) for a recording name, in order."""
    base = recording_file_path(recording_name)
    if base is None:
        return [], []
    raw = [base, base.with_name(base.name + ".guac")]
    gz = [base.with_name(base.name + ".gz"),
          base.with_name(base.name + ".guac.gz")]
    # De-duplicate while keeping order (name may already end .guac).
    raw = list(dict.fromkeys(raw))
    gz = list(dict.fromkeys(gz))
    return raw, gz

def find_recording_files(recording_name):
    """Existing (raw_path|None, gz_path|None) for a recording."""
    raw_paths, gz_paths = recording_candidates(recording_name)
    raw = next((p for p in raw_paths if p.is_file()), None)
    gz = next((p for p in gz_paths if p.is_file()), None)
    return raw, gz

def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(262144), b""):
            digest.update(chunk)
    return digest.hexdigest()

def _gzip_sha256_and_size(path):
    """(sha256, size) of the decompressed content of a .gz file."""
    digest, total = hashlib.sha256(), 0
    with gzip.open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(262144), b""):
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total

def read_recording_bytes(recording_name):
    """Raw .guac bytes for a recording, decompressing if needed.

    Prefers the compressed copy; if it is corrupt but a raw copy also
    exists, falls back to the raw copy rather than failing playback.
    Returns None when no file exists."""
    raw, gz = find_recording_files(recording_name)
    if gz is not None:
        try:
            with gzip.open(gz, "rb") as fh:
                return fh.read()
        except (OSError, EOFError):
            if raw is None:
                raise
    if raw is not None:
        return raw.read_bytes()
    return None

def compress_recording_file(recording_name):
    """Gzip one finished recording at rest, crash-safely.

    Compress to a temp file in the same directory, verify the
    decompressed hash/size match the original exactly, atomically
    rename temp -> <name>.gz, only then remove the raw original.
    Idempotent: an already-compressed recording is reported as such
    (a leftover raw copy is removed only after hash verification).
    Returns dict(status, original_bytes, stored_bytes) with status in
    compressed|already|missing|failed; on failure the original file
    is left untouched."""
    raw, gz = find_recording_files(recording_name)
    if raw is None and gz is None:
        return {"status": "missing", "original_bytes": 0,
                "stored_bytes": 0}
    if raw is None:
        _hash, original = _gzip_sha256_and_size(gz)
        return {"status": "already", "original_bytes": original,
                "stored_bytes": gz.stat().st_size}
    original_bytes = raw.stat().st_size
    original_hash = _file_sha256(raw)
    target = raw.with_name(raw.name + ".gz")
    if gz is not None:
        # Both copies exist (crash between rename and unlink, or a
        # re-run): trust the .gz only if it verifies against raw.
        try:
            gz_hash, gz_size = _gzip_sha256_and_size(gz)
        except (OSError, EOFError):
            gz_hash, gz_size = None, 0
        if gz_hash == original_hash and gz_size == original_bytes:
            raw.unlink()
            return {"status": "already",
                    "original_bytes": original_bytes,
                    "stored_bytes": gz.stat().st_size}
        return {"status": "failed", "original_bytes": original_bytes,
                "stored_bytes": original_bytes,
                "error": "existing compressed copy does not verify "
                         "against the original; both left untouched"}
    tmp = raw.with_name(f".{raw.name}.gz.tmp-{os.getpid()}-"
                        f"{threading.get_ident()}")
    try:
        with open(raw, "rb") as src, gzip.open(tmp, "wb",
                                               compresslevel=6) as dst:
            for chunk in iter(lambda: src.read(262144), b""):
                dst.write(chunk)
        with open(tmp, "rb") as fh:
            os.fsync(fh.fileno())
        check_hash, check_size = _gzip_sha256_and_size(tmp)
        if check_hash != original_hash or check_size != original_bytes:
            tmp.unlink(missing_ok=True)
            return {"status": "failed",
                    "original_bytes": original_bytes,
                    "stored_bytes": original_bytes,
                    "error": "compressed copy failed verification; "
                             "original left untouched"}
        os.replace(tmp, target)
        try:  # best-effort directory fsync for crash safety
            dir_fd = os.open(RECORDINGS_DIR, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        raw.unlink()
        return {"status": "compressed",
                "original_bytes": original_bytes,
                "stored_bytes": target.stat().st_size}
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return {"status": "failed", "original_bytes": original_bytes,
                "stored_bytes": original_bytes, "error": str(exc)[:300]}

def migrate_recordings(c, actor="system"):
    """Compress every finished, uncompressed recording (startup +
    hourly). Active/pending sessions are never touched. Caller
    commits. Returns stats dict incl. per-file failures."""
    rows = c.execute(
        "SELECT * FROM sessions WHERE recording_name<>'' "
        "AND recording_deleted=0 AND status NOT IN ('active','pending') "
        "ORDER BY created_epoch ASC, id ASC").fetchall()
    stats = {"checked": 0, "compressed": 0, "already": 0, "missing": 0,
             "failed": 0, "before_bytes": 0, "after_bytes": 0,
             "failures": []}
    for row in rows:
        row = dict(row)
        stats["checked"] += 1
        raw, gz = find_recording_files(row["recording_name"])
        before = sum(p.stat().st_size for p in (raw, gz) if p)
        result = compress_recording_file(row["recording_name"])
        raw_after, gz_after = find_recording_files(row["recording_name"])
        after = sum(p.stat().st_size
                    for p in (raw_after, gz_after) if p)
        stats["before_bytes"] += before
        stats["after_bytes"] += after
        if result["status"] in ("compressed", "already"):
            stats[result["status"]] += 1
            c.execute(
                "UPDATE sessions SET recording_bytes=?, "
                "recording_original_bytes=?, recording_stored_bytes=?, "
                "recording_compressed=1 WHERE id=?",
                (result["stored_bytes"], result["original_bytes"],
                 result["stored_bytes"], row["id"]))
        elif result["status"] == "missing":
            stats["missing"] += 1
        else:
            stats["failed"] += 1
            stats["failures"].append(
                {"id": row["id"], "error": result.get("error", "")})
    if stats["compressed"] or stats["failed"]:
        audit(c, actor, "recording.compress_migrate", "recordings",
              f"{stats['compressed']} compressed, {stats['already']} "
              f"already, {stats['failed']} failed; "
              f"{stats['before_bytes']} -> {stats['after_bytes']} bytes",
              severity="warn" if stats["failed"] else "info")
    return stats

def recording_disk_usage(c=None):
    """Usage vs cap. Bytes count every regular file in the recordings
    directory (honest disk figure, i.e. compressed bytes at rest);
    retention only ever deletes files recorded in the sessions table."""
    total, files = 0, 0
    try:
        for entry in RECORDINGS_DIR.iterdir():
            if entry.is_file() and ".tmp-" not in entry.name:
                total += entry.stat().st_size
                files += 1
    except OSError:
        pass
    cap_mb, days = 512, 30
    if c is not None:
        cap_mb = get_setting_int(c, "recording_cap_mb", 512)
        days = get_setting_int(c, "recording_retention_days", 30)
    cap_bytes = max(1, cap_mb) * 1024 * 1024
    pct = round(100.0 * total / cap_bytes, 1) if cap_bytes else 0.0
    return {"bytes": total, "mb": round(total / 1048576, 2), "files": files,
            "cap_mb": cap_mb, "cap_bytes": cap_bytes, "pct": pct,
            "warning": pct >= 80.0, "retention_days": days}

def enforce_retention(c, now_epoch=None, actor="system"):
    """Delete oldest recordings until within retention days and cap.

    The cap counts stored (compressed) bytes on disk. Only files
    named by sessions rows are touched (raw and .gz forms);
    active/pending session recordings are never deleted. Each
    deletion is audited. Caller commits. Returns deleted ids."""
    now_epoch = int(now_epoch if now_epoch is not None else now_ts())
    days = get_setting_int(c, "recording_retention_days", 30)
    cap_bytes = max(1, get_setting_int(c, "recording_cap_mb", 512)) * 1048576
    cutoff = now_epoch - days * 86400
    rows = c.execute(
        "SELECT * FROM sessions WHERE recording_name<>'' "
        "AND recording_deleted=0 ORDER BY created_epoch ASC, id ASC"
    ).fetchall()
    entries = []
    for row in rows:
        raw, gz = find_recording_files(row["recording_name"])
        paths = [p for p in (raw, gz) if p is not None]
        size = 0
        for path in paths:
            try:
                size += path.stat().st_size
            except OSError:
                pass
        entries.append({"row": dict(row), "paths": paths, "size": size})
    total = sum(e["size"] for e in entries)
    deleted = []
    for entry in entries:  # oldest first
        row = entry["row"]
        if row["status"] in ("active", "pending"):
            continue
        too_old = int(row.get("created_epoch") or 0) < cutoff
        over_cap = total > cap_bytes
        if not (too_old or over_cap):
            continue
        failed = False
        for path in entry["paths"]:
            try:
                path.unlink()
            except OSError:
                failed = True
        if failed:
            continue
        total -= entry["size"]
        deleted.append(row["id"])
        c.execute("UPDATE sessions SET recording_deleted=1, "
                  "recording_bytes=0, recording_stored_bytes=0, "
                  "recording_compressed=0 WHERE id=?", (row["id"],))
        audit(c, actor, "recording.retention_delete", row["id"],
              f"{'older than retention' if too_old else 'over size cap'}; "
              f"{entry['size']} stored bytes freed",
              severity="warn", protocol=row.get("protocol", ""),
              host=row.get("hostname", ""))
    return deleted

def reap_stale_sessions(c):
    """At startup no tunnels exist in this process, so any session
    still marked active/pending is stale (e.g. app recreated during
    a deploy). Mark it ended so its recording can be compressed and
    listed honestly instead of 'Recording…' forever. Caller commits.
    Returns count reaped."""
    rows = c.execute(
        "SELECT * FROM sessions WHERE status IN ('active','pending')"
    ).fetchall()
    for row in rows:
        c.execute(
            "UPDATE sessions SET status='ended', ended_at=?, "
            "detail='session interrupted by MosGate restart', "
            "tunnel_token_hash='' WHERE id=?",
            (now_iso(), row["id"]))
        audit(c, row["username"], "session.end",
              row["connection_name"],
              "session interrupted by MosGate restart",
              severity="warn", protocol=row["protocol"],
              host=row["hostname"])
    return len(rows)

_last_retention_check = [0.0]
def maybe_enforce_retention():
    """Hourly-ish retention + compression sweep on API requests."""
    if time.time() - _last_retention_check[0] < 3600:
        return
    _last_retention_check[0] = time.time()
    def _run():
        try:
            with connect() as c:
                migrate_recordings(c)
                enforce_retention(c)
                purge_session_commands(c)
                anomaly_check_recording_volume()
                c.commit()
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()

# ------------------------------------------------------------ health / WoL
def tcp_health(hostname, port, timeout=3.0):
    """(status, latency_ms, error). degraded when connect > 400ms."""
    started = time.time()
    try:
        with socket.create_connection((hostname, int(port)),
                                      timeout=timeout):
            ms = (time.time() - started) * 1000.0
        return ("degraded" if ms > 400 else "online"), round(ms, 1), ""
    except OSError as exc:
        return "offline", None, str(exc)[:200]

def check_connection_health(c, conn, actor="system", ip="", notify=True):
    """Probe one connection, persist, audit/telegram on status change.
    Caller commits. Returns (status, ms)."""
    conn = dict(conn)
    status, ms, error = tcp_health(conn["hostname"], conn["port"])
    old = conn.get("health_status") or "unknown"
    c.execute("UPDATE connections SET health_status=?, health_ms=?, "
              "health_checked_at=? WHERE id=?",
              (status, ms, now_iso(), conn["id"]))
    if status != old:
        audit(c, actor, "connection.health", conn["name"],
              f"{old} -> {status}" + (f" ({error})" if error else
                                      f" ({ms} ms)"),
              ip, severity="warn" if status == "offline" else "info",
              protocol=conn["protocol"], host=conn["hostname"])
    return status, ms

def build_wol_packet(mac):
    if not valid_mac(mac):
        raise ApiError(400, "a valid MAC address (aa:bb:cc:dd:ee:ff) "
                            "is required for Wake-on-LAN")
    raw = bytes(int(part, 16)
                for part in re.split(r"[:-]", mac.strip()))
    return b"\xff" * 6 + raw * 16

def send_wol_packet(mac, broadcast="255.255.255.255", port=9, sock=None):
    packet = build_wol_packet(mac)
    own = sock is None
    sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, int(port)))
    finally:
        if own:
            sock.close()
    return len(packet)

_gateway_cache = {"at": 0.0, "reachable": False, "error": "not checked yet"}
_gateway_lock = threading.Lock()
def probe_gateway(force=False):
    """TCP probe of guacd, cached 30s."""
    with _gateway_lock:
        if not force and time.time() - _gateway_cache["at"] < 30:
            return dict(_gateway_cache)
        reachable, error = False, ""
        try:
            with socket.create_connection((GUACD_HOST, GUACD_PORT),
                                          timeout=2):
                reachable = True
        except OSError as exc:
            error = str(exc)[:200]
        _gateway_cache.update({"at": time.time(), "reachable": reachable,
                               "error": error})
        return {"at": _gateway_cache["at"], "reachable": reachable,
                "error": error}

def gateway_status():
    probe = probe_gateway()
    return {"host": GUACD_HOST, "port": GUACD_PORT,
            "reachable": probe["reachable"], "error": probe["error"],
            "checked_at": datetime.fromtimestamp(
                probe["at"], timezone.utc).isoformat(timespec="seconds")
            if probe["at"] else ""}

# ------------------------------------------- Telegram + syslog (1.1.0)
# Telegram is Super-Admin-only since 1.1.0: one bot/chat config plus
# customisable alert rules. Events come from the audit log (polled,
# watermarked so upgrades never replay history) plus direct events
# (SSH command matches, disk warning). Syslog streaming out shares
# the same event stream. Command text is matched in memory only and
# never stored/logged/audited (it may contain passwords).
TELEGRAM_TRIGGERS = ("login", "login_failed", "logout", "session_start",
                     "session_end", "command", "host_down", "host_up",
                     "health_change", "recording", "vault_change",
                     "user_change", "profile_change", "assignment_change",
                     "disk_warning", "audit_match", "log_match")
SYSLOG_SOURCES = ("audit", "auth", "sessions", "health", "recordings")
TELEGRAM_API_BASE = os.environ.get("MOSGATE_TELEGRAM_API_BASE",
                                   "https://api.telegram.org")

def in_quiet_hours(start, end, now=None):
    if not start or not end or start == end:
        return False
    now = now or datetime.now()
    cur = now.strftime("%H:%M")
    if start < end:
        return start <= cur < end
    return cur >= start or cur < end  # wraps midnight

def _pattern_match(pattern, text):
    """Substring (case-insensitive) or /regex/ match. Bad regex =
    no match, never an exception into the event path."""
    pattern = str(pattern or "").strip()
    if not pattern:
        return True
    text = str(text or "")
    if len(pattern) > 2 and pattern.startswith("/") and \
            pattern.endswith("/"):
        try:
            return re.search(pattern[1:-1], text, re.I) is not None
        except re.error:
            return False
    return pattern.lower() in text.lower()

def event_from_audit(row):
    row = dict(row)
    action = row.get("action", "")
    detail = row.get("detail", "")
    trigger = "audit_match"
    if action == "auth.login":
        trigger = "login"
    elif action == "auth.login_failed":
        trigger = "login_failed"
    elif action == "auth.logout":
        trigger = "logout"
    elif action in ("session.start", "session.request"):
        trigger = "session_start"
    elif action in ("session.end", "session.failed", "session.force_end"):
        trigger = "session_end"
    elif action == "connection.health":
        if "-> offline" in detail:
            trigger = "host_down"
        elif "offline ->" in detail:
            trigger = "host_up"
        else:
            trigger = "health_change"
    elif action.startswith("recording."):
        trigger = "recording"
    elif action.startswith("vault."):
        trigger = "vault_change"
    elif action.startswith("user."):
        trigger = "user_change"
    elif action.startswith("profile."):
        trigger = "profile_change"
    elif action.startswith("assignment."):
        trigger = "assignment_change"
    source = "audit"
    if action.startswith("auth."):
        source = "auth"
    elif action.startswith("session."):
        source = "sessions"
    elif action == "connection.health":
        source = "health"
    elif action.startswith("recording."):
        source = "recordings"
    return {"type": trigger, "trigger": trigger, "source": source,
            "action": action, "username": row.get("username", ""),
            "user": row.get("username", ""), "host": row.get("host", ""),
            "connection": row.get("obj", ""), "obj": row.get("obj", ""),
            "protocol": row.get("protocol", ""),
            "severity": row.get("severity", "info"),
            "detail": detail, "ip": row.get("ip", ""),
            "ts": row.get("ts", ""), "audit_id": row.get("id"),
            "title": f"{action} {row.get('obj','')}".strip(),
            "event_key": f"{trigger}:{row.get('username','')}:"
                         f"{row.get('host','')}:{action}"}

def telegram_rule_matches(rule, event, now=None):
    """Pure: does one alert rule want this event now?"""
    rule = dict(rule)
    if not rule.get("enabled", 1):
        return False
    trigger = rule.get("trigger_type") or rule.get("trigger") or ""
    # Legacy per-user rows (events list) kept for old unit tests.
    if not trigger and rule.get("events") is not None:
        if event.get("type") not in rule.get("events"):
            return False
    elif trigger in ("audit_match", "log_match"):
        pass  # any audit/log event; filters below decide
    elif event.get("trigger", event.get("type")) != trigger:
        # session_started legacy alias
        if not (trigger == "session_start"
                and event.get("type") == "session_started"):
            return False
    if str(event.get("action", "")).startswith(("telegram.", "syslog.")):
        return False  # never alert on our own delivery bookkeeping
    filters = rule.get("filters")
    if filters is None:
        filters = _json_obj(rule.get("filters_json"))
    if filters.get("username") and \
            filters["username"].lower() not in \
            str(event.get("username", "")).lower():
        return False
    if filters.get("host") and not _pattern_match(
            filters["host"], event.get("host", "") + " " +
            event.get("connection", "")):
        return False
    if filters.get("protocol") and \
            filters["protocol"].lower() != \
            str(event.get("protocol", "")).lower():
        return False
    if filters.get("severity") and \
            filters["severity"] != event.get("severity"):
        return False
    if filters.get("action") and not _pattern_match(
            filters["action"], event.get("action", "")):
        return False
    if filters.get("folder_id") not in (None, "") and \
            str(filters["folder_id"]) != str(event.get("folder_id", "")):
        return False
    pattern = filters.get("pattern") or filters.get("text") or ""
    if pattern:
        haystack = event.get("command") or " ".join(
            str(event.get(k, "")) for k in
            ("action", "obj", "detail", "username", "host", "title"))
        if not _pattern_match(pattern, haystack):
            return False
    if in_quiet_hours(rule.get("quiet_start", ""),
                      rule.get("quiet_end", ""), now=now):
        return False
    return True

def render_template(template, event, rule=None):
    values = {"user": event.get("username", ""),
              "username": event.get("username", ""),
              "host": event.get("host", ""),
              "connection": event.get("connection", ""),
              "protocol": event.get("protocol", ""),
              "action": event.get("action", ""),
              "trigger": event.get("trigger", event.get("type", "")),
              "severity": event.get("severity", ""),
              "detail": event.get("detail", ""),
              "ip": event.get("ip", ""), "time": event.get("ts", ""),
              "pattern": event.get("matched_pattern", ""),
              "rule": (rule or {}).get("name", "")}
    text = str(template or "").strip()
    if not text:
        text = ("MosGate: {trigger} {action} user={user} "
                "host={host} {connection} {detail}")
    for key, val in values.items():
        text = text.replace("{" + key + "}", str(val))
    return redact_text(text)[:4000]

def telegram_send(token, chat_id, text, opener=None):
    """POST to Telegram Bot API. Token only in URL path, never logged.
    MOSGATE_TELEGRAM_API_BASE exists for proof-stack stubbing only."""
    url = f"{TELEGRAM_API_BASE}/bot{token}/sendMessage"
    data = json.dumps({"chat_id": chat_id, "text": text[:4000]}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=15) as resp:
            body = json.loads(resp.read(4096).decode() or "{}")
    except Exception as exc:
        raise ApiError(502, "Telegram send failed: "
                       + redact_text(str(exc)).replace(token, "***")[:200])
    if not body.get("ok", True):
        raise ApiError(502, "Telegram rejected the message: "
                       + str(body.get("description", ""))[:200])
    return True

def dispatch_telegram_event(event, opener=None, now=None):
    """Deliver one event through Super-Admin Telegram rules.
    Defaults OFF until config+rule enabled. Never raises."""
    try:
        with connect() as c:
            cfg = c.execute("SELECT * FROM telegram_config WHERE id=1") \
                .fetchone()
            if not cfg or not cfg["enabled"] or \
                    not cfg["bot_token_enc"] or not cfg["chat_id"]:
                return 0
            rules = c.execute("SELECT * FROM telegram_alert_rules "
                              "WHERE enabled=1 ORDER BY id").fetchall()
            sent = 0
            for rule in rules:
                if not telegram_rule_matches(rule, event, now=now):
                    continue
                key = f"rule{rule['id']}:" + \
                    (event.get("event_key") or event.get("type", ""))
                cooldown = int(rule["cooldown_min"] or 0)
                if cooldown:
                    recent = c.execute(
                        "SELECT sent_epoch FROM telegram_history "
                        "WHERE rule_id=? AND event_key=? AND status='sent' "
                        "ORDER BY id DESC LIMIT 1",
                        (rule["id"], key)).fetchone()
                    if recent and now_ts() - int(recent[0]) < cooldown * 60:
                        continue
                text = render_template(rule["template"], event, dict(rule))
                status = "sent"
                try:
                    telegram_send(decrypt_secret(cfg["bot_token_enc"]),
                                  cfg["chat_id"], text, opener=opener)
                    sent += 1
                except Exception as exc:
                    status = "failed"
                    audit(c, "system", "telegram.failed", rule["name"],
                          redact_text(str(exc))[:300], severity="warn")
                c.execute(
                    "INSERT INTO telegram_history(user_id,rule_id,rule_name,"
                    "event_key,event_type,title,message,status,sent_at,"
                    "sent_epoch) VALUES(0,?,?,?,?,?,?,?,?,?)",
                    (rule["id"], rule["name"], key,
                     event.get("trigger", event.get("type", "")),
                     str(event.get("title", ""))[:300], text[:1000],
                     status, now_iso(), now_ts()))
            c.commit()
            return sent
    except Exception:
        return 0

def emit_telegram(event):
    threading.Thread(target=dispatch_telegram_event, args=(event,),
                     daemon=True).start()

def emit_event(event):
    """Direct (non-audit) event: Telegram rules + syslog queue."""
    def _run():
        dispatch_telegram_event(event)
        try:
            with connect() as c:
                enqueue_syslog(c, event)
                c.commit()
        except Exception:
            pass
        process_syslog_queue()
    threading.Thread(target=_run, daemon=True).start()

# ------------------------------------------------------------- syslog out
_SEV_NUM = {"critical": 2, "warn": 4, "info": 6}

def syslog_format(dest, event):
    dest = dict(dest)
    facility = int(dest.get("facility") or 16)
    severity = _SEV_NUM.get(event.get("severity", "info"), 6)
    pri = facility * 8 + severity
    ts = event.get("ts") or now_iso()
    host = socket.gethostname() or "mosgate"
    msg = redact_text(
        f"{event.get('action','')} user={event.get('username','')} "
        f"host={event.get('host','')} "
        f"connection={event.get('connection','')} "
        f"protocol={event.get('protocol','')} "
        f"ip={event.get('ip','')} {event.get('detail','')}").strip()
    if dest.get("format") == "cef":
        def cef(v):
            return str(v or "").replace("\\", "\\\\").replace("|", "\\|") \
                .replace("=", "\\=").replace("\n", " ")
        return (f"<{pri}>CEF:0|MosSuite|MosGate|{VERSION}|"
                f"{cef(event.get('action','event'))}|"
                f"{cef(event.get('title') or event.get('action','event'))}|"
                f"{10 - severity}|suser={cef(event.get('username'))} "
                f"dhost={cef(event.get('host'))} "
                f"src={cef(event.get('ip'))} msg={cef(msg)}")
    # RFC 5424
    return (f"<{pri}>1 {ts} {host} mosgate - "
            f"{event.get('action') or 'event'} - {msg}")

def syslog_dest_matches(dest, event):
    dest = dict(dest)
    if not dest.get("enabled", 1):
        return False
    sources = _json_list(dest.get("sources_json"))
    if sources and event.get("source", "audit") not in sources:
        return False
    order = {"info": 0, "warn": 1, "critical": 2}
    if order.get(event.get("severity", "info"), 0) < \
            order.get(dest.get("min_severity") or "info", 0):
        return False
    filters = _json_obj(dest.get("filters_json"))
    if filters.get("username") and filters["username"].lower() not in \
            str(event.get("username", "")).lower():
        return False
    if filters.get("host") and not _pattern_match(
            filters["host"], event.get("host", "") + " " +
            event.get("connection", "")):
        return False
    if filters.get("protocol") and filters["protocol"].lower() != \
            str(event.get("protocol", "")).lower():
        return False
    if filters.get("action") and not _pattern_match(
            filters["action"], event.get("action", "")):
        return False
    if filters.get("pattern") and not _pattern_match(
            filters["pattern"], " ".join(
                str(event.get(k, "")) for k in
                ("action", "obj", "detail", "username", "host"))):
        return False
    return True

def enqueue_syslog(c, event):
    """Queue one event for every matching destination. Caller commits.
    Never raises into the caller path that produced the event."""
    if str(event.get("action", "")).startswith(("telegram.", "syslog.")):
        return 0
    queued = 0
    for dest in c.execute("SELECT * FROM syslog_destinations "
                          "WHERE enabled=1").fetchall():
        if not syslog_dest_matches(dest, event):
            continue
        c.execute("INSERT INTO syslog_queue(destination_id,payload,"
                  "next_attempt_epoch,created_epoch) VALUES(?,?,?,?)",
                  (dest["id"], syslog_format(dest, event),
                   now_ts(), now_ts()))
        queued += 1
    # Backpressure: cap the queue; oldest pending dropped + counted.
    c.execute("DELETE FROM syslog_queue WHERE status='pending' AND id IN "
              "(SELECT id FROM syslog_queue WHERE status='pending' "
              "ORDER BY id ASC LIMIT MAX(0, (SELECT COUNT(*) FROM "
              "syslog_queue WHERE status='pending') - 10000))")
    return queued

def syslog_send(dest, payload, sock_factory=None):
    dest = dict(dest)
    data = (payload + "\n").encode()
    proto = dest.get("protocol") or "udp"
    if proto == "udp":
        sock = (sock_factory or socket.socket)(
            socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(5)
            sock.sendto(data, (dest["host"], int(dest["port"])))
        finally:
            sock.close()
        return
    raw = socket.create_connection((dest["host"], int(dest["port"])),
                                   timeout=8)
    try:
        if proto == "tls":
            ctx = ssl.create_default_context()
            if not dest.get("tls_verify", 1):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=dest["host"])
        raw.sendall(data)
    finally:
        raw.close()

_syslog_lock = threading.Lock()

def process_syslog_queue(limit=200):
    """Deliver due queue rows with retry/backoff. A dead receiver
    never blocks MosGate: failures reschedule (30s doubling, cap
    300s, max 10 attempts) and are recorded in history."""
    if not _syslog_lock.acquire(blocking=False):
        return {"sent": 0, "failed": 0, "retried": 0}
    sent = failed = retried = 0
    try:
        with connect() as c:
            rows = c.execute(
                "SELECT q.*, d.name AS dest_name FROM syslog_queue q "
                "LEFT JOIN syslog_destinations d ON d.id=q.destination_id "
                "WHERE q.status='pending' AND q.next_attempt_epoch<=? "
                "ORDER BY q.id LIMIT ?", (now_ts(), limit)).fetchall()
            for row in rows:
                dest = c.execute(
                    "SELECT * FROM syslog_destinations WHERE id=?",
                    (row["destination_id"],)).fetchone()
                if not dest or not dest["enabled"]:
                    c.execute("UPDATE syslog_queue SET status='dropped', "
                              "last_error='destination disabled/removed' "
                              "WHERE id=?", (row["id"],))
                    continue
                try:
                    syslog_send(dest, row["payload"])
                    c.execute("DELETE FROM syslog_queue WHERE id=?",
                              (row["id"],))
                    c.execute("INSERT INTO syslog_history(destination_id,"
                              "destination_name,status,detail,sent_at,"
                              "sent_epoch) VALUES(?,?,'sent','',?,?)",
                              (dest["id"], dest["name"], now_iso(),
                               now_ts()))
                    sent += 1
                except Exception as exc:
                    attempts = int(row["attempts"] or 0) + 1
                    err = redact_text(str(exc))[:300]
                    if attempts >= 10:
                        c.execute("UPDATE syslog_queue SET status='failed', "
                                  "attempts=?, last_error=? WHERE id=?",
                                  (attempts, err, row["id"]))
                        c.execute("INSERT INTO syslog_history("
                                  "destination_id,destination_name,status,"
                                  "detail,sent_at,sent_epoch) "
                                  "VALUES(?,?,'failed',?,?,?)",
                                  (dest["id"], dest["name"], err,
                                   now_iso(), now_ts()))
                        failed += 1
                    else:
                        delay = min(300, 30 * (2 ** (attempts - 1)))
                        c.execute("UPDATE syslog_queue SET attempts=?, "
                                  "next_attempt_epoch=?, last_error=? "
                                  "WHERE id=?",
                                  (attempts, now_ts() + delay, err,
                                   row["id"]))
                        retried += 1
            c.commit()
    except Exception:
        pass
    finally:
        _syslog_lock.release()
    return {"sent": sent, "failed": failed, "retried": retried}

def process_audit_events(limit=500):
    """Poll new audit rows -> Telegram rules + syslog queue.
    Watermarked in settings; first run starts at 'now' (no replay)."""
    try:
        with connect() as c:
            watermark = get_setting_int(c, "event_audit_watermark", -1)
            if watermark < 0:
                top = c.execute("SELECT COALESCE(MAX(id),0) FROM audit") \
                    .fetchone()[0]
                set_setting(c, "event_audit_watermark", top)
                c.commit()
                return 0
            rows = c.execute("SELECT * FROM audit WHERE id>? ORDER BY id "
                             "LIMIT ?", (watermark, limit)).fetchall()
            events = []
            for row in rows:
                event = event_from_audit(row)
                # Enrich folder for rule filters.
                conn = c.execute(
                    "SELECT folder_id FROM connections WHERE name=? OR "
                    "hostname=? LIMIT 1",
                    (event["connection"], event["host"])).fetchone()
                event["folder_id"] = conn[0] if conn else None
                events.append(event)
                enqueue_syslog(c, event)
            if rows:
                set_setting(c, "event_audit_watermark", rows[-1]["id"])
            c.commit()
        for event in events:
            dispatch_telegram_event(event)
        if events:
            process_syslog_queue()
        return len(events)
    except Exception:
        return 0

def event_loop():
    while True:
        time.sleep(2)
        process_audit_events()
        process_syslog_queue()

# SSH command detection: reconstruct typed lines from Guacamole key
# instructions. SSH only (RDP/VNC keystrokes are not reliably a
# command line). Matched in memory; the command itself is NEVER
# stored, logged or audited — only rule name + user + host.
class CommandTracker:
    """Reconstruct typed lines + collect masking signals (1.2.4).

    Signals per submitted line, from the guacd instruction stream:
    output activity BEFORE the line was typed (the prompt/banner
    burst that preceded it), draw activity WHILE typing (terminal
    echo: commands echo, password prompts do not), and output in a
    short window AFTER Enter. No output content is ever inspected
    or stored — only opcode counts/bytes/timing."""
    DRAW_OPCODES = {"img", "blob", "copy", "rect", "cfill", "arc",
                    "curve", "line", "stroke", "fill", "distort",
                    "transform", "move", "shade", "push", "pop",
                    "reset", "start", "close", "identity", "set",
                    "unset", "end"}

    def __init__(self, context):
        self.context = context
        self.buf = []
        self.ctrl = False
        self._reset_line_stats()
        self._pre = {"ops": 0, "bytes": 0, "frames": 0}
        self._pending = []  # signals dicts awaiting post-Enter output
        self._last_output_at = 0.0
        self._last_key_at = 0.0

    def _reset_line_stats(self):
        self._keys = 0
        self._echo_ops = 0
        self._echo_bytes = 0
        self._first_key_at = 0.0
        self._typing = False

    def feed_output(self, opcode, nbytes, now=None):
        now = time.time() if now is None else now
        self._last_output_at = now
        draw = opcode in self.DRAW_OPCODES
        if self._typing:
            if draw:
                self._echo_ops += 1
                self._echo_bytes += nbytes
        else:
            self._pre["ops"] += 1
            self._pre["bytes"] += nbytes
            if opcode == "sync":
                self._pre["frames"] += 1
        # Attribute post-Enter output to recently submitted lines
        # (late echo from fast typing/paste) until the next line
        # starts or the decision window passes.
        for sig in self._pending:
            if now - sig["entered_at"] <= 0.45 and \
                    not sig.get("_closed"):
                sig["post_ops"] += 1
                sig["post_bytes"] += nbytes
                if draw:
                    sig["post_draw_ops"] += 1
                if opcode == "sync":
                    sig["post_frames"] += 1
        self._pending = [sig for sig in self._pending
                         if now - sig["entered_at"] <= 1.0]

    def feed_key(self, keysym, pressed):
        """Returns (line, signals) on Enter, else None."""
        try:
            keysym = int(keysym)
        except (TypeError, ValueError):
            return None
        if keysym in (65507, 65508):  # Ctrl L/R
            self.ctrl = bool(pressed)
            return None
        if not pressed:
            return None
        now = time.time()
        if self.ctrl:
            if keysym in (99, 67):  # Ctrl-C abandons the line
                self.buf = []
                self._reset_line_stats()
            return None
        if keysym in (65293, 65421):  # Return / KP Enter
            line = "".join(self.buf).strip()
            self.buf = []
            signals = {
                "keys": self._keys,
                "echo_ops": self._echo_ops,
                "echo_bytes": self._echo_bytes,
                "pre_ops": self._pre["ops"],
                "pre_bytes": self._pre["bytes"],
                "pre_frames": self._pre["frames"],
                "post_ops": 0, "post_bytes": 0,
                "post_draw_ops": 0, "post_frames": 0,
                "entered_at": now,
                "type_seconds": (now - self._first_key_at)
                if self._first_key_at else 0.0,
            }
            self._pre = {"ops": 0, "bytes": 0, "frames": 0}
            self._reset_line_stats()
            if not line:
                return None
            self._pending.append(signals)
            return line, signals
        if keysym == 65288:  # Backspace
            if self.buf:
                self.buf.pop()
            return None
        # First key of a new line closes post-Enter attribution for
        # the previous line (its output burst is now this line's pre).
        if not self._typing:
            self._typing = True
            self._first_key_at = now
            for sig in self._pending:
                sig["_closed"] = True
        self._last_key_at = now
        if keysym == 65289:  # Tab (completion — keep a space marker)
            self.buf.append(" ")
            self._keys += 1
            return None
        if 32 <= keysym <= 126:
            self.buf.append(chr(keysym))
            self._keys += 1
        elif keysym >= 0x01000000:  # Unicode keysym
            try:
                self.buf.append(chr(keysym - 0x01000000))
                self._keys += 1
            except ValueError:
                pass
        if len(self.buf) > 2000:
            self.buf = self.buf[-2000:]
        return None

def handle_command_line(context, line, signals=None):
    """Session command log (masked, Super-Admin-only) + Telegram
    rule matching in memory. Serialized per session: auth-mask
    state transitions must happen in typed order (1.2.3 — spawning
    a thread per line let a password line overtake the ssh line
    that should have masked it). A masked line is never dispatched
    to Telegram/syslog in raw form."""
    if not line:
        return 0
    lock = context.setdefault("_lock", threading.RLock())
    with lock:
        stored, masked = _advance_mask_state(context, line, signals)
        log_session_command(context, line, prepared=(stored, masked))
        # Never retain a secret in context memory.
        context["prev_line"] = stored
        event = {"type": "command", "trigger": "command",
                 "source": "sessions", "action": "session.command",
                 "username": context.get("username", ""),
                 "user": context.get("username", ""),
                 "host": context.get("host", ""),
                 "connection": context.get("connection", ""),
                 "obj": context.get("connection", ""),
                 "protocol": context.get("protocol", "ssh"),
                 "folder_id": context.get("folder_id"),
                 "severity": "info",
                 "detail": "SSH command matched a rule",
                 "command": stored if masked else line,
                 "ts": now_iso(), "title": "SSH command matched",
                 "event_key": f"command:{context.get('username','')}:"
                              f"{context.get('host','')}"}
        sent = dispatch_telegram_event(event)
        try:
            with connect() as c:
                # Syslog gets metadata only, never the command text.
                safe = dict(event)
                safe.pop("command", None)
                enqueue_syslog(c, safe)
                c.commit()
        except Exception:
            pass
        process_syslog_queue()
        return sent

def enqueue_command_line(context, line, signals=None):
    """Queue a completed line for in-order handling on a per-session
    worker, so tunnel input never blocks on DB/Telegram yet mask
    state can never be raced by out-of-order threads (1.2.3)."""
    if not line:
        return
    lock = context.setdefault("_lock", threading.RLock())
    with lock:
        q = context.get("_queue")
        if q is None:
            q = queue.Queue()
            context["_queue"] = q
            def _worker(_q=q, _ctx=context):
                while True:
                    item = _q.get()
                    if item is None:
                        return
                    text, sig = item
                    # Brief decision window so late echo / the
                    # post-Enter output burst can be attributed to
                    # this line before masking is decided (1.2.4).
                    if sig:
                        wait = sig.get("entered_at", 0) + 0.35 \
                            - time.time()
                        if wait > 0:
                            time.sleep(wait)
                    try:
                        handle_command_line(_ctx, text, sig)
                    except Exception:
                        pass
            threading.Thread(target=_worker, daemon=True).start()
        q.put((line, signals))


# ------------------------------------------------- 1.2.1 bundle engines
# Session command log (Super-Admin-only), anomaly alerts
# (Super-Admin-only), macros/scheduled commands, SFTP file transfer,
# MP4 export (Super-Admin-only) and session shadowing registry.
# Mo 2026-12-17: every feature profile-gated; anomaly/MP4/session-log
# ungrantable super-only (see SUPER_ONLY_PERMISSIONS).

_shadow_registry = {}   # owner session_id -> {ready_id, watchers:{sid:user}}
_shadow_lock = threading.Lock()
_mp4_cancel = set()
_mp4_lock = threading.Lock()

# --- Session-log password masking: phase state machine (1.2.4) ---
# Mo 2026-12-18: 1.2.3's blanket windows (first 4 lines, next 5
# after auth) masked real commands too. The gateway still cannot
# see prompt TEXT (guacd output is image instructions), but it can
# see output ACTIVITY, and that separates passwords from commands:
#  * Echo: terminal commands are echoed back as draw instructions
#    while typing; password prompts disable echo, so a password
#    line produces (almost) no draw activity until Enter.
#  * Output burst before a line: a credential prompt is a small
#    burst; a shell-ready banner+prompt after login/auth is a
#    large burst. A large pre-line burst exits the auth phase.
#  * Phase: initial (login) -> shell -> auth (after ssh/sudo/...)
#    -> shell. Auth phases have a cap on prompt answers, but exit
#    as soon as shell-ready output or an echoed command-like line
#    shows the prompt is over — no blanket line windows.
#  * Line shape is a secondary signal only: known commands and
#    command-with-args lines are visible when echoed; unknown
#    single tokens (username, yes/no, 2FA code, echoed password)
#    stay masked inside a credential phase.
# Fail-safe remains for the ambiguous credential phase: a line
# typed before the shell is ready, with no echo and no command
# shape, is masked. A command typed into a no-echo prompt or a
# custom single-word command immediately after auth with only a
# small output burst may still mask — documented tradeoff.
INITIAL_MASK_LINES = 4  # legacy contexts/tests only; not a window
SHELL_READY_PRE_BYTES = 5000
_AUTH_COMMAND_COUNTS = [
    # cap on prompt answers (host-key/passphrase/password/2FA/retry)
    (r"ssh|scp|sftp|rsync|telnet|ftp|ssh-add", 5),
    (r"ssh-keygen", 4),
    (r"sudo|doas|su|runas|enable", 3),
    (r"passwd|smbpasswd|htpasswd|login", 4),
    (r"mysql|mariadb|psql|mongo|mongosh|redis-cli", 3),
    (r"docker\s+login|vault\s+login|npm\s+login|az\s+login|"
     r"aws\s+configure|ansible-vault", 4),
    (r"kinit|cryptsetup|gpg|keytool|openssl\s+passwd", 3),
    (r"git\s+(?:clone|push|pull|fetch)", 3),
    (r"read\s+-[a-z]*s", 2),
]
_AUTH_COMMAND_RES = [
    (re.compile(r"(?i)(?:^|[;&|(`]\s*|\b(?:sudo|doas|command|exec|"
                r"time|nohup|nice|env(?:\s+\w+=\S+)*)\s+)"
                r"(?:\S*/)?(?:" + pat + r")\b"), count)
    for pat, count in _AUTH_COMMAND_COUNTS]
_SECRET_WORD_RE = re.compile(
    r"(?i)\b(password|passphrase|pin|verification code|"
    r"one[- ]time code|otp|2fa)\b")
# Lines that embed a secret with no reliable sub-pattern: mask whole.
_WHOLE_LINE_SECRET = re.compile(
    r"(?i)(chpasswd|\|\s*(?:sudo\s+-S|passwd)\b|"
    r"\bnet\s+user\s+\S+\s+(?!/)(\S+)|"
    r"\buseradd\b[^|;]*\s-p\s|\busermod\b[^|;]*\s-p\s|"
    r"create\s+secret\b|kubectl\b[^|;]*secret)")
_KNOWN_COMMANDS = {
    "whoami", "id", "ls", "ll", "pwd", "cd", "echo", "cat", "tail",
    "head", "less", "more", "grep", "find", "ps", "top", "htop",
    "df", "du", "free", "uptime", "hostname", "date", "env",
    "export", "source", "history", "clear", "exit", "logout",
    "systemctl", "service", "journalctl", "dmesg", "ip", "ifconfig",
    "route", "ping", "traceroute", "netstat", "ss", "curl", "wget",
    "dig", "nslookup", "host", "arp", "show", "configure", "conf",
    "terminal", "write", "copy", "dir", "cls", "type", "ver",
    "docker", "kubectl", "git", "python3", "python", "perl", "vi",
    "vim", "nano", "emacs", "chmod", "chown", "mkdir", "rmdir",
    "rm", "cp", "mv", "touch", "tar", "zip", "unzip", "apt",
    "apt-get", "yum", "dnf", "apk", "brew", "select", "insert",
    "update", "delete", "use", "describe", "desc", "grant",
    "create", "drop", "alter", "begin", "commit", "rollback",
    "help", "man", "which", "whereis", "alias", "unalias", "set",
    "unset", "test", "true", "false", "sleep", "watch", "tail",
    "mount", "umount", "lsblk", "blkid", "fdisk", "reboot",
    "shutdown", "poweroff", "halt", "kill", "killall", "jobs",
    "fg", "bg", "nohup", "xargs", "awk", "sed", "sort", "uniq",
    "wc", "diff", "cmp", "md5sum", "sha256sum", "openssl",
    "iptables", "nft", "ufw", "firewall-cmd", "virsh", "qm",
    "pct", "zpool", "zfs", "lvs", "vgs", "pvs", "smartctl",
}
_PROMPT_ANSWERS = {"yes", "no", "y", "n", "fingerprint"}

def auth_mask_count(line):
    """Cap on prompt answers after this line (0 = not an auth
    command). Detected anywhere in the line, so compound commands
    (cd /tmp; ssh host) and wrappers (sudo ssh host) count."""
    text = str(line or "")
    count = 0
    for pattern, n in _AUTH_COMMAND_RES:
        if pattern.search(text):
            count = max(count, n)
    if count == 0 and _SECRET_WORD_RE.search(text):
        count = 2
    return count

# Back-compat name for older callers/tests.
_PASSWORD_PROMPT_PREV = _AUTH_COMMAND_RES[0][0]

def _command_like(line):
    """Secondary shape signal: known command, path invocation,
    shell operators, or command-with-args whose head is a plain
    word. Unknown single tokens (username/2FA/echoed password)
    are not command-like."""
    text = str(line or "").strip()
    if not text:
        return False
    if text.lower() in _PROMPT_ANSWERS:
        return False
    head = re.split(r"[\s;&|]+", text, maxsplit=1)[0]
    base = head.rsplit("/", 1)[-1].lower()
    if base in _KNOWN_COMMANDS:
        return True
    if head.startswith(("./", "../", "/", "~/")):
        return True
    if re.search(r"(\|\||&&|[;|<>])", text):
        return True
    # command-with-args: plain-word head + at least one argument
    # that is not just a bare token pair like a passphrase.
    parts = text.split()
    if len(parts) >= 2 and re.fullmatch(r"[A-Za-z][\w.-]*", head) \
            and any(p.startswith(("-", "/", "~", ".", "$"))
                    or "=" in p or "/" in p for p in parts[1:]):
        return True
    return False

def _echoed(signals):
    """True/False/None: was the line echoed while typing?"""
    if not signals:
        return None
    keys = int(signals.get("keys") or 0)
    if keys == 0:
        return None
    ops = int(signals.get("echo_ops") or 0)
    # Each echoed glyph is several draw instructions; a password
    # line produces none (cursor/sync are not counted as draw).
    if ops >= 2 or (keys <= 2 and ops >= 1):
        return True
    if ops == 0:
        return False
    return None

def _shell_ready(signals):
    """Large output burst before this line = banner/shell prompt,
    not a lone credential prompt."""
    if not signals:
        return False
    # Bytes only: a login prompt burst is ~2-3 KB of draw
    # instructions, a banner+shell prompt ~6 KB+ (measured on the
    # proof stack, 1.2.4). Op counts do not separate them.
    return (int(signals.get("pre_bytes") or 0)
            >= SHELL_READY_PRE_BYTES)

def mask_command_line(line, prev_line=""):
    """(stored_text, masked) for one line in isolation (no output
    signals): prompt answer after an auth command, whole-line
    secrets, and inline redaction."""
    text = str(line or "")
    if prev_line and auth_mask_count(prev_line) > 0 \
            and not _command_like(text):
        return MASK, True
    if _WHOLE_LINE_SECRET.search(text):
        return MASK, True
    out = redact_text(text)
    return out[:2000], out != text

def _mask_debug(context, line, signals, phase, decision):
    if os.environ.get("MOSGATE_MASK_DEBUG") == "1":
        sig = signals or {}
        print("mask-debug phase=%s decision=%s len=%d keys=%s "
              "echo_ops=%s echo_bytes=%s pre_ops=%s pre_bytes=%s "
              "pre_frames=%s post_ops=%s post_bytes=%s "
              "post_draw=%s cmd_like=%s" % (
                  phase, decision, len(str(line or "")),
                  sig.get("keys"), sig.get("echo_ops"),
                  sig.get("echo_bytes"), sig.get("pre_ops"),
                  sig.get("pre_bytes"), sig.get("pre_frames"),
                  sig.get("post_ops"), sig.get("post_bytes"),
                  sig.get("post_draw_ops"), _command_like(line)),
              flush=True)

def _advance_mask_state(context, line, signals=None):
    """(stored, masked) for the next typed line, advancing the
    per-session phase state. Caller holds context['_lock']."""
    text = str(line or "")
    if "phase" not in context:
        # Legacy contexts: mask_next=0 meant an established shell.
        context["phase"] = ("shell" if context.get("mask_next") == 0
                            else "initial")
        context.setdefault("auth_answers", 0)
        context.setdefault("auth_cap", INITIAL_MASK_LINES)
    phase = context.get("phase") or "initial"
    auth = auth_mask_count(text)
    echoed = _echoed(signals)
    shell_ready = _shell_ready(signals)
    cmd_like = _command_like(text)
    prompt_answer = text.strip().lower() in _PROMPT_ANSWERS

    def visible(next_phase):
        context["phase"] = next_phase
        if next_phase == "auth":
            context["auth_answers"] = 0
            context["auth_cap"] = auth
        stored = redact_text(text)[:2000]
        _mask_debug(context, text, signals, phase, "visible")
        return stored, stored != text

    def masked(stay_phase):
        context["phase"] = stay_phase
        context["auth_answers"] = int(
            context.get("auth_answers") or 0) + 1
        _mask_debug(context, text, signals, phase, "masked")
        return MASK, True

    # Whole-line secrets mask in any phase.
    if _WHOLE_LINE_SECRET.search(text):
        return masked(phase)
    # An auth command typed at a shell (or as the first remote
    # command) is itself a visible command; it opens auth phase.
    # In initial/auth phase an echoed auth command likewise means
    # we reached a shell (nested ssh as first remote command).
    if auth and (phase == "shell" or echoed or cmd_like):
        return visible("auth")
    if phase == "shell":
        # No-echo line at a shell = an unrecognised credential
        # prompt (or raw-mode app): mask it and enter auth phase
        # so retries stay masked; echoed lines are commands.
        if echoed is False and not cmd_like:
            context["auth_cap"] = 3
            return masked("auth")
        return visible("shell")
    # initial / auth credential phase.
    answers = int(context.get("auth_answers") or 0)
    cap = int(context.get("auth_cap") or INITIAL_MASK_LINES)
    if shell_ready and echoed is not False and not prompt_answer \
            and (phase == "auth" or answers >= 1
                 or context.get("auth_mode") == "auto"):
        # Banner+prompt burst before this line: shell is ready.
        # (Initial phase with no answers yet may just be a large
        # pre-login banner, so the username still masks.)
        if auth:
            return visible("auth")
        return visible("shell")
    if echoed is False:
        # Password/passphrase prompt: no echo. Always mask.
        return masked(phase)
    if prompt_answer:
        return masked(phase)
    if cmd_like and (echoed and (phase == "auth" or answers >= 2
                                 or context.get("auth_mode")
                                 == "auto" or shell_ready)
                     or (echoed is None and answers >= 1)):
        # Echoed command: key-auth/auto-login reached a shell, or
        # auth finished and this is the first real command. The
        # no-signals arm is the retro re-mask path: recognisable
        # commands already stored visible must stay visible.
        if auth:
            return visible("auth")
        return visible("shell")
    if answers >= cap and echoed:
        return visible("shell")
    # Ambiguous credential-phase line (username, 2FA code, echoed
    # password, or no signals at all): fail safe and mask.
    return masked(phase)

def log_session_command(context, line, prepared=None):
    """Store one completed SSH/Telnet command line (masked as
    needed). Follows recording policy via context['log_enabled']:
    non-Super-Admin always, Super Admin only when opted in. Mask
    state advances even when logging is disabled, so toggling or
    shadow-control contexts can never desync it."""
    lock = context.setdefault("_lock", threading.RLock())
    with lock:
        if prepared is None:
            prepared = _advance_mask_state(context, line)
        stored, masked = prepared
        if not context.get("log_enabled", True):
            return
        try:
            with connect() as c:
                c.execute(
                    "INSERT INTO session_commands(session_id,username,"
                    "connection_name,host,protocol,command,masked,ts,"
                    "epoch) VALUES(?,?,?,?,?,?,?,?,?)",
                    (context.get("session_id", ""),
                     context.get("username", ""),
                     context.get("connection", ""),
                     context.get("host", ""),
                     context.get("protocol", "ssh"), stored,
                     1 if masked else 0, now_iso(), now_ts()))
                c.commit()
        except Exception:
            pass

def remask_session_commands(c):
    """Re-mask stored rows (upgrade path): already-masked rows are
    left exactly as they are (1.2.4 — they cannot be unmasked and
    must not change). Unmasked rows are replayed through the
    shape-aware phase machine without output signals: prompt
    answers after auth commands and initial-login lines mask,
    recognisable commands stay visible. Values never printed."""
    changed = 0
    rows = c.execute(
        "SELECT id,session_id,command,masked FROM session_commands "
        "ORDER BY session_id, epoch, id").fetchall()
    state = {}
    for row in rows:
        ctx = state.setdefault(row["session_id"],
                               {"phase": "initial", "auth_answers": 0,
                                "auth_cap": INITIAL_MASK_LINES,
                                "prev_line": ""})
        if row["masked"]:
            # Keep phase roughly in step without touching the row.
            ctx["auth_answers"] = int(ctx.get("auth_answers") or 0) + 1
            ctx["prev_line"] = MASK
            continue
        stored, masked = _advance_mask_state(ctx, row["command"])
        ctx["prev_line"] = stored
        if stored != row["command"] or masked:
            c.execute("UPDATE session_commands SET command=?,masked=? "
                      "WHERE id=?",
                      (stored, 1 if masked else 0, row["id"]))
            changed += 1
    return changed

def purge_session_commands(c):
    days = max(1, get_setting_int(c, "sessionlog_retention_days", 30))
    c.execute("DELETE FROM session_commands WHERE epoch<?",
              (now_ts() - days * 86400,))

# ------------------------------------------------------------- anomalies
ANOMALY_DEFAULTS = {
    "failed_login_burst": {"enabled": True, "threshold": 5,
                           "window_min": 10},
    "first_time_host": {"enabled": True},
    "mass_sessions": {"enabled": True, "threshold": 6, "window_min": 10},
    "off_hours": {"enabled": True, "start_hour": 23, "end_hour": 6},
    "unusual_login_time": {"enabled": True},
    "dormant_user": {"enabled": True, "days": 30},
    "large_transfer": {"enabled": True, "mb": 50},
    "recording_spike": {"enabled": True, "mb_per_day": 200},
    "privilege_change": {"enabled": True},
}

def anomaly_config(c):
    cfg = {k: dict(v) for k, v in ANOMALY_DEFAULTS.items()}
    stored = _json_obj(get_setting(c, "anomaly_rules_json", ""))
    for key, value in stored.items():
        if key in cfg and isinstance(value, dict):
            cfg[key].update(value)
    return cfg

def raise_anomaly(rule, severity, username, host, detail, dedupe=""):
    """Insert an alert (deduped within 1h per dedupe_key) and feed
    Telegram/syslog as a Super-Admin-visible event. Metadata only —
    never command text or secrets."""
    try:
        with connect() as c:
            cfg = anomaly_config(c)
            if not cfg.get(rule, {}).get("enabled", True):
                return None
            key = dedupe or f"{rule}:{username}:{host}"
            recent = c.execute(
                "SELECT id FROM anomalies WHERE dedupe_key=? AND epoch>? "
                "AND status='open'", (key, now_ts() - 3600)).fetchone()
            if recent:
                return None
            cur = c.execute(
                "INSERT INTO anomalies(rule,severity,username,host,"
                "detail,dedupe_key,status,ts,epoch) "
                "VALUES(?,?,?,?,?,?,'open',?,?)",
                (rule, severity, username or "", host or "",
                 redact_text(detail)[:500], key, now_iso(), now_ts()))
            c.commit()
            anomaly_id = cur.lastrowid
    except Exception:
        return None
    emit_event({"type": "anomaly", "trigger": "anomaly",
                "source": "anomalies", "action": f"anomaly.{rule}",
                "username": username or "", "user": username or "",
                "host": host or "", "severity": severity,
                "detail": redact_text(detail)[:300],
                "title": f"Anomaly: {rule.replace('_', ' ')}",
                "event_key": f"anomaly:{rule}:{username}:{host}",
                "ts": now_iso()})
    return anomaly_id

def anomaly_check_login(username, success, ip=""):
    """Failed-burst, dormant, off-hours and unusual-time checks.
    Baseline = the user's own login hours over 30 days; with fewer
    than 5 prior logins the unusual-time rule stays silent (cold
    start labelled in Help)."""
    try:
        with connect() as c:
            cfg = anomaly_config(c)
            if not success:
                rule = cfg["failed_login_burst"]
                if rule.get("enabled"):
                    window = int(rule.get("window_min", 10)) * 60
                    count = c.execute(
                        "SELECT COUNT(*) FROM audit WHERE username=? "
                        "AND action='auth.login_failed' AND ts>=?",
                        (username,
                         datetime.fromtimestamp(
                             now_ts() - window, timezone.utc)
                         .isoformat(timespec="seconds"))).fetchone()[0]
                    if count >= int(rule.get("threshold", 5)):
                        raise_anomaly(
                            "failed_login_burst", "critical", username, "",
                            f"{count} failed logins in "
                            f"{rule.get('window_min', 10)} min from {ip}")
                return
            user = c.execute("SELECT * FROM users WHERE username=?",
                             (username,)).fetchone()
            if not user:
                return
            last = user["last_login"] or ""
            dormant = cfg["dormant_user"]
            if dormant.get("enabled") and last:
                try:
                    last_dt = datetime.fromisoformat(last)
                    if last_dt.tzinfo is None:
                        last_dt = last_dt.replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - last_dt).days >= \
                            int(dormant.get("days", 30)):
                        raise_anomaly(
                            "dormant_user", "warn", username, "",
                            f"First login after "
                            f"{(datetime.now(timezone.utc) - last_dt).days}"
                            " days dormant")
                except ValueError:
                    pass
            local_hour = datetime.now().hour
            off = cfg["off_hours"]
            if off.get("enabled"):
                start, end = int(off.get("start_hour", 23)), \
                    int(off.get("end_hour", 6))
                in_off = (local_hour >= start or local_hour < end) \
                    if start > end else (start <= local_hour < end)
                if in_off and not is_super_admin(dict(user)):
                    raise_anomaly(
                        "off_hours", "warn", username, "",
                        f"Login at {local_hour:02d}:00 local, outside "
                        f"{end:02d}:00-{start:02d}:00")
            if cfg["unusual_login_time"].get("enabled"):
                rows = c.execute(
                    "SELECT ts FROM audit WHERE username=? AND "
                    "action='auth.login' ORDER BY id DESC LIMIT 200",
                    (username,)).fetchall()
                hours = []
                for r in rows:
                    try:
                        hours.append(datetime.fromisoformat(r[0]).hour)
                    except ValueError:
                        pass
                if len(hours) >= 5 and local_hour not in hours and \
                        all(abs(local_hour - h) > 2 and
                            abs(local_hour - h) < 22 for h in hours):
                    raise_anomaly(
                        "unusual_login_time", "warn", username, "",
                        f"Login at {local_hour:02d}:00; usual hours "
                        f"{sorted(set(hours))}")
    except Exception:
        pass

def anomaly_check_session(username, connection_name, host, protocol):
    try:
        with connect() as c:
            cfg = anomaly_config(c)
            if cfg["first_time_host"].get("enabled"):
                prior = c.execute(
                    "SELECT COUNT(*) FROM sessions WHERE username=? "
                    "AND hostname=? AND status IN ('active','ended')",
                    (username, host)).fetchone()[0]
                # The just-created session is pending/active; >1 means
                # they have connected here before.
                if prior <= 1:
                    raise_anomaly(
                        "first_time_host", "info", username, host,
                        f"First {protocol} session to {connection_name} "
                        f"({host})")
            rule = cfg["mass_sessions"]
            if rule.get("enabled"):
                window = int(rule.get("window_min", 10)) * 60
                count = c.execute(
                    "SELECT COUNT(*) FROM sessions WHERE username=? "
                    "AND created_epoch>=?",
                    (username, now_ts() - window)).fetchone()[0]
                if count >= int(rule.get("threshold", 6)):
                    raise_anomaly(
                        "mass_sessions", "warn", username, host,
                        f"{count} sessions started in "
                        f"{rule.get('window_min', 10)} min")
    except Exception:
        pass

def anomaly_check_transfer(username, connection_name, host, nbytes,
                           direction):
    try:
        with connect() as c:
            cfg = anomaly_config(c)
        rule = cfg["large_transfer"]
        if rule.get("enabled") and \
                nbytes >= int(rule.get("mb", 50)) * 1048576:
            raise_anomaly(
                "large_transfer", "warn", username, host,
                f"{direction} of {nbytes // 1048576} MB via "
                f"{connection_name}", dedupe="")
    except Exception:
        pass

def anomaly_check_recording_volume():
    try:
        with connect() as c:
            cfg = anomaly_config(c)
            rule = cfg["recording_spike"]
            if not rule.get("enabled"):
                return
            total = c.execute(
                "SELECT COALESCE(SUM(recording_stored_bytes),0) FROM "
                "sessions WHERE created_epoch>=?",
                (now_ts() - 86400,)).fetchone()[0]
        if total >= int(rule.get("mb_per_day", 200)) * 1048576:
            raise_anomaly(
                "recording_spike", "warn", "", "",
                f"Recordings grew {total // 1048576} MB in 24h")
    except Exception:
        pass

# ---------------------------------------------------------------- macros
DESTRUCTIVE_PATTERNS = [
    r"\brm\s+-[a-z]*r[a-z]*f", r"\bmkfs\b", r"\bdd\s+.*of=/dev/",
    r"\bshutdown\b", r"\breboot\b", r"\bhalt\b", r"\bpoweroff\b",
    r"\bdrop\s+(table|database)\b", r"\btruncate\s+table\b",
    r":\(\)\s*\{", r"\bchmod\s+-R\s+777\s+/", r"\biptables\s+-F\b",
    r"\buserdel\b", r"\bkillall\b",
]
_MACRO_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")

def macro_variables(command):
    return sorted(set(_MACRO_VAR_RE.findall(command or "")))

def macro_warnings(command):
    warnings = []
    for pattern in DESTRUCTIVE_PATTERNS:
        if re.search(pattern, command or "", re.I):
            warnings.append(
                f"destructive-looking command matches /{pattern}/")
    if re.search(r"(?i)(password|passwd|secret|token)\s*[:=]\s*\S+",
                 command or ""):
        warnings.append("macro text looks like it contains a "
                        "plaintext secret — use the vault instead")
    return warnings

def macro_next_run(schedule_type, schedule, after_epoch=None):
    """Next run epoch for interval/daily/weekly schedules, or 0.
    Daily/weekly use the schedule timezone (default Europe/London)
    via zoneinfo when available, else UTC."""
    after = int(after_epoch if after_epoch is not None else now_ts())
    schedule = schedule or {}
    if schedule_type == "interval":
        minutes = max(1, int(schedule.get("minutes", 60)))
        return after + minutes * 60
    if schedule_type in ("daily", "weekly"):
        tz_name = schedule.get("timezone") or "Europe/London"
        try:
            from zoneinfo import ZoneInfo
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = timezone.utc
        hour = min(23, max(0, int(schedule.get("hour", 2))))
        minute = min(59, max(0, int(schedule.get("minute", 0))))
        now_local = datetime.fromtimestamp(after, tz)
        candidate = now_local.replace(hour=hour, minute=minute,
                                      second=0, microsecond=0)
        if schedule_type == "daily":
            if candidate <= now_local:
                candidate += timedelta(days=1)
        else:
            weekday = min(6, max(0, int(schedule.get("weekday", 0))))
            delta = (weekday - candidate.weekday()) % 7
            candidate += timedelta(days=delta)
            if candidate <= now_local:
                candidate += timedelta(days=7)
        return int(candidate.timestamp())
    return 0

def _ssh_connect_params(c, conn):
    """(hostname, port, username, password, key_text, passphrase)
    from connection + effective vault credential, server-side only."""
    eff = effective_connection(c, conn)
    credential = {}
    if eff["credential_id"]:
        row = c.execute("SELECT * FROM credentials WHERE id=?",
                        (eff["credential_id"],)).fetchone()
        if row:
            credential = {"kind": row["kind"],
                          "username": row["username"],
                          "secret": decrypt_secret(row["secret_enc"]),
                          "passphrase": decrypt_secret(
                              row["passphrase_enc"])}
    username = conn.get("username") or credential.get("username", "")
    if credential.get("kind") == "ssh_key":
        return (conn["hostname"], int(conn["port"]), username, "",
                credential.get("secret", ""),
                credential.get("passphrase", ""))
    return (conn["hostname"], int(conn["port"]), username,
            credential.get("secret", ""), "", "")

def _paramiko_client(hostname, port, username, password, key_text,
                     passphrase, timeout=15):
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = {"hostname": hostname, "port": port, "username": username,
              "timeout": timeout, "banner_timeout": timeout,
              "auth_timeout": timeout, "look_for_keys": False,
              "allow_agent": False}
    if key_text:
        key = None
        for key_cls in (paramiko.RSAKey, paramiko.ECDSAKey,
                        paramiko.Ed25519Key):
            try:
                key = key_cls.from_private_key(
                    io.StringIO(key_text),
                    password=passphrase or None)
                break
            except Exception:
                continue
        if key is None:
            raise ApiError(400, "vault SSH key could not be parsed")
        kwargs["pkey"] = key
    else:
        kwargs["password"] = password
    client.connect(**kwargs)
    return client

def run_macro_on_host(conn, command, timeout=60):
    """Execute command over SSH exec; returns result dict. Output
    capped; secrets never included (command itself not echoed)."""
    started = time.time()
    try:
        with connect() as c:
            params = _ssh_connect_params(c, dict(conn))
        client = _paramiko_client(*params, timeout=15)
        try:
            _stdin, stdout, stderr = client.exec_command(
                command, timeout=timeout)
            out = stdout.read(65536).decode("utf-8", "replace")
            err = stderr.read(16384).decode("utf-8", "replace")
            code = stdout.channel.recv_exit_status()
        finally:
            client.close()
        return {"connection_id": conn["id"], "name": conn["name"],
                "host": conn["hostname"], "ok": code == 0,
                "exit_code": code, "output": redact_text(out)[:65536],
                "error": redact_text(err)[:16384],
                "duration_s": round(time.time() - started, 2)}
    except Exception as exc:
        return {"connection_id": conn["id"], "name": conn["name"],
                "host": conn["hostname"], "ok": False, "exit_code": None,
                "output": "", "error": f"{type(exc).__name__}: {exc}"[:500],
                "duration_s": round(time.time() - started, 2)}

def execute_macro(macro, username, trigger="manual", values=None):
    """Run a macro against its hosts (parallel cap 5), record the
    run, audit + Telegram/syslog completion event. Returns run dict."""
    command = macro["command"]
    for name, value in (values or {}).items():
        command = command.replace("{{" + name + "}}", str(value))
        command = re.sub(r"\{\{\s*" + re.escape(name) + r"\s*\}\}",
                         str(value), command)
    missing = macro_variables(command)
    if missing:
        raise ApiError(400, "macro variables need values: "
                            + ", ".join(missing))
    ids = _json_list(macro.get("connection_ids_json"))
    with connect() as c:
        conns = []
        for cid in ids:
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (cid,)).fetchone()
            if row and row["protocol"] == "ssh":
                conns.append(dict(row))
        cur = c.execute(
            "INSERT INTO macro_runs(macro_id,macro_name,username,"
            "trigger,status,started_at) VALUES(?,?,?,?, 'running',?)",
            (macro["id"], macro["name"], username, trigger, now_iso()))
        run_id = cur.lastrowid
        c.commit()
    results = []
    if conns:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(5, len(conns))) as pool:
            results = list(pool.map(
                lambda cn: run_macro_on_host(cn, command), conns))
    ok = bool(results) and all(r["ok"] for r in results)
    status = "success" if ok else "failed"
    with connect() as c:
        c.execute("UPDATE macro_runs SET status=?, finished_at=?, "
                  "results_json=? WHERE id=?",
                  (status, now_iso(), json.dumps(results), run_id))
        c.execute("UPDATE macros SET last_run_at=?, last_status=? "
                  "WHERE id=?", (now_iso(), status, macro["id"]))
        audit(c, username, "macro.run", macro["name"],
              f"{trigger} run {status} on {len(results)} host(s)",
              severity="info" if ok else "warn")
        c.commit()
    emit_event({"type": "macro", "trigger": "macro",
                "source": "macros", "action": "macro.run",
                "username": username, "user": username,
                "severity": "info" if ok else "warn",
                "detail": f"Macro {macro['name']} {status} "
                          f"({len(results)} host(s), {trigger})",
                "title": "Macro run " + status,
                "event_key": f"macro:{macro['id']}", "ts": now_iso()})
    return {"id": run_id, "macro_id": macro["id"],
            "macro_name": macro["name"], "status": status,
            "results": results}

def macro_scheduler_loop():
    """Fire due scheduled macros; missed runs fire once on restart
    (next run then recomputed from now — no catch-up storm)."""
    while True:
        time.sleep(20)
        try:
            with connect() as c:
                due = [dict(r) for r in c.execute(
                    "SELECT * FROM macros WHERE enabled=1 AND "
                    "schedule_type<>'none' AND next_run_epoch>0 AND "
                    "next_run_epoch<=?", (now_ts(),)).fetchall()]
                for macro in due:
                    nxt = macro_next_run(
                        macro["schedule_type"],
                        _json_obj(macro["schedule_json"]))
                    c.execute("UPDATE macros SET next_run_epoch=? "
                              "WHERE id=?", (nxt, macro["id"]))
                c.commit()
            for macro in due:
                values = _json_obj(macro["schedule_json"]).get(
                    "values") or {}
                try:
                    execute_macro(macro, macro["owner"],
                                  trigger="scheduled", values=values)
                except Exception:
                    pass
        except Exception:
            pass

# ------------------------------------------------------------------ SFTP
MAX_TRANSFER_BYTES = 25 * 1048576

def sftp_client_for(c, conn):
    params = _ssh_connect_params(c, dict(conn))
    client = _paramiko_client(*params, timeout=15)
    return client, client.open_sftp()

def sftp_normalise_path(path):
    path = str(path or ".").replace("\\", "/")
    if "\x00" in path:
        raise ApiError(400, "invalid path")
    parts = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    prefix = "/" if path.startswith("/") else ""
    return prefix + "/".join(parts) or ("/" if prefix else ".")

# ------------------------------------------------------------------- MP4
MP4_QUALITY = {"efficient": {"max_height": 720, "fps": 10, "crf": 28},
               "balanced": {"max_height": 1080, "fps": 15, "crf": 23},
               "quality": {"max_height": 1440, "fps": 24, "crf": 19}}
MP4_MAX_DURATION_S = 1800

def _guac_instructions(data):
    """Yield (opcode, args) from raw .guac bytes (text protocol)."""
    text = data.decode("utf-8", "replace")
    pos, n = 0, len(text)
    while pos < n:
        elems = []
        while True:
            dot = text.find(".", pos)
            if dot < 0:
                return
            try:
                length = int(text[pos:dot])
            except ValueError:
                return
            start = dot + 1
            elems.append(text[start:start + length])
            term = text[start + length:start + length + 1]
            pos = start + length + 1
            if term == ";":
                break
            if term != ",":
                return
        if elems:
            yield elems[0], elems[1:]

def render_recording_mp4(raw_bytes, out_path, quality="efficient",
                         progress_cb=None, cancel_cb=None):
    """Render a .guac recording to MP4: composite Guacamole display
    layers with Pillow, pipe raw frames to ffmpeg (libx264).
    Returns (duration_s, frames). Raises ApiError on bad input."""
    import subprocess
    try:
        from PIL import Image
    except ImportError:
        raise ApiError(500, "MP4 export needs Pillow in the image")
    cfg = MP4_QUALITY.get(quality) or MP4_QUALITY["efficient"]
    fps = cfg["fps"]
    layers = {}          # layer index -> Image RGBA
    streams = {}         # stream index -> [meta, bytearray]
    width = height = 0
    pending_rect = None
    frame_interval_ms = 1000 // fps
    next_frame_ms = 0
    last_sync_ms = 0
    frames = 0
    proc = None
    out_w = out_h = 0

    def composite():
        base = layers.get(0)
        if base is None:
            return Image.new("RGB", (out_w, out_h), (0, 0, 0))
        img = Image.new("RGBA", base.size, (0, 0, 0, 255))
        for idx in sorted(layers):
            layer = layers[idx]
            if layer.size == img.size:
                img.alpha_composite(layer)
            else:
                img.alpha_composite(layer, (0, 0))
        img = img.convert("RGB")
        if img.size != (out_w, out_h):
            img = img.resize((out_w, out_h))
        return img

    def start_encoder(w, h):
        nonlocal proc, out_w, out_h
        scale = min(1.0, cfg["max_height"] / max(1, h))
        out_w = max(2, int(w * scale) // 2 * 2)
        out_h = max(2, int(h * scale) // 2 * 2)
        proc = subprocess.Popen(
            ["ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
             "-s", f"{out_w}x{out_h}", "-r", str(fps), "-i", "-",
             "-an", "-c:v", "libx264", "-preset", "veryfast",
             "-crf", str(cfg["crf"]), "-pix_fmt", "yuv420p",
             "-movflags", "+faststart", str(out_path)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)

    def emit_frame():
        nonlocal frames
        if proc is None:
            return
        proc.stdin.write(composite().tobytes())
        frames += 1

    try:
        for opcode, args in _guac_instructions(raw_bytes):
            if cancel_cb and cancel_cb():
                raise ApiError(409, "MP4 export cancelled")
            if opcode == "size" and len(args) >= 3:
                layer, w, h = int(args[0]), int(args[1]), int(args[2])
                if layer == 0 and w > 0 and h > 0:
                    if proc is None:
                        width, height = w, h
                        layers[0] = Image.new("RGBA", (w, h),
                                              (0, 0, 0, 255))
                        start_encoder(w, h)
                    elif (w, h) != (width, height):
                        # Mid-recording resize: keep encoder size,
                        # resize layer (frames scale to fit).
                        width, height = w, h
                        old = layers.get(0)
                        layers[0] = Image.new("RGBA", (w, h),
                                              (0, 0, 0, 255))
                        if old is not None:
                            layers[0].alpha_composite(old, (0, 0))
                elif w > 0 and h > 0:
                    layers[layer] = Image.new("RGBA", (w, h),
                                              (0, 0, 0, 0))
            elif opcode == "img" and len(args) >= 6:
                streams[args[0]] = (args, bytearray())
            elif opcode == "blob" and len(args) >= 2:
                entry = streams.get(args[0])
                if entry is not None:
                    try:
                        entry[1] += base64.b64decode(args[1])
                    except Exception:
                        pass
            elif opcode == "end" and args:
                entry = streams.pop(args[0], None)
                if entry is not None and proc is not None:
                    meta, blob = entry
                    try:
                        layer = int(meta[2])
                        x, y = int(meta[4]), int(meta[5])
                        tile = Image.open(io.BytesIO(bytes(blob))) \
                            .convert("RGBA")
                        base = layers.setdefault(
                            layer, Image.new("RGBA", (width, height),
                                             (0, 0, 0, 0)))
                        base.alpha_composite(tile, (x, y))
                    except Exception:
                        pass
            elif opcode == "rect" and len(args) >= 5:
                pending_rect = (int(args[0]), int(args[1]),
                                int(args[2]), int(args[3]),
                                int(args[4]))
            elif opcode == "cfill" and len(args) >= 4 and pending_rect:
                layer, x, y, w, h = pending_rect
                pending_rect = None
                base = layers.get(layer)
                if base is not None:
                    colour = tuple(int(float(a)) for a in args[:4])
                    tile = Image.new("RGBA", (max(1, w), max(1, h)),
                                     colour)
                    base.alpha_composite(tile, (x, y))
            elif opcode == "copy" and len(args) >= 8:
                try:
                    src, sx, sy, w, h = (int(args[0]), int(args[1]),
                                         int(args[2]), int(args[3]),
                                         int(args[4]))
                    dst, dx, dy = int(args[5]), int(args[6]), int(args[7])
                    src_img = layers.get(src)
                    dst_img = layers.get(dst)
                    if src_img is not None and dst_img is not None:
                        region = src_img.crop((sx, sy, sx + w, sy + h))
                        dst_img.alpha_composite(region, (dx, dy))
                except Exception:
                    pass
            elif opcode == "dispose" and args:
                layers.pop(int(args[0]), None)
            elif opcode == "sync" and args:
                try:
                    ts = int(args[0])
                except ValueError:
                    continue
                last_sync_ms = ts
                if ts > MP4_MAX_DURATION_S * 1000:
                    break
                while next_frame_ms <= ts and proc is not None:
                    emit_frame()
                    next_frame_ms += frame_interval_ms
                if progress_cb:
                    progress_cb(ts)
        if proc is None:
            raise ApiError(400, "recording has no video frames to export")
        if frames == 0:
            emit_frame()
        proc.stdin.close()
        proc.wait(timeout=300)
        if proc.returncode != 0:
            raise ApiError(500, "ffmpeg failed to encode the MP4")
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
    return round(last_sync_ms / 1000, 1), frames

def mp4_worker(job_id):
    with connect() as c:
        job = c.execute("SELECT * FROM mp4_jobs WHERE id=?",
                        (job_id,)).fetchone()
        if not job:
            return
        job = dict(job)
        session = c.execute("SELECT * FROM sessions WHERE id=?",
                            (job["session_id"],)).fetchone()
        c.execute("UPDATE mp4_jobs SET status='running', progress=1 "
                  "WHERE id=?", (job_id,))
        c.commit()
    try:
        if not session or not session["recording_name"]:
            raise ApiError(404, "recording not found")
        raw_path, gz_path = find_recording_files(
            session["recording_name"])
        if gz_path is not None:
            raw = gzip.decompress(gz_path.read_bytes())
        elif raw_path is not None:
            raw = raw_path.read_bytes()
        else:
            raise ApiError(404, "recording file missing")
        out_dir = RECORDINGS_DIR / "mp4"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_name = f"mosgate-{job['session_id'][:12]}-{job_id}.mp4"
        out_path = out_dir / out_name
        total_ms = [1]
        # Estimate duration from last sync for progress %.
        syncs = re.findall(rb"4\.sync,(\d+)\.(\d+);", raw[-200000:])
        if syncs:
            total_ms[0] = max(1, int(syncs[-1][1]))

        def progress(ts):
            pct = min(99, int(100 * ts / total_ms[0]))
            with connect() as c:
                c.execute("UPDATE mp4_jobs SET progress=? WHERE id=?",
                          (pct, job_id))
                c.commit()
        duration, frames = render_recording_mp4(
            raw, out_path, job["quality"], progress_cb=progress,
            cancel_cb=lambda: job_id in _mp4_cancel)
        size = out_path.stat().st_size
        with connect() as c:
            c.execute("UPDATE mp4_jobs SET status='done', progress=100, "
                      "output_name=?, output_bytes=?, detail=?, "
                      "finished_at=? WHERE id=?",
                      (out_name, size,
                       f"{duration}s, {frames} frames",
                       now_iso(), job_id))
            audit(c, job["username"], "recording.mp4_export",
                  job["connection_name"],
                  f"MP4 exported ({job['quality']}, {size} bytes)")
            c.commit()
    except Exception as exc:
        with connect() as c:
            c.execute("UPDATE mp4_jobs SET status=?, detail=?, "
                      "finished_at=? WHERE id=?",
                      ("cancelled" if job_id in _mp4_cancel else "failed",
                       str(getattr(exc, "message", exc))[:400],
                       now_iso(), job_id))
            c.commit()
    finally:
        with _mp4_lock:
            _mp4_cancel.discard(job_id)


# ------------------------------------------------------- Guacamole protocol
class GuacError(Exception):
    """Guacamole protocol/gateway failure with a Guacamole status code."""
    def __init__(self, message, code=515):  # 515 = UPSTREAM_ERROR
        super().__init__(message)
        self.message = message
        self.code = int(code)

def guac_instruction(opcode, *args):
    """Encode one Guacamole instruction. Element lengths are Unicode
    code-point counts (Python len(str) matches the JS client's
    Guacamole.Parser.codePointCount)."""
    parts = [f"{len(str(opcode))}.{opcode}"]
    parts += [f"{len(str(a))}.{a}" for a in args]
    return ",".join(parts) + ";"

class GuacParser:
    """Incremental Guacamole instruction parser (text in, instructions
    out as (opcode, args, raw_text)). Handles partial elements split
    across feeds, like Guacamole.Parser in the JS client."""
    def __init__(self):
        self.buf = ""

    def feed(self, text):
        self.buf += text
        out = []
        while True:
            parsed = self._try_parse_one()
            if parsed is None:
                break
            out.append(parsed)
        return out

    def _try_parse_one(self):
        buf, elements, pos = self.buf, [], 0
        while True:
            dot = buf.find(".", pos)
            if dot < 0:
                return None  # need more data
            length_text = buf[pos:dot]
            if not length_text.isdigit():
                raise GuacError("malformed Guacamole instruction "
                                "(non-numeric element length)", 512)
            length = int(length_text)
            start, end = dot + 1, dot + 1 + length
            if len(buf) <= end:
                return None  # element or terminator not arrived yet
            elements.append(buf[start:end])
            terminator = buf[end]
            if terminator == ";":
                raw = buf[:end + 1]
                self.buf = buf[end + 1:]
                return elements[0], elements[1:], raw
            if terminator != ",":
                raise GuacError("malformed Guacamole instruction "
                                "(bad element terminator)", 512)
            pos = end + 1

def _bool_param(value):
    return "true" if value else "false"

# RDP quality presets -> guacd 1.5.x RDP parameters, verified against
# the Apache Guacamole manual (configuring-guacamole, RDP display +
# performance flags): colour depth accepts only 8/16/24 (there is no
# 32), performance effects are enable-* booleans (all off by default
# in Guacamole), resize-method is display-update|reconnect, and
# force-lossless disables lossy graphical compression. Bitmap/offscreen
# caching stays enabled in every preset (caching saves bandwidth).
RDP_QUALITY_PARAMS = {
    # Turbo (1.3.0): most aggressive sane guacd 1.5.5 settings.
    # 16-bit (8-bit is unusable for modern desktops), every effect
    # off, all caches ON (bitmap/offscreen; glyph caching is
    # universally disabled by FreeRDP regardless of the flag),
    # lossy compression allowed, audio/printing/drive off in
    # build_connection_params. guacd 1.5.5 has NO Graphics
    # Pipeline/GFX, H.264 or UDP parameter (GFX arrived in 1.6.0;
    # H.264 offering is still a post-1.6 proposal) — nothing here
    # pretends otherwise. disable-gfx is included so a future
    # guacd that asks for it keeps the legacy path recordings
    # need; 1.5.5 simply never asks, so it is never sent.
    "turbo": {
        "color-depth": "16",
        "enable-wallpaper": "false", "enable-theming": "false",
        "enable-font-smoothing": "false",
        "enable-full-window-drag": "false",
        "enable-desktop-composition": "false",
        "enable-menu-animations": "false",
        "resize-method": "display-update",
        "force-lossless": "false",
        "disable-bitmap-caching": "false",
        "disable-offscreen-caching": "false",
        "disable-glyph-caching": "false",
        "disable-gfx": "true",
        "disable-audio": "true",
        "enable-audio-input": "false",
        "enable-printing": "false",
        "enable-drive": "false",
        "enable-touch": "false",
    },
    "efficient": {
        "color-depth": "16",
        "enable-wallpaper": "false", "enable-theming": "false",
        "enable-font-smoothing": "false",
        "enable-full-window-drag": "false",
        "enable-desktop-composition": "false",
        "enable-menu-animations": "false",
        "resize-method": "display-update",
        "force-lossless": "false",
        "disable-bitmap-caching": "false",
        "disable-offscreen-caching": "false",
    },
    "balanced": {
        "color-depth": "24",
        "enable-wallpaper": "false", "enable-theming": "false",
        "enable-font-smoothing": "true",
        "enable-full-window-drag": "false",
        "enable-desktop-composition": "false",
        "enable-menu-animations": "false",
        "resize-method": "display-update",
        "force-lossless": "false",
        "disable-bitmap-caching": "false",
        "disable-offscreen-caching": "false",
    },
    "quality": {
        "color-depth": "24",  # guacd maximum; 32 is not accepted
        "enable-wallpaper": "true", "enable-theming": "true",
        "enable-font-smoothing": "true",
        "enable-full-window-drag": "true",
        "enable-desktop-composition": "true",
        "enable-menu-animations": "true",
        "resize-method": "display-update",
        "force-lossless": "true",
        "disable-bitmap-caching": "false",
        "disable-offscreen-caching": "false",
    },
}

def rdp_quality_params(quality):
    """Exact guacd parameter dict for a preset (efficient default)."""
    return dict(RDP_QUALITY_PARAMS.get(quality) or
                RDP_QUALITY_PARAMS["efficient"])

def build_connection_params(conn, eff, credential, session_id,
                            width=1280, height=720,
                            recording_exclude_mouse=True,
                            recording_enabled=True):
    """Server-side guacd connection parameters for one session.

    `conn` is a connections row dict, `eff` from effective_connection(),
    `credential` a decrypted dict {kind, username, secret, passphrase}
    or None. Recording follows recording_enabled_for_user(): on for
    all non-Super-Admins (no opt-out), off for Super Admins unless
    they opted in; when off, no recording-* parameters are sent.
    Only parameters guacd asks for in its `args` instruction are sent;
    the handshake maps this dict onto that list, empty when unset."""
    conn = dict(conn)
    options = _json_obj(conn.get("options_json"))
    policy = eff["policy"]
    credential = credential or {}
    username = conn.get("username") or credential.get("username", "")
    secret = credential.get("secret", "")
    params = {
        "hostname": conn["hostname"], "port": str(conn["port"]),
        "username": username,
        "disable-copy": _bool_param(not policy["clipboard_copy"]),
        "disable-paste": _bool_param(not policy["clipboard_paste"]),
        "read-only": _bool_param(policy["read_only"]),
    }
    if recording_enabled:
        params.update({
            "recording-path": GUACD_RECORDING_PATH,
            "recording-name": session_id,
            "create-recording-path": "true",
            "recording-include-keys": "true",
            "recording-exclude-output": "false",
            # Mo, 1.0.2: mouse movement excluded from new recordings
            # by default (Settings toggle); playback shows no cursor
            # motion.
            "recording-exclude-mouse":
            _bool_param(recording_exclude_mouse),
        })
    protocol = conn["protocol"]
    if protocol == "rdp":
        params.update({
            "password": secret if credential.get("kind") != "ssh_key" else "",
            "domain": conn.get("domain", ""),
            "security": options.get("security") or "nla",
            "ignore-cert": _bool_param(options.get("ignore_cert", False)),
            "width": str(int(width)), "height": str(int(height)),
            "dpi": "96",
            "disable-audio": _bool_param(options.get("disable_audio", True)),
            "enable-drive": "false",  # Stage 1: drive redirection off
            "create-drive-path": "false",
            "enable-printing": "false",
        })
        quality = (eff.get("rdp_quality") or options.get("rdp_quality")
                   or "efficient")
        params.update(rdp_quality_params(quality))
    elif protocol == "ssh":
        params.update({
            "font-name": options.get("font_name") or "monospace",
            "font-size": str(options.get("font_size") or 12),
            "color-scheme": options.get("color_scheme") or "",
            "host-key": options.get("host_key") or "",
        })
        if credential.get("kind") == "ssh_key":
            params["private-key"] = secret
            params["passphrase"] = credential.get("passphrase", "")
            params["password"] = ""
        else:
            params["password"] = secret
            params["private-key"] = ""
            params["passphrase"] = ""
    elif protocol == "vnc":
        params.update({
            "password": secret if credential.get("kind") != "ssh_key" else "",
        })
    elif protocol == "telnet":
        params.update({
            "password": secret if credential.get("kind") != "ssh_key" else "",
            "font-name": options.get("font_name") or "monospace",
            "font-size": str(options.get("font_size") or 12),
            "color-scheme": options.get("color_scheme") or "",
        })
    return params

def guacd_handshake(sock, protocol, params, width=1280, height=720,
                    timezone_name="UTC", timeout=15):
    """Run the guacd handshake on a connected TCP socket.

    select -> args -> size/audio/video/image/timezone -> connect ->
    ready. Returns (ready_id, parser, queued_instructions) where queued
    instructions arrived in the same packet(s) after `ready` and must
    be forwarded to the browser first. Raises GuacError on failure;
    the params (incl. any password) only ever go to guacd."""
    sock.settimeout(timeout)
    decoder = getincrementaldecoder("utf-8")("replace")
    parser = GuacParser()
    queued = []

    def send(text):
        sock.sendall(text.encode("utf-8"))

    def read_until(opcodes):
        while True:
            for opcode, args, raw in queued:
                if opcode in opcodes:
                    queued.remove((opcode, args, raw))
                    return opcode, args
                if opcode == "error":
                    code = int(args[1]) if len(args) > 1 and \
                        str(args[1]).isdigit() else 515
                    raise GuacError(args[0] if args else "guacd error",
                                    code)
                # nop and anything else pre-ready: drop
            queued.clear()
            try:
                data = sock.recv(65536)
            except OSError as exc:
                raise GuacError(f"gateway connection failed: {exc}", 519)
            if not data:
                raise GuacError("gateway closed the connection during "
                                "handshake", 519)
            queued.extend(parser.feed(decoder.decode(data)))

    try:
        send(guac_instruction("select", protocol))
        _, args = read_until({"args"})
        # Newer guacd lists a protocol version first (VERSION_1_5_0);
        # it must be echoed as the first connect value.
        version = ""
        if args and str(args[0]).startswith("VERSION_"):
            version, args = args[0], args[1:]
        disable_audio = params.get("disable-audio") == "true"
        send(guac_instruction("size", int(width), int(height), 96))
        send(guac_instruction("audio", *([] if disable_audio
                                         else ["audio/L16"])))
        send(guac_instruction("video"))  # no video streams in Stage 1
        send(guac_instruction("image", "image/png", "image/jpeg"))
        send(guac_instruction("timezone", timezone_name or "UTC"))
        values = ([version] if version else []) + \
            [str(params.get(name, "")) for name in args]
        send(guac_instruction("connect", *values))
        _, ready_args = read_until({"ready"})
    except GuacError:
        raise
    except OSError as exc:
        raise GuacError(f"gateway connection failed: {exc}", 519)
    ready_id = ready_args[0] if ready_args else ""
    leftover = list(queued)
    queued.clear()
    sock.settimeout(None)
    return ready_id, parser, leftover

# ------------------------------------------------------------ WebSocket RFC6455
def ws_accept_key(key):
    digest = hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    return base64.b64encode(digest).decode()

def ws_encode_frame(payload, opcode=1):
    """Server->client frame (never masked). Default text: Guacamole
    instructions are text, matching Guacamole.WebSocketTunnel."""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header += struct.pack(">H", n)
    else:
        header.append(127)
        header += struct.pack(">Q", n)
    return bytes(header) + payload

class WSFrameDecoder:
    """Incremental RFC6455 decoder for masked client frames, with
    minimal fragmentation reassembly. Control frames pass through."""
    def __init__(self):
        self.buf = bytearray()
        self.fragments = bytearray()
        self.fragment_opcode = None

    def feed(self, data):
        """Return [(opcode, payload)] complete messages/control frames."""
        self.buf += data
        out = []
        while True:
            if len(self.buf) < 2:
                break
            b0, b1 = self.buf[0], self.buf[1]
            fin, opcode = bool(b0 & 0x80), b0 & 0x0F
            masked, length = bool(b1 & 0x80), b1 & 0x7F
            offset = 2
            if length == 126:
                if len(self.buf) < offset + 2:
                    break
                length = struct.unpack(">H", self.buf[offset:offset + 2])[0]
                offset += 2
            elif length == 127:
                if len(self.buf) < offset + 8:
                    break
                length = struct.unpack(">Q", self.buf[offset:offset + 8])[0]
                offset += 8
            if length > 4 * 1024 * 1024:
                raise GuacError("WebSocket frame too large", 768)
            mask = b""
            if masked:
                if len(self.buf) < offset + 4:
                    break
                mask = bytes(self.buf[offset:offset + 4])
                offset += 4
            if len(self.buf) < offset + length:
                break
            payload = bytes(self.buf[offset:offset + length])
            del self.buf[:offset + length]
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0:  # continuation
                self.fragments += payload
                if fin:
                    out.append((self.fragment_opcode or 1,
                                bytes(self.fragments)))
                    self.fragments = bytearray()
                    self.fragment_opcode = None
            elif opcode in (1, 2) and not fin:
                self.fragment_opcode = opcode
                self.fragments = bytearray(payload)
            else:
                out.append((opcode, payload))
        return out

# Active tunnel registry for force-end + honest active counts.
_active_tunnels = {}
_active_lock = threading.Lock()

def tunnel_pipe(client_sock, guacd_sock, guac_parser, queued,
                deadline_epoch=None, on_key=None, on_output=None):
    """Bidirectional pipe: WebSocket frames <-> guacd TCP instructions.

    Internal (empty-opcode) client instructions such as the JS client's
    ping are echoed back to the browser and never sent to guacd.
    Returns (reason, guac_status_code, client_closed)."""
    decoder = WSFrameDecoder()
    client_parser = GuacParser()
    guac_decoder = getincrementaldecoder("utf-8")("replace")
    reason, code, client_closed = "session ended", 0, False

    def to_browser(text):
        client_sock.sendall(ws_encode_frame(text, opcode=1))

    try:
        if queued:
            if on_output:
                for _op, _args, _raw in queued:
                    try:
                        on_output(_op, len(_raw))
                    except Exception:
                        pass
            to_browser("".join(raw for _, _, raw in queued))
        while True:
            if deadline_epoch and time.time() >= deadline_epoch:
                reason = "session time limit reached"
                code = 522  # SESSION_TIMEOUT
                try:
                    to_browser(guac_instruction("error", reason, code))
                except OSError:
                    pass
                break
            # SSLSocket may hold decrypted bytes select() cannot see.
            tls_pending = False
            try:
                tls_pending = bool(getattr(client_sock, "pending",
                                           lambda: 0)())
            except Exception:
                tls_pending = False
            wait = 5.0
            if deadline_epoch:
                wait = max(0.1, min(wait, deadline_epoch - time.time()))
            readable, _, _ = select.select(
                [guacd_sock] if tls_pending else [client_sock, guacd_sock],
                [], [], 0 if tls_pending else wait)
            if tls_pending:
                readable = list(readable) + [client_sock]
            if guacd_sock in readable:
                data = guacd_sock.recv(65536)
                if not data:
                    reason = "gateway closed the session"
                    break
                instructions = guac_parser.feed(guac_decoder.decode(data))
                if on_output:
                    for _op, _args, _raw in instructions:
                        try:
                            on_output(_op, len(_raw))
                        except Exception:
                            pass
                if instructions:
                    to_browser("".join(raw for _, _, raw in instructions))
                for opcode, args, _raw in instructions:
                    if opcode == "error":
                        reason = args[0] if args else "gateway error"
                        code = int(args[1]) if len(args) > 1 and \
                            str(args[1]).isdigit() else 515
                        return reason, code, client_closed
                    if opcode == "disconnect":
                        return "remote host disconnected", 0, client_closed
            if client_sock in readable:
                data = client_sock.recv(65536)
                if not data:
                    reason, client_closed = "browser closed the connection", True
                    break
                for opcode, payload in decoder.feed(data):
                    if opcode == 8:  # close
                        client_closed = True
                        return "browser closed the session", 0, True
                    if opcode == 9:  # WS ping -> pong
                        client_sock.sendall(ws_encode_frame(payload, opcode=10))
                        continue
                    if opcode not in (1, 2):
                        continue
                    text = payload.decode("utf-8", "replace")
                    for i_opcode, _args, raw in client_parser.feed(text):
                        if on_key and i_opcode == "key" and len(_args) >= 2:
                            try:
                                on_key(_args[0], _args[1] == "1")
                            except Exception:
                                pass
                        if i_opcode == "":
                            # Internal data (client ping): echo so the
                            # client's 15s receive timeout stays fed.
                            to_browser(raw)
                        elif i_opcode == "mosgate-ping":
                            # App RTT ping (1.3.0): echo as pong with
                            # the client's timestamp; never to guacd.
                            # (Internal-opcode pings are filtered by
                            # guacamole-common-js before oninstruction,
                            # so a custom opcode is required.)
                            to_browser(guac_instruction(
                                "mosgate-pong",
                                _args[0] if _args else ""))
                        elif i_opcode == "disconnect":
                            guacd_sock.sendall(raw.encode("utf-8"))
                            # Not a WS close frame: handler still owes
                            # the browser a close frame (reason "0").
                            return "browser disconnected", 0, False
                        else:
                            guacd_sock.sendall(raw.encode("utf-8"))
    except GuacError as exc:
        reason, code = exc.message, exc.code
    except OSError as exc:
        reason, code = f"connection lost: {exc}", 515
    return reason, code, client_closed

# --------------------------------------------------------------- validation
_OPTION_KEYS = {"security", "ignore_cert", "font_size", "font_name",
                "color_scheme", "host_key", "mac", "critical",
                "disable_audio", "enable_wallpaper", "policy",
                "rdp_quality", "adaptive_quality"}

def validate_options(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ApiError(400, "options must be an object")
    unknown = set(value) - _OPTION_KEYS
    if unknown:
        raise ApiError(400, f"unknown connection option(s): "
                            f"{', '.join(sorted(unknown))}")
    out = {}
    value = {k: v for k, v in value.items() if v is not None}
    if "security" in value:
        security = _str(value["security"], "security", 16).lower()
        if security not in ("nla", "any", "tls", "rdp"):
            raise ApiError(400, "security must be nla, any, tls or rdp")
        out["security"] = security
    for key in ("ignore_cert", "critical", "disable_audio",
                "enable_wallpaper", "adaptive_quality"):
        if key in value:
            out[key] = _bool(value[key], key)
    if "font_size" in value:
        out["font_size"] = _int_range(value["font_size"], 6, 32, "font_size")
    if "font_name" in value:
        out["font_name"] = _str(value["font_name"], "font_name", 64)
    if "color_scheme" in value:
        out["color_scheme"] = _str(value["color_scheme"], "color_scheme", 128)
    if "host_key" in value:
        host_key = _str(value["host_key"], "host_key", 8192)
        if host_key and not re.fullmatch(r"[A-Za-z0-9+/= \r\n]+", host_key):
            raise ApiError(400, "host_key must be the base64 SSH host key")
        out["host_key"] = re.sub(r"\s", "", host_key)
    if "mac" in value:
        mac = _str(value["mac"], "mac", 32)
        if mac and not valid_mac(mac):
            raise ApiError(400, "mac must look like aa:bb:cc:dd:ee:ff")
        out["mac"] = mac.lower()
    if "rdp_quality" in value:
        quality = _str(value["rdp_quality"], "rdp_quality", 16).lower()
        if quality not in RDP_QUALITY_PRESETS:
            raise ApiError(400, "rdp_quality must be turbo, efficient, "
                                "balanced or quality")
        out["rdp_quality"] = quality
    if "policy" in value:
        out["policy"] = validate_policy(value["policy"])
    return out

def _optional_id(c, table, value, label):
    if value is None or value == "":
        return None
    ident = _int_range(value, 1, 10 ** 9, label)
    if not c.execute(f"SELECT 1 FROM {table} WHERE id=?",
                     (ident,)).fetchone():
        raise ApiError(400, f"{label} does not exist")
    return ident

def parse_pagination(params, default=50, maximum=500):
    try:
        page = max(1, int(params.get("page") or 1))
    except (TypeError, ValueError):
        page = 1
    try:
        per = int(params.get("per") or params.get("per_page") or
                  params.get("limit") or default)
    except (TypeError, ValueError):
        per = default
    return page, max(1, min(maximum, per))

def _like(value):
    return "%" + str(value).replace("\\", "\\\\").replace("%", "\\%") \
        .replace("_", "\\_") + "%"

# Login rate limiting: 5 failures -> 5 minute lock per username+IP.
_login_fails = {}
_login_lock = threading.Lock()
def login_locked(username, ip):
    with _login_lock:
        entry = _login_fails.get((username.lower(), ip))
        return bool(entry and entry["locked_until"] > now_ts())

def record_login_failure(username, ip):
    with _login_lock:
        key = (username.lower(), ip)
        entry = _login_fails.setdefault(key, {"count": 0, "locked_until": 0})
        entry["count"] += 1
        if entry["count"] >= 5:
            entry["locked_until"] = now_ts() + 300
            entry["count"] = 0

def clear_login_failures(username, ip):
    with _login_lock:
        _login_fails.pop((username.lower(), ip), None)


# --------------------------------------- performance (1.3.0)
ADAPTIVE_SCALES = (1.0, 0.85, 0.7, 0.55)

def adaptive_next_scale(current, rtt_ms, fps, input_ms,
                        bad_streak=0, good_streak=0):
    """Resolution-scale adaptation with hysteresis.

    Returns (scale, bad_streak, good_streak, changed). Laggy =
    RTT>180ms or input-to-paint>250ms or FPS<8 while frames flow;
    headroom = RTT<80 and input<120. Two consecutive laggy
    evaluations step down, four good ones step up — no flapping.
    Preset params are fixed at guacd connect, so only the remote
    resolution scale adapts live; that is labelled in the UI."""
    try:
        idx = ADAPTIVE_SCALES.index(round(float(current), 2))
    except (ValueError, TypeError):
        idx = 0
    laggy = (rtt_ms is not None and rtt_ms > 180) or \
        (input_ms is not None and input_ms > 250) or \
        (fps is not None and 0 < fps < 8)
    good = (rtt_ms is None or rtt_ms < 80) and \
        (input_ms is None or input_ms < 120)
    if laggy:
        bad_streak, good_streak = bad_streak + 1, 0
    elif good:
        good_streak, bad_streak = good_streak + 1, 0
    else:
        bad_streak = good_streak = 0
    changed = False
    if bad_streak >= 2 and idx < len(ADAPTIVE_SCALES) - 1:
        idx += 1; bad_streak = 0; changed = True
    elif good_streak >= 4 and idx > 0:
        idx -= 1; good_streak = 0; changed = True
    return ADAPTIVE_SCALES[idx], bad_streak, good_streak, changed

def _perf_number(value, lo, hi):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return round(max(lo, min(hi, v)), 1) if v == v else None

def sanitise_perf(body):
    """Browser-measured session performance summary, clamped.
    Only numbers/known labels survive — never free text/secrets."""
    body = body if isinstance(body, dict) else {}
    out = {}
    for key, hi in (("avg_latency_ms", 60000), ("p95_latency_ms", 60000),
                    ("avg_rtt_ms", 60000), ("p95_rtt_ms", 60000),
                    ("avg_fps", 240), ("peak_fps", 240),
                    ("bytes_in", 10 ** 12), ("bytes_out", 10 ** 12),
                    ("duration_s", 86400), ("frames", 10 ** 9),
                    ("width", 7680), ("height", 4320)):
        v = _perf_number(body.get(key), 0, hi)
        if v is not None:
            out[key] = int(v) if key in ("bytes_in", "bytes_out",
                                         "frames", "width",
                                         "height") else v
    if body.get("preset") in RDP_QUALITY_PRESETS:
        out["preset"] = body["preset"]
    scale = _perf_number(body.get("adaptive_scale"), 0.4, 1.0)
    if scale is not None:
        out["adaptive_scale"] = scale
    out["adaptive"] = bool(body.get("adaptive"))
    events = body.get("adaptive_events")
    if isinstance(events, list):
        clean = []
        for e in events[-20:]:
            if isinstance(e, dict):
                sc = _perf_number(e.get("scale"), 0.4, 1.0)
                if sc is not None:
                    clean.append({"scale": sc,
                                  "rtt_ms": _perf_number(
                                      e.get("rtt_ms"), 0, 60000)})
        if clean:
            out["adaptive_events"] = clean
    out["measured"] = "browser"
    return out

# ---------------------------------------------------- reports (1.1.0)
# MosVM-style enterprise reports: one scoped dataset drives the HTML
# preview (inline SVG charts) and the PDF (same series, same colours,
# vector-drawn charts, cover + KPI strip + contents, wrapping tables
# with repeating headers, headers/footers/page numbers, landscape
# when a table is wide). No third-party PDF library: a small built-in
# writer (Helvetica family) keeps the image lean and tests bare-metal.
REPORT_SECTIONS = ("sessions_protocol", "sessions_user", "sessions_host",
                   "sessions_time", "recordings", "health",
                   "audit_actions", "audit_severity", "logins",
                   "top_hosts", "top_users", "folders", "performance",
                   "sessions_table",
                   "audit_table")
REPORT_COLOURS = ["#0f766e", "#2563eb", "#9333ea", "#d97706", "#dc2626",
                  "#0891b2", "#65a30d", "#db2777", "#4f46e5", "#0d9488"]

def _report_config(body):
    body = body or {}
    cfg = {}
    cfg["title"] = _str(body.get("title") or "MosGate Report", "title", 120)
    cfg["subtitle"] = _str(body.get("subtitle"), "subtitle", 200)
    try:
        cfg["days"] = max(1, min(365, int(body.get("days") or 30)))
    except (TypeError, ValueError):
        cfg["days"] = 30
    cfg["date_from"] = _str(body.get("date_from"), "date_from", 10)
    cfg["date_to"] = _str(body.get("date_to"), "date_to", 10)
    for key in ("date_from", "date_to"):
        if cfg[key] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", cfg[key]):
            raise ApiError(400, f"{key} must be YYYY-MM-DD")
    sections = body.get("sections")
    if sections is None:
        sections = list(REPORT_SECTIONS)
    if isinstance(sections, dict):
        sections = [k for k, v in sections.items() if v]
    if not isinstance(sections, list) or \
            any(x not in REPORT_SECTIONS for x in sections):
        raise ApiError(400, "sections must be drawn from "
                       + ", ".join(REPORT_SECTIONS))
    cfg["sections"] = sections
    chart = str(body.get("chart_type") or "bar").lower()
    cfg["chart_type"] = chart if chart in ("bar", "pie", "line") else "bar"
    theme = str(body.get("theme") or "teal").lower()
    cfg["theme"] = theme if theme in ("teal", "blue", "violet",
                                      "graphite") else "teal"
    cfg["page_size"] = "a4" if str(body.get("page_size") or "a4").lower() \
        == "a4" else "letter"
    orient = str(body.get("orientation") or "auto").lower()
    cfg["orientation"] = orient if orient in ("auto", "portrait",
                                              "landscape") else "auto"
    cfg["logo_text"] = _str(body.get("logo_text") or "MosGate",
                            "logo_text", 40)
    filters = body.get("filters") or {}
    if not isinstance(filters, dict):
        raise ApiError(400, "filters must be an object")
    cfg["filters"] = {k: _str(filters[k], k, 200) for k in
                      ("username", "host", "protocol", "severity")
                      if filters.get(k) not in (None, "")}
    if filters.get("folder_id") not in (None, ""):
        cfg["filters"]["folder_id"] = _int_range(filters["folder_id"], 1,
                                                 10 ** 9, "folder_id")
    return cfg

def report_data(c, user, cfg):
    """RBAC-scoped dataset: non-Super-Admins never see recordings or
    sessions/hosts outside their assignments."""
    super_admin = is_super_admin(user)
    vis = visible_connections(c, user,
                              c.execute("SELECT * FROM connections").fetchall())
    vis_ids = {r["id"] for r in vis}
    vis_names = {r["name"] for r in vis}
    if cfg["date_from"]:
        since = int(datetime.strptime(cfg["date_from"], "%Y-%m-%d")
                    .replace(tzinfo=timezone.utc).timestamp())
    else:
        since = now_ts() - cfg["days"] * 86400
    until = now_ts() + 86400
    if cfg["date_to"]:
        until = int(datetime.strptime(cfg["date_to"], "%Y-%m-%d")
                    .replace(tzinfo=timezone.utc).timestamp()) + 86400
    sessions = [dict(r) for r in c.execute(
        "SELECT * FROM sessions WHERE created_epoch>=? AND "
        "created_epoch<? ORDER BY created_epoch DESC LIMIT 5000",
        (since, until))]
    if not super_admin:
        sessions = [x for x in sessions
                    if x["connection_id"] in vis_ids]
    f = cfg["filters"]
    if f.get("username"):
        sessions = [x for x in sessions
                    if f["username"].lower() in x["username"].lower()]
    if f.get("host"):
        sessions = [x for x in sessions
                    if f["host"].lower() in (x["hostname"] or "").lower()
                    or f["host"].lower() in
                    (x["connection_name"] or "").lower()]
    if f.get("protocol"):
        sessions = [x for x in sessions
                    if x["protocol"] == f["protocol"].lower()]
    if f.get("folder_id"):
        folder_conn_ids = {r["id"] for r in vis
                           if r["folder_id"] == f["folder_id"]}
        sessions = [x for x in sessions
                    if x["connection_id"] in folder_conn_ids]
    audit_rows = [dict(r) for r in c.execute(
        "SELECT * FROM audit WHERE ts>=? ORDER BY id DESC LIMIT 5000",
        (datetime.fromtimestamp(since, timezone.utc)
         .strftime("%Y-%m-%d"),))]
    audit_rows = [r for r in audit_rows if audit_visible_to(c, user, r)]
    if f.get("username"):
        audit_rows = [r for r in audit_rows
                      if f["username"].lower() in r["username"].lower()]
    if f.get("host"):
        audit_rows = [r for r in audit_rows
                      if f["host"].lower() in (r["host"] or "").lower()]
    if f.get("protocol"):
        audit_rows = [r for r in audit_rows
                      if r["protocol"] == f["protocol"].lower()]
    if f.get("severity"):
        audit_rows = [r for r in audit_rows
                      if r["severity"] == f["severity"]]

    def counter(rows, key, limit=12):
        counts = {}
        for r in rows:
            k = str(r.get(key) or "—")
            counts[k] = counts.get(k, 0) + 1
        return [{"label": k, "value": v} for k, v in
                sorted(counts.items(), key=lambda x: -x[1])[:limit]]

    by_day = {}
    for x in sessions:
        day = (x.get("created_at") or "")[:10] or "—"
        by_day[day] = by_day.get(day, 0) + 1
    logins_ok = sum(1 for r in audit_rows if r["action"] == "auth.login")
    logins_fail = sum(1 for r in audit_rows
                      if r["action"] == "auth.login_failed")
    health = {}
    for r in vis:
        health[r["health_status"]] = health.get(r["health_status"], 0) + 1
    folder_names = {r["id"]: r["name"] for r in c.execute(
        "SELECT id,name FROM folders")}
    folder_counts = {}
    for r in vis:
        name = folder_names.get(r["folder_id"], "Unfiled")
        folder_counts[name] = folder_counts.get(name, 0) + 1
    rec_original = sum(int(x.get("recording_original_bytes") or 0)
                       for x in sessions)
    rec_stored = sum(int(x.get("recording_stored_bytes") or 0)
                     for x in sessions)
    kpis = [
        {"label": "Sessions", "value": len(sessions)},
        {"label": "Failed", "value": sum(1 for x in sessions
                                         if x["status"] == "failed")},
        {"label": "Hosts in scope", "value": len(vis)},
        {"label": "Hosts online", "value": health.get("online", 0)},
        {"label": "Logins", "value": logins_ok},
        {"label": "Failed logins", "value": logins_fail},
    ]
    if super_admin:
        kpis.append({"label": "Recording stored",
                     "value": f"{rec_stored / 1048576:.1f} MB"})
    perf_rows = []
    for x in sessions:
        perf = _json_obj(x.get("perf_json"))
        if perf:
            perf_rows.append((x, perf))
    def _avg(vals):
        vals = [v for v in vals if isinstance(v, (int, float))]
        return round(sum(vals) / len(vals), 1) if vals else 0
    perf_summary = {
        "sessions_measured": len(perf_rows),
        "avg_latency_ms": _avg([p.get("avg_latency_ms")
                                for _x, p in perf_rows]),
        "p95_latency_ms": _avg([p.get("p95_latency_ms")
                                for _x, p in perf_rows]),
        "avg_rtt_ms": _avg([p.get("avg_rtt_ms") for _x, p in perf_rows]),
        "avg_fps": _avg([p.get("avg_fps") for _x, p in perf_rows]),
        "bytes_in": sum(int(p.get("bytes_in") or 0)
                        for _x, p in perf_rows),
        "bytes_out": sum(int(p.get("bytes_out") or 0)
                         for _x, p in perf_rows)}
    if perf_rows:
        kpis.append({"label": "Avg input latency ms",
                     "value": perf_summary["avg_latency_ms"]})
        kpis.append({"label": "Avg FPS",
                     "value": perf_summary["avg_fps"]})
    series = {
        "sessions_protocol": counter(sessions, "protocol"),
        "sessions_user": counter(sessions, "username"),
        "sessions_host": counter(sessions, "connection_name"),
        "sessions_time": [{"label": k, "value": by_day[k]}
                          for k in sorted(by_day)],
        "recordings": ([{"label": "Original MB",
                         "value": round(rec_original / 1048576, 2)},
                        {"label": "Stored (gzip) MB",
                         "value": round(rec_stored / 1048576, 2)}]
                       if super_admin else []),
        "health": [{"label": k, "value": v} for k, v in
                   sorted(health.items())],
        "audit_actions": counter(audit_rows, "action"),
        "audit_severity": counter(audit_rows, "severity"),
        "logins": [{"label": "Successful", "value": logins_ok},
                   {"label": "Failed", "value": logins_fail}],
        "top_hosts": counter(sessions, "connection_name", 10),
        "top_users": counter(sessions, "username", 10),
        "folders": [{"label": k, "value": v} for k, v in
                    sorted(folder_counts.items(), key=lambda x: -x[1])],
        "performance": [
            {"label": "Avg latency ms",
             "value": perf_summary["avg_latency_ms"]},
            {"label": "p95 latency ms",
             "value": perf_summary["p95_latency_ms"]},
            {"label": "Avg RTT ms",
             "value": perf_summary["avg_rtt_ms"]},
            {"label": "Avg FPS", "value": perf_summary["avg_fps"]}],
    }
    return {"config": cfg, "generated_at": now_iso(),
            "generated_by": user["username"],
            "super_admin": super_admin, "kpis": kpis, "series": series,
            "sessions": sessions[:200], "audit": audit_rows[:200],
            "performance": perf_summary,
            "hosts": [dict(r) for r in vis],
            "recording": ({"original_bytes": rec_original,
                           "stored_bytes": rec_stored,
                           "saving_pct": round(100 * (1 - rec_stored /
                                                      rec_original), 1)
                           if rec_original else 0}
                          if super_admin else None)}

SECTION_TITLES = {
    "sessions_protocol": "Sessions by protocol",
    "sessions_user": "Sessions by user",
    "sessions_host": "Sessions by host",
    "sessions_time": "Sessions over time",
    "recordings": "Recording volume & compression",
    "health": "Host health",
    "audit_actions": "Audit actions",
    "audit_severity": "Audit severity",
    "logins": "Login success / failure",
    "top_hosts": "Top hosts", "top_users": "Top users",
    "folders": "Folder distribution",
    "performance": "Session performance (browser-measured)",
    "sessions_table": "Recent sessions", "audit_table": "Recent audit",
}

def chart_svg(series, chart_type="bar", width=560, height=240):
    """Colourful inline SVG for the preview; PDF draws the same
    series/colours as vectors."""
    import html as _html
    data = [(str(x["label"]), float(x["value"])) for x in series][:12]
    if not data or max(v for _, v in data) <= 0:
        return ('<div class="muted" style="padding:18px">No data in '
                'range.</div>')
    top = max(v for _, v in data)
    if chart_type == "pie" and len(data) > 1:
        total = sum(v for _, v in data) or 1
        cx, cy, r = 130, height // 2, min(95, height // 2 - 14)
        angle, paths, legend = -90.0, [], []
        for i, (label, value) in enumerate(data):
            sweep = 360.0 * value / total
            a1, a2 = math.radians(angle), math.radians(angle + sweep)
            large = 1 if sweep > 180 else 0
            paths.append(
                f'<path d="M{cx},{cy} L{cx + r * math.cos(a1):.1f},'
                f'{cy + r * math.sin(a1):.1f} '
                f'A{r},{r} 0 {large} 1 {cx + r * math.cos(a2):.1f},'
                f'{cy + r * math.sin(a2):.1f} Z" '
                f'fill="{REPORT_COLOURS[i % len(REPORT_COLOURS)]}"/>')
            legend.append(
                f'<div><span style="display:inline-block;width:10px;'
                f'height:10px;border-radius:2px;background:'
                f'{REPORT_COLOURS[i % len(REPORT_COLOURS)]}"></span> '
                f'{_html.escape(label)} — {value:g}</div>')
            angle += sweep
        return (f'<div style="display:flex;gap:16px;align-items:center">'
                f'<svg width="260" height="{height}" '
                f'viewBox="0 0 260 {height}">{"".join(paths)}</svg>'
                f'<div style="font-size:12px;line-height:1.7">'
                f'{"".join(legend)}</div></div>')
    if chart_type == "line" and len(data) > 1:
        pts = []
        for i, (_label, value) in enumerate(data):
            x = 34 + i * (width - 54) / (len(data) - 1)
            y = height - 34 - (value / top) * (height - 60)
            pts.append(f"{x:.1f},{y:.1f}")
        labels = "".join(
            f'<text x="{34 + i * (width - 54) / (len(data) - 1):.0f}" '
            f'y="{height - 12}" font-size="9" text-anchor="middle" '
            f'fill="currentColor">{_html.escape(label[:12])}</text>'
            for i, (label, _v) in enumerate(data))
        dots = "".join(
            f'<circle cx="{p.split(",")[0]}" cy="{p.split(",")[1]}" r="3" '
            f'fill="{REPORT_COLOURS[i % len(REPORT_COLOURS)]}"/>'
            for i, p in enumerate(pts))
        return (f'<svg width="100%" viewBox="0 0 {width} {height}" '
                f'role="img"><polyline fill="none" stroke="#0f766e" '
                f'stroke-width="2.5" points="{" ".join(pts)}"/>'
                f'{dots}{labels}</svg>')
    slot = min((width - 44) / len(data), 150)
    bars = []
    for i, (label, value) in enumerate(data):
        h = max(2.0, (value / top) * (height - 64))
        x = 34 + i * slot + 3
        y = height - 34 - h
        bars.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{min(slot - 6, 110):.1f}" '
            f'height="{h:.1f}" rx="3" '
            f'fill="{REPORT_COLOURS[i % len(REPORT_COLOURS)]}"/>'
            f'<text x="{x + (slot - 6) / 2:.0f}" y="{y - 4:.0f}" '
            f'font-size="10" text-anchor="middle" fill="currentColor">'
            f'{value:g}</text>'
            f'<text x="{x + (slot - 6) / 2:.0f}" y="{height - 16}" '
            f'font-size="9" text-anchor="middle" fill="currentColor">'
            f'{_html.escape(label[:14])}</text>')
    return (f'<svg width="100%" viewBox="0 0 {width} {height}" '
            f'role="img">{"".join(bars)}</svg>')

# --- minimal PDF writer (vector charts, wrapping tables) -------------
def _pdf_escape(text):
    return str(text or "").encode("latin-1", "replace") \
        .decode("latin-1").replace("\\", "\\\\") \
        .replace("(", "\\(").replace(")", "\\)")

def _hex_rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) / 255 for i in (0, 2, 4))

class _Pdf:
    def __init__(self, page_w, page_h):
        self.page_w, self.page_h = page_w, page_h
        self.pages = []
        self.ops = []
        self.y = page_h - 56

    def new_page(self):
        if self.ops:
            self.pages.append(self.ops)
        self.ops = []
        self.y = self.page_h - 56

    def finish(self):
        if self.ops:
            self.pages.append(self.ops)
            self.ops = []

    def text(self, x, y, value, size=10, bold=False, colour="#111827"):
        r, g, b = _hex_rgb(colour)
        font = "F2" if bold else "F1"
        self.ops.append(
            f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg "
            f"{x:.1f} {y:.1f} Td ({_pdf_escape(value)}) Tj ET")

    def rect(self, x, y, w, h, colour):
        r, g, b = _hex_rgb(colour)
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg "
                        f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")

    def line(self, x1, y1, x2, y2, colour="#d1d5db", width=0.7):
        r, g, b = _hex_rgb(colour)
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} RG {width} w "
                        f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    def wrap(self, value, width_pt, size=9):
        max_chars = max(8, int(width_pt / (size * 0.52)))
        words, lines, cur = str(value or "").split(), [], ""
        for word in words:
            while len(word) > max_chars:
                if cur:
                    lines.append(cur)
                    cur = ""
                lines.append(word[:max_chars])
                word = word[max_chars:]
            if len(cur) + len(word) + 1 > max_chars:
                lines.append(cur)
                cur = word
            else:
                cur = (cur + " " + word).strip()
        if cur or not lines:
            lines.append(cur)
        return lines

    def ensure(self, height):
        if self.y - height < 52:
            self.new_page()
            return True
        return False

    def build(self, title):
        self.finish()
        objects = []

        def add(body):
            objects.append(body if isinstance(body, bytes)
                           else body.encode("latin-1", "replace"))
            return len(objects)

        font1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                    "/Encoding /WinAnsiEncoding >>")
        font2 = add("<< /Type /Font /Subtype /Type1 /BaseFont "
                    "/Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        page_ids = []
        content_ids = []
        for ops in self.pages:
            stream = "\n".join(ops).encode("latin-1", "replace")
            content_ids.append(add(b"<< /Length " +
                                   str(len(stream)).encode() +
                                   b" >>\nstream\n" + stream +
                                   b"\nendstream"))
        pages_id = len(objects) + len(self.pages) + 1
        for cid in content_ids:
            page_ids.append(add(
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 {self.page_w} {self.page_h}] "
                f"/Contents {cid} 0 R /Resources << /Font "
                f"<< /F1 {font1} 0 R /F2 {font2} 0 R >> >> >>"))
        add("<< /Type /Pages /Kids [" +
            " ".join(f"{i} 0 R" for i in page_ids) +
            f"] /Count {len(page_ids)} >>")
        catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
        info = add(f"<< /Title ({_pdf_escape(title)}) "
                   f"/Producer (MosGate {VERSION}) >>")
        out = bytearray(b"%PDF-1.4\n")
        offsets = []
        for i, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n".encode()
        out += b"0000000000 65535 f \n"
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += (f"trailer\n<< /Size {len(objects) + 1} /Root "
                f"{catalog} 0 R /Info {info} 0 R >>\nstartxref\n"
                f"{xref}\n%%EOF\n").encode()
        return bytes(out)

_THEME_ACCENT = {"teal": "#0f766e", "blue": "#2563eb",
                 "violet": "#7c3aed", "graphite": "#374151"}

def report_pdf(data):
    cfg = data["config"]
    wide = any(s in cfg["sections"]
               for s in ("sessions_table", "audit_table"))
    landscape = cfg["orientation"] == "landscape" or \
        (cfg["orientation"] == "auto" and wide)
    if cfg["page_size"] == "letter":
        pw, ph = (792, 612) if landscape else (612, 792)
    else:
        pw, ph = (842, 595) if landscape else (595, 842)
    accent = _THEME_ACCENT.get(cfg["theme"], "#0f766e")
    pdf = _Pdf(pw, ph)
    margin = 42
    content_w = pw - margin * 2
    # Cover
    pdf.rect(0, ph - 150, pw, 150, accent)
    pdf.text(margin, ph - 84, cfg["logo_text"], 30, True, "#ffffff")
    pdf.text(margin, ph - 112, cfg["title"], 17, True, "#ffffff")
    if cfg["subtitle"]:
        pdf.text(margin, ph - 132, cfg["subtitle"][:90], 11,
                 False, "#ffffff")
    pdf.y = ph - 196
    pdf.text(margin, pdf.y, f"Generated {data['generated_at']} by "
             f"{data['generated_by']} · MosGate {VERSION}", 10)
    pdf.y -= 18
    pdf.text(margin, pdf.y, f"Range: last {cfg['days']} day(s)"
             + (f" · {cfg['date_from']} to {cfg['date_to']}"
                if cfg["date_from"] else "")
             + (" · Super Admin scope (recordings included)"
                if data["super_admin"] else
                " · RBAC-scoped (recordings excluded)"), 10)
    pdf.y -= 30
    # KPI strip
    kpis = data["kpis"][:7]
    kw = content_w / max(1, len(kpis))
    for i, kpi in enumerate(kpis):
        x = margin + i * kw
        pdf.rect(x + 2, pdf.y - 46, kw - 4, 52, "#eef6f5")
        pdf.text(x + 8, pdf.y - 8, str(kpi["value"])[:14], 15, True, accent)
        for j, line in enumerate(pdf.wrap(kpi["label"], kw - 12, 8)[:2]):
            pdf.text(x + 8, pdf.y - 24 - j * 10, line, 8)
    pdf.y -= 66
    # Contents
    pdf.text(margin, pdf.y, "Contents", 14, True, accent)
    pdf.y -= 20
    for section in cfg["sections"]:
        if section == "recordings" and not data["super_admin"]:
            continue
        pdf.ensure(16)
        pdf.text(margin + 6, pdf.y, "-  " + SECTION_TITLES[section], 9)
        pdf.y -= 13
    # Sections
    for section in cfg["sections"]:
        if section == "recordings" and not data["super_admin"]:
            continue
        pdf.new_page()
        pdf.text(margin, pdf.y, SECTION_TITLES[section], 16, True, accent)
        pdf.y -= 8
        pdf.line(margin, pdf.y, pw - margin, pdf.y, accent, 1.4)
        pdf.y -= 24
        if section in ("sessions_table", "audit_table"):
            if section == "sessions_table":
                headers = ["When", "User", "Host", "Protocol", "Status"]
                rows = [[x.get("created_at", ""), x.get("username", ""),
                         x.get("connection_name", ""), x.get("protocol", ""),
                         x.get("status", "")]
                        for x in data["sessions"][:60]]
            else:
                headers = ["When", "User", "Action", "Object", "Detail"]
                rows = [[x.get("ts", ""), x.get("username", ""),
                         x.get("action", ""), x.get("obj", ""),
                         x.get("detail", "")]
                        for x in data["audit"][:60]]
            _pdf_table(pdf, margin, content_w, headers, rows, accent)
            continue
        series = [(str(x["label"]), float(x["value"]))
                  for x in data["series"].get(section, [])][:12]
        if not series or max(v for _, v in series) <= 0:
            pdf.text(margin, pdf.y, "No data in range.", 11)
            continue
        _pdf_chart(pdf, margin, content_w, series, cfg["chart_type"],
                   accent)
        pdf.y -= 18
        _pdf_table(pdf, margin, content_w, ["Item", "Value"],
                   [[label, f"{value:g}"] for label, value in series],
                   accent)
    # Headers/footers/page numbers on every page
    total = len(pdf.pages) + (1 if pdf.ops else 0)
    pdf.finish()
    for idx, ops in enumerate(pdf.pages, 1):
        saved, pdf.ops = pdf.ops, ops
        if idx > 1:  # cover has its own banner
            pdf.text(margin, ph - 28,
                     f"{cfg['logo_text']} - {cfg['title']}",
                     8, False, "#6b7280")
        pdf.text(margin, 30, f"MosGate {VERSION} - "
                 f"{data['generated_at']}", 8, False, "#6b7280")
        pdf.text(pw - margin - 70, 30, f"Page {idx} of {total}", 8,
                 False, "#6b7280")
        pdf.ops = saved
    return pdf.build(cfg["title"])

def _pdf_chart(pdf, margin, content_w, series, chart_type, accent):
    top = max(v for _, v in series) or 1
    chart_h = 190
    pdf.ensure(chart_h + 40)
    base = pdf.y - chart_h
    if chart_type == "pie" and len(series) > 1:
        total = sum(v for _, v in series) or 1
        cx, cy, r = margin + 120, base + chart_h / 2, 82
        angle = -90.0
        for i, (label, value) in enumerate(series):
            sweep = 360.0 * value / total
            steps = max(2, int(sweep / 6))
            pts = [f"{cx:.1f} {cy:.1f} m"]
            for step in range(steps + 1):
                a = math.radians(angle + sweep * step / steps)
                pts.append(f"{cx + r * math.cos(a):.1f} "
                           f"{cy + r * math.sin(a):.1f} l")
            rr, gg, bb = _hex_rgb(REPORT_COLOURS[i % len(REPORT_COLOURS)])
            pdf.ops.append(f"{rr:.3f} {gg:.3f} {bb:.3f} rg "
                           + " ".join(pts) + " h f")
            ly = pdf.y - 14 - i * 16
            pdf.rect(margin + 230, ly - 2, 10, 10,
                     REPORT_COLOURS[i % len(REPORT_COLOURS)])
            pdf.text(margin + 246, ly,
                     f"{label[:42]} — {value:g}", 9)
            angle += sweep
        pdf.y = base - 6
        return
    if chart_type == "line" and len(series) > 1:
        pts = []
        for i, (_label, value) in enumerate(series):
            x = margin + 20 + i * (content_w - 40) / (len(series) - 1)
            y = base + 24 + (value / top) * (chart_h - 48)
            pts.append((x, y))
        rr, gg, bb = _hex_rgb(accent)
        pdf.ops.append(f"{rr:.3f} {gg:.3f} {bb:.3f} RG 2.2 w "
                       + " ".join(f"{x:.1f} {y:.1f} "
                                  f"{'m' if i == 0 else 'l'}"
                                  for i, (x, y) in enumerate(pts)) + " S")
        for i, ((x, y), (label, value)) in enumerate(zip(pts, series)):
            pdf.rect(x - 3, y - 3, 6, 6,
                     REPORT_COLOURS[i % len(REPORT_COLOURS)])
            pdf.text(x - 14, base + 8, label[:12], 7)
            pdf.text(x - 8, y + 8, f"{value:g}", 8, True)
        pdf.y = base - 6
        return
    slot = min(content_w / len(series), 150)
    for i, (label, value) in enumerate(series):
        h = max(3.0, (value / top) * (chart_h - 52))
        x = margin + i * slot + 4
        pdf.rect(x, base + 26, min(slot - 8, 110), h,
                 REPORT_COLOURS[i % len(REPORT_COLOURS)])
        pdf.text(x, base + 30 + h, f"{value:g}", 9, True)
        for j, line in enumerate(pdf.wrap(label, slot - 4, 7)[:2]):
            pdf.text(x, base + 16 - j * 9, line, 7)
    pdf.y = base - 6

def _pdf_table(pdf, margin, content_w, headers, rows, accent):
    n = len(headers)
    weights = [1.6, 1.0, 1.4, 1.0, 2.2][:n] if n > 2 else [3.0, 1.0]
    total_w = sum(weights)
    widths = [content_w * w / total_w for w in weights]

    def header():
        pdf.rect(margin, pdf.y - 16, content_w, 20, accent)
        x = margin
        for head, w in zip(headers, widths):
            pdf.text(x + 5, pdf.y - 10, head, 9, True, "#ffffff")
            x += w
        pdf.y -= 22

    header()
    if not rows:
        pdf.text(margin + 5, pdf.y - 8, "No rows in range.", 9)
        pdf.y -= 22
        return
    for row in rows:
        wrapped = [pdf.wrap(cell, w - 10, 9) for cell, w in
                   zip(row, widths)]
        height = max(len(x) for x in wrapped) * 11 + 7
        if pdf.y - height < 52:
            pdf.new_page()
            header()  # repeating header on every page
        x = margin
        for lines, w in zip(wrapped, widths):
            for j, line in enumerate(lines):
                pdf.text(x + 5, pdf.y - 10 - j * 11, line, 9)
            x += w
        pdf.line(margin, pdf.y - height + 4, margin + content_w,
                 pdf.y - height + 4)
        pdf.y -= height


# ---------------------------------------------------------- import (1.1.2)
# mRemoteNG XML / CSV (incl. MosGate's own Export CSV) / .rdp.
# Preview is stateless: confirm re-sends the content and re-parses,
# so uploaded files and any CSV passwords are never stored or
# logged. mRemoteNG passwords are encrypted with its master
# password and are NOT imported (no decryption is claimed).
IMPORT_MAX_BYTES = 2_000_000
IMPORT_MAX_ITEMS = 1000
IMPORT_CSV_TEMPLATE = (
    "name,protocol,hostname,port,username,domain,folder,tags,notes,"
    "password\n"
    "Example SSH,ssh,192.0.2.10,22,admin,,Servers/Linux,\"prod,ssh\","
    "Example host (delete me),\n"
    "Example RDP,rdp,192.0.2.20,3389,administrator,EXAMPLE,"
    "Servers/Windows,prod,,\n")
_IMPORT_PROTOCOLS = {"rdp": "rdp", "ssh": "ssh", "ssh2": "ssh",
                     "vnc": "vnc", "telnet": "telnet"}

def _import_clean(value, limit=200):
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or "")).strip()
    return text[:limit]

def _import_item(name, protocol_raw, hostname, port, username="",
                 domain="", folder_path=(), tags="", notes="",
                 password="", source=""):
    protocol_raw = _import_clean(protocol_raw, 32)
    protocol = _IMPORT_PROTOCOLS.get(protocol_raw.lower())
    name = _import_clean(name, 120) or _import_clean(hostname, 120)
    hostname = _import_clean(hostname, 253)
    item = {"name": name, "protocol": protocol or protocol_raw.lower(),
            "hostname": hostname, "port": None,
            "username": _import_clean(username), "domain":
            _import_clean(domain),
            "folder_path": [_import_clean(x, 120) for x in folder_path
                            if _import_clean(x, 120)][:10],
            "tags": [], "notes": _import_clean(notes, 2000),
            "password": password or "", "source": source,
            "status": "new", "reason": ""}
    try:
        item["tags"] = normalise_tags(tags)
    except ApiError:
        item["tags"] = []
    if protocol is None:
        item["status"] = "unsupported"
        item["reason"] = (f"protocol {protocol_raw or '(none)'} is "
                          "not supported (RDP/SSH/VNC only)")
        return item
    if not name:
        item["status"] = "invalid"
        item["reason"] = "missing name and hostname"
        return item
    if not valid_hostname(hostname):
        item["status"] = "invalid"
        item["reason"] = "hostname must be a host name or IP address"
        return item
    try:
        item["port"] = int(port) if str(port or "").strip() else \
            DEFAULT_PORTS[protocol]
        if not 1 <= item["port"] <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        item["status"] = "invalid"
        item["reason"] = "port must be 1-65535"
    return item

def _parse_mremote(content):
    if re.search(r"<!DOCTYPE|<!ENTITY", content, re.I):
        raise ApiError(400, "XML with DOCTYPE/ENTITY declarations is "
                            "rejected (XXE-safe parsing)")
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(content.encode("utf-8", "replace"))
    except ET.ParseError as exc:
        raise ApiError(400, f"could not parse XML: {exc}")
    items = []

    def walk(node, path):
        for child in node:
            if child.tag.split("}")[-1] != "Node":
                walk(child, path)
                continue
            a = child.attrib
            name = a.get("Name", "")
            ntype = (a.get("Type") or "").lower()
            if ntype == "container" or a.get("Protocol") is None \
                    and len(child):
                walk(child, path + [name])
                continue
            items.append(_import_item(
                name, a.get("Protocol", ""), a.get("Hostname", ""),
                a.get("Port", ""), a.get("Username", ""),
                a.get("Domain", ""), path,
                notes=a.get("Description", ""), source="mRemoteNG"))
            walk(child, path + [name])
    walk(root, [])
    return items

def _parse_csv_import(content):
    try:
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
    except csv.Error as exc:
        raise ApiError(400, f"could not parse CSV: {exc}")
    if not reader.fieldnames:
        raise ApiError(400, "CSV has no header row — download the "
                            "template for the expected columns")
    def pick(row, *names):
        lower = {(k or "").strip().lower(): v for k, v in row.items()}
        for n in names:
            if lower.get(n) not in (None, ""):
                return lower[n]
        return ""
    items = []
    for row in rows:
        if not any(str(v or "").strip() for v in row.values()):
            continue
        folder = pick(row, "folder", "folder_path", "path")
        items.append(_import_item(
            pick(row, "name"), pick(row, "protocol") or "ssh",
            pick(row, "hostname", "host", "address", "ip"),
            pick(row, "port"), pick(row, "username", "user"),
            pick(row, "domain"),
            re.split(r"[/\\]", folder) if folder else (),
            tags=pick(row, "tags"), notes=pick(row, "notes",
                                               "description"),
            password=pick(row, "password"), source="CSV"))
    return items

def _parse_rdp(content, filename=""):
    fields = {}
    for line in content.splitlines():
        m = re.match(r"^([^:]+):[a-z]:(.*)$", line.strip())
        if m:
            fields[m.group(1).strip().lower()] = m.group(2).strip()
    address = fields.get("full address", "")
    host, port = address, ""
    m = re.match(r"^(.+):(\d+)$", address)
    if m and ":" not in m.group(1):
        host, port = m.group(1), m.group(2)
    name = re.sub(r"\.rdp$", "", filename or "", flags=re.I)
    return [_import_item(name or host, "rdp", host, port,
                         fields.get("username", ""),
                         fields.get("domain", ""), source=".rdp")]

def parse_import_files(files, fmt="auto"):
    """files: [{filename, content}]. Returns item dicts (passwords
    stay in-memory only; callers must never return/log them)."""
    total = sum(len((f.get("content") or "").encode())
                for f in files)
    if total > IMPORT_MAX_BYTES:
        raise ApiError(413, "import file too large (max 2 MB)")
    if not files:
        raise ApiError(400, "no import content supplied")
    items = []
    for f in files:
        content = f.get("content") or ""
        if not isinstance(content, str) or not content.strip():
            raise ApiError(400, "import content is empty")
        name = (f.get("filename") or "").lower()
        kind = fmt if fmt in ("mremote", "csv", "rdp") else (
            "mremote" if name.endswith(".xml") else
            "rdp" if name.endswith(".rdp") else
            "csv" if name.endswith(".csv") else
            "mremote" if content.lstrip().startswith("<") else
            "rdp" if "full address" in content.lower() else "csv")
        if kind == "mremote":
            items += _parse_mremote(content)
        elif kind == "rdp":
            items += _parse_rdp(content, f.get("filename") or "")
        else:
            items += _parse_csv_import(content)
    if len(items) > IMPORT_MAX_ITEMS:
        raise ApiError(400, f"too many items (max "
                            f"{IMPORT_MAX_ITEMS} per import)")
    if not items:
        raise ApiError(400, "no connections found in the import")
    return items

def import_files_from_body(body):
    files = body.get("files")
    if isinstance(files, list) and files:
        out = []
        for f in files[:50]:
            if not isinstance(f, dict):
                raise ApiError(400, "each file must be an object")
            out.append({"filename": _import_clean(
                f.get("filename"), 200),
                "content": f.get("content") or ""})
        return out
    return [{"filename": _import_clean(body.get("filename"), 200),
             "content": body.get("content") or ""}]

def mark_import_duplicates(c, user, items):
    """Duplicate = same name+hostname+protocol as a host visible to
    the importer, or repeated within the import itself."""
    seen = {}
    for row in c.execute("SELECT * FROM connections").fetchall():
        if can_access_connection(c, user, row):
            key = (row["name"].lower(), row["hostname"].lower(),
                   row["protocol"])
            seen.setdefault(key, row)
    for item in items:
        if item["status"] != "new":
            continue
        key = (item["name"].lower(), item["hostname"].lower(),
               item["protocol"])
        if key in seen:
            item["status"] = "duplicate"
            item["reason"] = "same name, host and protocol as an " \
                             "existing connection"
            row = seen[key]
            item["_existing_id"] = row["id"] if not isinstance(
                row, dict) or "id" in row else None
            item["_existing_owner"] = dict(row).get("created_by", "")
        else:
            seen[key] = {"id": None, "created_by": user["username"]}
    return items

def public_import_item(item):
    return {k: item[k] for k in
            ("name", "protocol", "hostname", "port", "username",
             "domain", "folder_path", "tags", "status", "reason",
             "source")}


# ------------------------------------------------------------------- handler
class Handler(BaseHTTPRequestHandler):
    server_version = "MosGate/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # never log requests (may carry secrets in bodies)

    # -- plumbing
    def send_bytes(self, code, data, ctype="application/json", headers=None):
        if isinstance(data, str):
            data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, obj, headers=None):
        self.send_bytes(code, json.dumps(obj), "application/json", headers)

    def error(self, status, message, extra=None):
        body = {"error": message, "ok": False, "message": message}
        body.update(extra or {})
        self.send_json(status, body)

    def body(self, limit=5_000_000):
        if getattr(self, "_body_cache", None) is None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > limit:
                raise ApiError(413, "request too large")
            raw = self.rfile.read(length) if length else b""
            try:
                data = json.loads(raw.decode("utf-8", "replace") or "{}")
            except ValueError:
                raise ApiError(400, "request body must be JSON")
            self._body_cache = data if isinstance(data, dict) else {}
        return self._body_cache

    def client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def current_user(self, c):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get(SESSION_COOKIE)
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        row = c.execute(
            "SELECT u.*, p.name AS profile_name FROM auth_sessions s "
            "JOIN users u ON u.id=s.user_id "
            "LEFT JOIN profiles p ON p.id=u.profile_id "
            "WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",
            (token_hash, now_ts())).fetchone()
        return dict(row) if row else None

    def start_auth_session(self, c, user_id):
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO auth_sessions(token_hash,user_id,expires_at,"
                  "created_at) VALUES(?,?,?,?)",
                  (hashlib.sha256(token.encode()).hexdigest(), user_id,
                   now_ts() + AUTH_SESSION_HOURS * 3600, now_ts()))
        secure = "; Secure" if isinstance(self.connection, ssl.SSLSocket) \
            else ""
        return {"Set-Cookie": f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; "
                              f"SameSite=Lax; "
                              f"Max-Age={AUTH_SESSION_HOURS * 3600}{secure}"}

    def require_user(self, c):
        user = self.current_user(c)
        if not user:
            raise ApiError(401, "Sign in required")
        return user

    def require_perm(self, c, perm):
        user = self.require_user(c)
        if perm and perm not in user_permissions(c, user):
            raise ApiError(403, f"Permission required: {perm}")
        return user

    def require_super_admin(self, c):
        user = self.require_user(c)
        if not is_super_admin(user):
            raise ApiError(403, "Super Admin only")
        return user

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_PATCH(self):
        self.route()

    def do_DELETE(self):
        self.route()

    # -- auth endpoints
    def api_setup(self):
        body = self.body()
        username = _str(body.get("username"), "username", 64, required=True)
        password = body.get("password") or ""
        display = _str(body.get("display_name") or username,
                       "display_name", 120)
        if not valid_username(username):
            raise ApiError(400, "username must be 2-64 letters, digits, "
                                "dot, dash or underscore")
        if not isinstance(password, str) or len(password) < 10:
            raise ApiError(400, "password must be at least 10 characters")
        with connect() as c:
            if not setup_required(c):
                raise ApiError(409, "Setup already completed")
            seed_profiles(c)
            prof = c.execute("SELECT id FROM profiles WHERE "
                             "name='Super Admin'").fetchone()
            cur = c.execute(
                "INSERT INTO users(username,display_name,password_hash,role,"
                "profile_id,created_at) VALUES(?,?,?,'Super Admin',?,?)",
                (username, display, hash_password(password),
                 prof[0] if prof else None, now_iso()))
            headers = self.start_auth_session(c, cur.lastrowid)
            audit(c, username, "auth.setup", username,
                  "first-run Super Admin created", self.client_ip(),
                  severity="warn")
            user = dict(c.execute("SELECT * FROM users WHERE id=?",
                                  (cur.lastrowid,)).fetchone())
            c.commit()
        self.send_json(201, {"ok": True, "user": public_user(user)},
                       headers)

    def api_login(self):
        body = self.body()
        username = _str(body.get("username"), "username", 64, required=True)
        password = body.get("password") or ""
        code = str(body.get("totp") or body.get("code") or "").strip()
        ip = self.client_ip()
        if login_locked(username, ip):
            raise ApiError(429, "Too many failed sign-in attempts — "
                                "try again in 5 minutes")
        with connect() as c:
            row = c.execute("SELECT * FROM users WHERE username=?",
                            (username,)).fetchone()
            user = dict(row) if row else None
            if not user or not user["active"] or \
                    not check_password(password, user["password_hash"]):
                record_login_failure(username, ip)
                audit(c, username, "auth.login_failed", username,
                      "bad username or password", ip, severity="warn")
                c.commit()
                anomaly_check_login(username, False, ip)
                raise ApiError(401, "Invalid username or password")
            if user["totp_enabled"]:
                if not code:
                    # Frontend contract: 401 {error, totp_required:true}
                    raise ApiError(401, "Two-factor code required",
                                   {"totp_required": True})
                ok = verify_totp(decrypt_secret(user["totp_secret_enc"]),
                                 code)
                if not ok:
                    ok, remaining = check_recovery_code(
                        code, _json_list(user["totp_recovery_json"]))
                    if ok:
                        c.execute("UPDATE users SET totp_recovery_json=? "
                                  "WHERE id=?",
                                  (json.dumps(remaining), user["id"]))
                        audit(c, username, "auth.recovery_code_used",
                              username, "recovery code consumed", ip,
                              severity="warn")
                if not ok:
                    record_login_failure(username, ip)
                    audit(c, username, "auth.login_failed", username,
                          "bad two-factor code", ip, severity="warn")
                    c.commit()
                    raise ApiError(401, "Invalid two-factor code",
                                   {"totp_required": True})
            clear_login_failures(username, ip)
            anomaly_check_login(username, True, ip)
            c.execute("UPDATE users SET last_login=? WHERE id=?",
                      (now_iso(), user["id"]))
            headers = self.start_auth_session(c, user["id"])
            audit(c, username, "auth.login", username, "signed in", ip)
            c.commit()
        self.send_json(200, {"ok": True, "user": public_user(user)}, headers)

    def api_logout(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get(SESSION_COOKIE)
        with connect() as c:
            user = self.current_user(c)
            if morsel:
                c.execute("DELETE FROM auth_sessions WHERE token_hash=?",
                          (hashlib.sha256(morsel.value.encode()).hexdigest(),))
            if user:
                audit(c, user["username"], "auth.logout", user["username"],
                      "signed out", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True},
                       {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; "
                                      "SameSite=Lax; Max-Age=0"})

    def api_me(self):
        with connect() as c:
            user = self.require_user(c)
            if {"profiles.manage", "users.manage",
                    "assignments.manage"} & \
                    set(user_permissions(c, user)):
                profiles = [public_profile(c, r) for r in c.execute(
                    "SELECT * FROM profiles ORDER BY builtin DESC, name")]
            else:
                profiles = [public_profile(c, r) for r in c.execute(
                    "SELECT * FROM profiles WHERE id=?",
                    (user.get("profile_id"),))]
            out_user = public_user(user, c)
        self.send_json(200, {"ok": True, "user": out_user,
                             "roles": [p["name"] for p in profiles],
                             "profiles": profiles,
                             "permissions": PERMISSIONS,
                             "super_only_permissions":
                                 list(SUPER_ONLY_PERMISSIONS)})

    def api_me_recording(self):
        """Super Admin opt-in: record my own sessions (default off).
        Non-Super-Admins are always recorded and cannot change this."""
        body = self.body()
        enabled = _bool(body.get("record_own_sessions"),
                        "record_own_sessions")
        with connect() as c:
            user = self.require_user(c)
            if not is_super_admin(user):
                raise ApiError(403, "Only Super Admins can change "
                                    "recording of their own sessions; "
                                    "all other sessions are always "
                                    "recorded")
            c.execute("UPDATE users SET record_own_sessions=? WHERE id=?",
                      (1 if enabled else 0, user["id"]))
            audit(c, user["username"], "recording.opt_in" if enabled
                  else "recording.opt_out", user["username"],
                  "Super Admin recording of own sessions "
                  + ("enabled" if enabled else "disabled (default)"),
                  self.client_ip(), severity="warn")
            c.commit()
            user = dict(user, record_own_sessions=1 if enabled else 0)
        self.send_json(200, {"ok": True,
                             "record_own_sessions": enabled,
                             "user": public_user(user)})

    def api_me_favourite(self, connection_id):
        body = self.body()
        favourite = _bool(body.get("favourite"), "favourite")
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            set_user_favourite(c, user, connection_id, favourite)
            c.commit()
        self.send_json(200, {"ok": True, "connection_id": connection_id,
                             "favourite": favourite})

    def api_change_password(self):
        body = self.body()
        current = body.get("current_password") or ""
        new = body.get("new_password") or ""
        if not isinstance(new, str) or len(new) < 10:
            raise ApiError(400, "new password must be at least 10 characters")
        with connect() as c:
            user = self.require_user(c)
            if not check_password(current, user["password_hash"]):
                raise ApiError(401, "Current password is incorrect")
            c.execute("UPDATE users SET password_hash=?, "
                      "must_change_password=0 WHERE id=?",
                      (hash_password(new), user["id"]))
            audit(c, user["username"], "auth.password_change",
                  user["username"], "password changed", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True})

    def api_totp_enrol(self):
        with connect() as c:
            user = self.require_user(c)
            secret = generate_totp_secret()
            c.execute("UPDATE users SET totp_pending_enc=? WHERE id=?",
                      (encrypt_secret(secret), user["id"]))
            audit(c, user["username"], "auth.totp_enrol_start",
                  user["username"], "TOTP enrolment started",
                  self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True, "secret": secret,
                             "otpauth_uri": otpauth_uri(user["username"],
                                                         secret)})

    def api_totp_confirm(self):
        code = str(self.body().get("code") or "").strip()
        with connect() as c:
            user = self.require_user(c)
            if not user["totp_pending_enc"]:
                raise ApiError(409, "No TOTP enrolment in progress — "
                                    "start enrolment first")
            secret = decrypt_secret(user["totp_pending_enc"])
            if not verify_totp(secret, code):
                raise ApiError(401, "Invalid two-factor code")
            recovery = generate_recovery_codes()
            c.execute("UPDATE users SET totp_secret_enc=?, totp_pending_enc='',"
                      " totp_enabled=1, totp_recovery_json=? WHERE id=?",
                      (encrypt_secret(secret),
                       json.dumps([hash_recovery_code(r) for r in recovery]),
                       user["id"]))
            audit(c, user["username"], "auth.totp_enabled",
                  user["username"], "TOTP two-factor enabled",
                  self.client_ip(), severity="warn")
            c.commit()
        # Recovery codes are shown exactly once, here.
        self.send_json(200, {"ok": True, "totp_enabled": True,
                             "recovery_codes": recovery})

    def api_totp_disable(self):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            password_ok = check_password(body.get("password") or "",
                                         user["password_hash"])
            code_ok = user["totp_enabled"] and verify_totp(
                decrypt_secret(user["totp_secret_enc"]),
                str(body.get("code") or ""))
            if not (password_ok or code_ok):
                raise ApiError(401, "Enter your password or a valid "
                                    "two-factor code to disable TOTP")
            c.execute("UPDATE users SET totp_secret_enc='', "
                      "totp_pending_enc='', totp_enabled=0, "
                      "totp_recovery_json='[]' WHERE id=?", (user["id"],))
            audit(c, user["username"], "auth.totp_disabled",
                  user["username"], "TOTP two-factor disabled",
                  self.client_ip(), severity="warn")
            c.commit()
        self.send_json(200, {"ok": True, "totp_enabled": False})

    # -- users (users.manage)
    def api_users_list(self):
        with connect() as c:
            self.require_perm(c, "users.manage")
            rows = c.execute(
                "SELECT u.*, p.name AS profile_name FROM users u "
                "LEFT JOIN profiles p ON p.id=u.profile_id "
                "ORDER BY u.username").fetchall()
            profiles = [public_profile(c, r) for r in c.execute(
                "SELECT * FROM profiles ORDER BY builtin DESC, name")]
            users = [public_user(r, c) for r in rows]
        self.send_json(200, {"ok": True, "users": users,
                             "roles": [x["name"] for x in profiles],
                             "profiles": profiles})

    def _validate_new_user(self, body, require_password=False):
        username = _str(body.get("username"), "username", 64, required=True)
        if not valid_username(username):
            raise ApiError(400, "username must be 2-64 letters, digits, "
                                "dot, dash or underscore")
        role = canonical_role(_str(body.get("role") or
                                   body.get("profile_name") or "Read-only",
                                   "role", 64))
        password = body.get("password") or body.get("temp_password") or ""
        if password and (not isinstance(password, str) or len(password) < 10):
            raise ApiError(400, "password must be at least 10 characters")
        if require_password and not password:
            raise ApiError(400, "password is required")
        return username, role, password

    def api_users_create(self):
        body = self.body()
        username, role, password = self._validate_new_user(body)
        generated = ""
        if not password:
            generated = password = secrets.token_urlsafe(12)
        with connect() as c:
            actor = self.require_perm(c, "users.manage")
            if c.execute("SELECT 1 FROM users WHERE username=?",
                         (username,)).fetchone():
                raise ApiError(409, "username already exists")
            prof = self._resolve_profile(c, actor, body, role)
            role = prof["name"]
            cur = c.execute(
                "INSERT INTO users(username,display_name,email,password_hash,"
                "role,profile_id,must_change_password,created_at) "
                "VALUES(?,?,?,?,?,?,1,?)",
                (username,
                 _str(body.get("display_name") or username, "display_name", 120),
                 _str(body.get("email"), "email", 200),
                 hash_password(password), role, prof["id"], now_iso()))
            audit(c, actor["username"], "user.create", username,
                  f"role {role}", self.client_ip(), severity="warn")
            user = dict(c.execute(
                "SELECT u.*, p.name AS profile_name FROM users u "
                "LEFT JOIN profiles p ON p.id=u.profile_id WHERE u.id=?",
                (cur.lastrowid,)).fetchone())
            out_user = public_user(user, c)
            c.commit()
        out = {"ok": True, "user": out_user}
        if generated:
            out["temp_password"] = generated  # shown once
        self.send_json(201, out)

    def _resolve_profile(self, c, actor, body, role_name=None):
        pid = body.get("profile_id")
        if pid not in (None, ""):
            row = c.execute("SELECT * FROM profiles WHERE id=?",
                            (_int_range(pid, 1, 10 ** 9, "profile_id"),)
                            ).fetchone()
        else:
            row = c.execute("SELECT * FROM profiles WHERE name=?",
                            (role_name or "Read-only",)).fetchone()
        if not row:
            raise ApiError(400, "profile not found")
        if row["name"] == "Super Admin" and not is_super_admin(actor):
            raise ApiError(403, "Only a Super Admin can assign the "
                                "Super Admin profile")
        return dict(row)

    def _last_super_admin_guard(self, c, target, action):
        if (target.get("role") == "Super Admin"
                or target.get("profile_name") == "Super Admin") \
                and target["active"]:
            count = c.execute(
                "SELECT COUNT(*) FROM users u LEFT JOIN profiles p "
                "ON p.id=u.profile_id WHERE u.active=1 AND "
                "(u.role='Super Admin' OR p.name='Super Admin')"
                ).fetchone()[0]
            if count <= 1:
                raise ApiError(409, f"Cannot {action} the last active "
                                    "Super Admin")

    def api_users_update(self, user_id):
        body = self.body()
        with connect() as c:
            actor = self.require_perm(c, "users.manage")
            row = c.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()
            if not row:
                raise ApiError(404, "user not found")
            target = dict(row)
            updates, args = [], []
            if "role" in body or "profile_id" in body or \
                    "profile_name" in body:
                role = canonical_role(_str(
                    body.get("role") or body.get("profile_name") or "",
                    "role", 64))
                prof = self._resolve_profile(c, actor, body, role)
                if (target["role"] == "Super Admin"
                        and prof["name"] != "Super Admin"):
                    self._last_super_admin_guard(c, target, "demote")
                updates += ["role=?", "profile_id=?"]
                args += [prof["name"], prof["id"]]
            if "active" in body:
                active = _bool(body["active"], "active")
                if not active:
                    if target["id"] == actor["id"]:
                        raise ApiError(409, "You cannot disable yourself")
                    self._last_super_admin_guard(c, target, "disable")
                updates.append("active=?")
                args.append(1 if active else 0)
            if "display_name" in body:
                updates.append("display_name=?")
                args.append(_str(body["display_name"], "display_name", 120))
            if "email" in body:
                updates.append("email=?")
                args.append(_str(body["email"], "email", 200))
            if body.get("password"):
                password = body["password"]
                if not isinstance(password, str) or len(password) < 10:
                    raise ApiError(400, "password must be at least 10 "
                                        "characters")
                updates.append("password_hash=?")
                args.append(hash_password(password))
                updates.append("must_change_password=?")
                args.append(0 if target["id"] == actor["id"] else 1)
            if updates:
                c.execute(f"UPDATE users SET {', '.join(updates)} WHERE id=?",
                          (*args, user_id))
                if "active" in body and not _bool(body["active"], "active"):
                    c.execute("DELETE FROM auth_sessions WHERE user_id=?",
                              (user_id,))
                audit(c, actor["username"], "user.update",
                      target["username"], ", ".join(u.split("=")[0]
                                                    for u in updates),
                      self.client_ip(), severity="warn")
            user = dict(c.execute(
                "SELECT u.*, p.name AS profile_name FROM users u "
                "LEFT JOIN profiles p ON p.id=u.profile_id WHERE u.id=?",
                (user_id,)).fetchone())
            out_user = public_user(user, c)
            c.commit()
        if updates:
            raise_anomaly("privilege_change", "warn",
                          actor["username"], "",
                          f"User {target['username']} updated: "
                          + ", ".join(u.split("=")[0] for u in updates),
                          dedupe="")
        self.send_json(200, {"ok": True, "user": out_user})

    def api_users_reset_password(self, user_id):
        body = self.body()
        password = body.get("password") or body.get("temp_password") or ""
        generated = ""
        if password and (not isinstance(password, str) or len(password) < 10):
            raise ApiError(400, "password must be at least 10 characters")
        if not password:
            generated = password = secrets.token_urlsafe(12)
        with connect() as c:
            actor = self.require_perm(c, "users.manage")
            row = c.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()
            if not row:
                raise ApiError(404, "user not found")
            c.execute("UPDATE users SET password_hash=?, "
                      "must_change_password=1 WHERE id=?",
                      (hash_password(password), user_id))
            c.execute("DELETE FROM auth_sessions WHERE user_id=?", (user_id,))
            audit(c, actor["username"], "user.reset_password",
                  row["username"], "password reset by admin",
                  self.client_ip(), severity="warn")
            c.commit()
        out = {"ok": True}
        if generated:
            out["temp_password"] = generated  # shown once
        self.send_json(200, out)

    def api_users_delete(self, user_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required to delete a user")
        with connect() as c:
            actor = self.require_perm(c, "users.manage")
            row = c.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()
            if not row:
                raise ApiError(404, "user not found")
            if user_id == actor["id"]:
                raise ApiError(409, "You cannot delete yourself")
            self._last_super_admin_guard(c, dict(row), "delete")
            c.execute("DELETE FROM auth_sessions WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM telegram_rules WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM saved_views WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM assignments WHERE subject_type='user' "
                      "AND subject_id=?", (user_id,))
            c.execute("DELETE FROM report_templates WHERE user_id=?",
                      (user_id,))
            c.execute("DELETE FROM user_favourites WHERE user_id=?",
                      (user_id,))
            c.execute("DELETE FROM users WHERE id=?", (user_id,))
            audit(c, actor["username"], "user.delete", row["username"],
                  "user deleted", self.client_ip(), severity="critical")
            c.commit()
        self.send_json(200, {"ok": True})


    # -- customisable RBAC profiles + assignments (1.1.0)
    def api_profiles_list(self):
        with connect() as c:
            user = self.require_user(c)
            if not ({"profiles.manage", "users.manage",
                     "assignments.manage"} &
                    set(user_permissions(c, user))):
                raise ApiError(403, "Permission required: "
                                    "profiles.manage")
            profiles = [public_profile(c, r) for r in c.execute(
                "SELECT * FROM profiles ORDER BY builtin DESC, name")]
        self.send_json(200, {"ok": True, "profiles": profiles,
                             "permissions": PERMISSIONS,
                             "super_only_permissions":
                                 list(SUPER_ONLY_PERMISSIONS)})

    def _validate_profile(self, c, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 64,
                    required=True)
        if existing.get("locked") and name != existing.get("name"):
            raise ApiError(409, "the Super Admin profile cannot be renamed")
        desc = _str(body.get("description",
                             existing.get("description", "")),
                    "description", 300)
        if "permissions" in body:
            perms = sanitise_permissions(body.get("permissions"), name)
        else:
            perms = _json_list(existing.get("permissions_json"))
        if name == "Super Admin":
            perms = list(PERMISSIONS)
        return name, desc, perms

    def api_profiles_create(self):
        body = self.body()
        with connect() as c:
            actor = self.require_perm(c, "profiles.manage")
            name, desc, perms = self._validate_profile(c, body)
            if name == "Super Admin":
                raise ApiError(409, "Super Admin profile already exists")
            if c.execute("SELECT 1 FROM profiles WHERE name=?",
                         (name,)).fetchone():
                raise ApiError(409, "profile name already exists")
            clone_from = body.get("clone_from_id")
            if clone_from not in (None, "") and "permissions" not in body:
                src = c.execute("SELECT * FROM profiles WHERE id=?",
                                (_int_range(clone_from, 1, 10 ** 9,
                                            "clone_from_id"),)).fetchone()
                if not src:
                    raise ApiError(404, "source profile not found")
                perms = sanitise_permissions(
                    _json_list(src["permissions_json"]), name)
                if not desc:
                    desc = src["description"]
            cur = c.execute(
                "INSERT INTO profiles(name,description,permissions_json,"
                "builtin,locked,created_by,created_at,updated_at) "
                "VALUES(?,?,?,0,0,?,?,?)",
                (name, desc, json.dumps(perms), actor["username"],
                 now_iso(), now_iso()))
            audit(c, actor["username"], "profile.create", name,
                  f"{len(perms)} permission(s)", self.client_ip(),
                  severity="warn")
            prof = public_profile(c, c.execute(
                "SELECT * FROM profiles WHERE id=?",
                (cur.lastrowid,)).fetchone())
            c.commit()
        self.send_json(201, {"ok": True, "profile": prof})

    def api_profiles_update(self, profile_id):
        body = self.body()
        with connect() as c:
            actor = self.require_perm(c, "profiles.manage")
            row = c.execute("SELECT * FROM profiles WHERE id=?",
                            (profile_id,)).fetchone()
            if not row:
                raise ApiError(404, "profile not found")
            if row["locked"]:
                raise ApiError(409, "the Super Admin profile is locked "
                                    "(all permissions, break-glass)")
            name, desc, perms = self._validate_profile(c, body, dict(row))
            clash = c.execute("SELECT id FROM profiles WHERE name=? "
                              "AND id<>?", (name, profile_id)).fetchone()
            if clash:
                raise ApiError(409, "profile name already exists")
            c.execute("UPDATE profiles SET name=?, description=?, "
                      "permissions_json=?, updated_at=? WHERE id=?",
                      (name, desc, json.dumps(perms), now_iso(), profile_id))
            # Keep legacy role text in sync for display/audit.
            c.execute("UPDATE users SET role=? WHERE profile_id=?",
                      (name, profile_id))
            audit(c, actor["username"], "profile.update", name,
                  f"{len(perms)} permission(s): {', '.join(perms)}",
                  self.client_ip(), severity="warn")
            prof = public_profile(c, c.execute(
                "SELECT * FROM profiles WHERE id=?",
                (profile_id,)).fetchone())
            c.commit()
        raise_anomaly("privilege_change", "warn", actor["username"],
                      "", f"Profile {name} updated "
                      f"({len(perms)} permissions)", dedupe="")
        self.send_json(200, {"ok": True, "profile": prof})

    def api_profiles_delete(self, profile_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required")
        with connect() as c:
            actor = self.require_perm(c, "profiles.manage")
            row = c.execute("SELECT * FROM profiles WHERE id=?",
                            (profile_id,)).fetchone()
            if not row:
                raise ApiError(404, "profile not found")
            if row["locked"] or row["name"] == "Super Admin":
                raise ApiError(409, "the Super Admin profile cannot "
                                    "be deleted")
            users = c.execute("SELECT COUNT(*) FROM users WHERE "
                              "profile_id=?", (profile_id,)).fetchone()[0]
            if users:
                raise ApiError(409, f"{users} user(s) still use this "
                                    "profile — reassign them first")
            c.execute("DELETE FROM assignments WHERE "
                      "subject_type='profile' AND subject_id=?",
                      (profile_id,))
            c.execute("DELETE FROM profiles WHERE id=?", (profile_id,))
            audit(c, actor["username"], "profile.delete", row["name"],
                  "", self.client_ip(), severity="critical")
            c.commit()
        self.send_json(200, {"ok": True})

    def api_assignments_get(self, params):
        otype = str(params.get("object_type") or "")
        oid = _int_range(params.get("object_id"), 1, 10 ** 9, "object_id")
        if otype not in ("folder", "connection", "credential"):
            raise ApiError(400, "object_type must be folder, "
                                "connection or credential")
        table = _OBJECT_TABLES[otype]
        with connect() as c:
            self.require_perm(c, "assignments.manage")
            obj = c.execute(f"SELECT * FROM {table} WHERE id=?",
                            (oid,)).fetchone()
            if not obj:
                raise ApiError(404, f"{otype} not found")
            out = public_assignments(c, otype, oid)
            visible_to_all = bool(dict(obj).get("visible_to_all"))
            users = [{"id": r["id"], "label": r["username"]} for r in
                     c.execute("SELECT id, username FROM users "
                               "WHERE active=1 ORDER BY username")]
            profiles = [{"id": r["id"], "label": r["name"]} for r in
                        c.execute("SELECT id, name FROM profiles "
                                  "ORDER BY builtin DESC, name")]
        self.send_json(200, {"ok": True, "assignments": out,
                             "visible_to_all": visible_to_all,
                             "users": users, "profiles": profiles,
                             "model": "strict: linked users/profiles, "
                                      "creator, or explicit "
                                      "visible_to_all; no links = "
                                      "Super-Admin-only"})

    def api_assignments_put(self):
        body = self.body()
        otype = str(body.get("object_type") or "")
        oid = _int_range(body.get("object_id"), 1, 10 ** 9, "object_id")
        table = {"folder": "folders", "connection": "connections",
                 "credential": "credentials"}.get(otype)
        if not table:
            raise ApiError(400, "object_type must be folder, "
                                "connection or credential")
        with connect() as c:
            actor = self.require_perm(c, "assignments.manage")
            obj = c.execute(f"SELECT * FROM {table} WHERE id=?",
                            (oid,)).fetchone()
            if not obj:
                raise ApiError(404, f"{otype} not found")
            wanted = set_assignments(c, actor, otype, oid,
                                     body.get("assignments")) \
                if body.get("assignments") is not None else None
            flag = set_visible_to_all(c, actor, otype, oid,
                                      body.get("visible_to_all"))
            parts = []
            if wanted is not None:
                parts.append(f"linked to {len(wanted)} "
                             "user(s)/profile(s)" if wanted else
                             "links cleared (Super-Admin-only unless "
                             "visible to all)")
            if flag is not None:
                parts.append("visible to all users" if flag
                             else "not visible to all users")
            audit(c, actor["username"], "assignment.update",
                  obj["name"], f"{otype} " + "; ".join(parts),
                  self.client_ip(), severity="warn")
            out = public_assignments(c, otype, oid)
            current = c.execute(f"SELECT visible_to_all FROM {table} "
                                "WHERE id=?", (oid,)).fetchone()[0]
            c.commit()
        self.send_json(200, {"ok": True, "assignments": out,
                             "visible_to_all": bool(current)})

    # -- Telegram (Super-Admin-only since 1.1.0)
    def _telegram_config_public(self, c):
        row = c.execute("SELECT * FROM telegram_config WHERE id=1").fetchone()
        if not row:
            return {"enabled": False, "has_token": False,
                    "token_set": False, "bot_token_masked": "",
                    "chat_id": "", "triggers": list(TELEGRAM_TRIGGERS)}
        token = decrypt_secret(row["bot_token_enc"]) \
            if row["bot_token_enc"] else ""
        return {"enabled": bool(row["enabled"]),
                "has_token": bool(row["bot_token_enc"]),
                "token_set": bool(row["bot_token_enc"]),
                "bot_token_masked": mask_token(token),
                "chat_id": row["chat_id"],
                "updated_by": row["updated_by"],
                "updated_at": row["updated_at"],
                "triggers": list(TELEGRAM_TRIGGERS)}

    def _telegram_rule_public(self, row):
        row = dict(row)
        return {"id": row["id"], "name": row["name"],
                "enabled": bool(row["enabled"]),
                "trigger_type": row["trigger_type"],
                "filters": _json_obj(row["filters_json"]),
                "template": row["template"],
                "quiet_start": row["quiet_start"],
                "quiet_end": row["quiet_end"],
                "cooldown_min": row["cooldown_min"],
                "created_by": row["created_by"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    def api_telegram_get(self):
        with connect() as c:
            self.require_super_admin(c)
            cfg = self._telegram_config_public(c)
            rules = [self._telegram_rule_public(r) for r in c.execute(
                "SELECT * FROM telegram_alert_rules ORDER BY id")]
            history = [dict(r) for r in c.execute(
                "SELECT id,rule_id,rule_name,event_type,title,message,"
                "status,sent_at FROM telegram_history ORDER BY id DESC "
                "LIMIT 50")]
        self.send_json(200, {"ok": True, "telegram": cfg, **cfg,
                             "rules": rules, "history": history})

    def api_telegram_put(self):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            existing = c.execute("SELECT * FROM telegram_config "
                                 "WHERE id=1").fetchone()
            token_enc = existing["bot_token_enc"] if existing else ""
            if body.get("bot_token"):  # write-only; blank keeps existing
                token = str(body["bot_token"]).strip()
                if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token):
                    raise ApiError(400, "bot_token does not look like a "
                                        "Telegram bot token")
                token_enc = encrypt_secret(token)
            if body.get("clear_token"):
                token_enc = ""
            enabled = _bool(body.get("enabled"), "enabled") \
                if "enabled" in body else bool(existing and existing["enabled"])
            chat_id = _str(body.get("chat_id",
                                    existing["chat_id"] if existing else ""),
                           "chat_id", 64)
            c.execute("INSERT INTO telegram_config(id,enabled,bot_token_enc,"
                      "chat_id,updated_by,updated_at) VALUES(1,?,?,?,?,?) "
                      "ON CONFLICT(id) DO UPDATE SET "
                      "enabled=excluded.enabled,"
                      "bot_token_enc=excluded.bot_token_enc,"
                      "chat_id=excluded.chat_id,"
                      "updated_by=excluded.updated_by,"
                      "updated_at=excluded.updated_at",
                      (1 if enabled else 0, token_enc, chat_id,
                       user["username"], now_iso()))
            audit(c, user["username"], "telegram.update", "telegram",
                  f"enabled={enabled}", self.client_ip(), severity="warn")
            out = self._telegram_config_public(c)
            c.commit()
        self.send_json(200, {"ok": True, "telegram": out, **out})

    def _validate_telegram_rule(self, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 120,
                    required=True)
        trigger = _str(body.get("trigger_type",
                                existing.get("trigger_type", "login")),
                       "trigger_type", 32)
        if trigger not in TELEGRAM_TRIGGERS:
            raise ApiError(400, "trigger_type must be one of "
                           + ", ".join(TELEGRAM_TRIGGERS))
        filters = body.get("filters", _json_obj(existing.get("filters_json")))
        if not isinstance(filters, dict):
            raise ApiError(400, "filters must be an object")
        clean = {}
        for key in ("username", "host", "protocol", "severity",
                    "action", "pattern"):
            if filters.get(key) not in (None, ""):
                clean[key] = _str(filters[key], key, 300)
        if filters.get("folder_id") not in (None, ""):
            clean["folder_id"] = _int_range(filters["folder_id"], 1,
                                            10 ** 9, "folder_id")
        if clean.get("pattern", "").startswith("/") and \
                clean["pattern"].endswith("/"):
            try:
                re.compile(clean["pattern"][1:-1])
            except re.error as exc:
                raise ApiError(400, f"invalid pattern regex: {exc}")
        template = _str(body.get("template", existing.get("template", "")),
                        "template", 1000)
        quiet_start = _str(body.get("quiet_start",
                                    existing.get("quiet_start", "")),
                           "quiet_start", 5)
        quiet_end = _str(body.get("quiet_end",
                                  existing.get("quiet_end", "")),
                         "quiet_end", 5)
        for label, value in (("quiet_start", quiet_start),
                             ("quiet_end", quiet_end)):
            if value and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", value):
                raise ApiError(400, f"{label} must be HH:MM")
        cooldown = _int_range(body.get("cooldown_min",
                                       existing.get("cooldown_min", 0)),
                              0, 1440, "cooldown_min")
        enabled = _bool(body.get("enabled", True), "enabled") \
            if "enabled" in body else bool(existing.get("enabled", 1))
        return {"name": name, "trigger_type": trigger, "filters": clean,
                "template": template, "quiet_start": quiet_start,
                "quiet_end": quiet_end, "cooldown_min": cooldown,
                "enabled": enabled}

    def api_telegram_rule_create(self):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            v = self._validate_telegram_rule(body)
            cur = c.execute(
                "INSERT INTO telegram_alert_rules(name,enabled,trigger_type,"
                "filters_json,template,quiet_start,quiet_end,cooldown_min,"
                "created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (v["name"], 1 if v["enabled"] else 0, v["trigger_type"],
                 json.dumps(v["filters"]), v["template"], v["quiet_start"],
                 v["quiet_end"], v["cooldown_min"], user["username"],
                 now_iso(), now_iso()))
            audit(c, user["username"], "telegram.rule_create", v["name"],
                  v["trigger_type"], self.client_ip(), severity="warn")
            rule = self._telegram_rule_public(c.execute(
                "SELECT * FROM telegram_alert_rules WHERE id=?",
                (cur.lastrowid,)).fetchone())
            c.commit()
        self.send_json(201, {"ok": True, "rule": rule})

    def api_telegram_rule_update(self, rule_id):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            row = c.execute("SELECT * FROM telegram_alert_rules WHERE id=?",
                            (rule_id,)).fetchone()
            if not row:
                raise ApiError(404, "rule not found")
            v = self._validate_telegram_rule(body, dict(row))
            c.execute("UPDATE telegram_alert_rules SET name=?, enabled=?, "
                      "trigger_type=?, filters_json=?, template=?, "
                      "quiet_start=?, quiet_end=?, cooldown_min=?, "
                      "updated_at=? WHERE id=?",
                      (v["name"], 1 if v["enabled"] else 0,
                       v["trigger_type"], json.dumps(v["filters"]),
                       v["template"], v["quiet_start"], v["quiet_end"],
                       v["cooldown_min"], now_iso(), rule_id))
            audit(c, user["username"], "telegram.rule_update", v["name"],
                  v["trigger_type"], self.client_ip(), severity="warn")
            rule = self._telegram_rule_public(c.execute(
                "SELECT * FROM telegram_alert_rules WHERE id=?",
                (rule_id,)).fetchone())
            c.commit()
        self.send_json(200, {"ok": True, "rule": rule})

    def api_telegram_rule_delete(self, rule_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required")
        with connect() as c:
            user = self.require_super_admin(c)
            row = c.execute("SELECT * FROM telegram_alert_rules WHERE id=?",
                            (rule_id,)).fetchone()
            if not row:
                raise ApiError(404, "rule not found")
            c.execute("DELETE FROM telegram_alert_rules WHERE id=?",
                      (rule_id,))
            audit(c, user["username"], "telegram.rule_delete",
                  row["name"], "", self.client_ip(), severity="warn")
            c.commit()
        self.send_json(200, {"ok": True})

    def api_telegram_preview(self):
        body = self.body()
        with connect() as c:
            self.require_super_admin(c)
        sample = {"username": "xyz", "host": "server1.example",
                  "connection": "Server 1", "protocol": "ssh",
                  "action": "auth.login", "trigger": "login",
                  "severity": "info", "detail": "signed in",
                  "ip": "192.168.1.10", "ts": now_iso(),
                  "matched_pattern": "reboot"}
        text = render_template(body.get("template", ""), sample,
                               {"name": body.get("name", "preview")})
        self.send_json(200, {"ok": True, "preview": text})

    def api_telegram_test(self):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            cfg = c.execute("SELECT * FROM telegram_config WHERE id=1") \
                .fetchone()
            if not cfg or not cfg["bot_token_enc"] or not cfg["chat_id"]:
                raise ApiError(409, "Save a bot token and chat ID first")
            token = decrypt_secret(cfg["bot_token_enc"])
            chat_id = cfg["chat_id"]
        text = "MosGate test message — Telegram alert rules are configured."
        if body.get("rule_id"):
            with connect() as c:
                rule = c.execute("SELECT * FROM telegram_alert_rules "
                                 "WHERE id=?",
                                 (body["rule_id"],)).fetchone()
            if rule:
                text = render_template(
                    rule["template"],
                    {"username": user["username"], "host": "test-host",
                     "connection": "Test", "protocol": "ssh",
                     "action": "telegram.test", "trigger": "test",
                     "severity": "info", "detail": "test send",
                     "ip": self.client_ip(), "ts": now_iso()},
                    dict(rule))
        try:
            telegram_send(token, chat_id, text)
        except ApiError as exc:
            with connect() as c:
                audit(c, user["username"], "telegram.test_failed",
                      "telegram", exc.message, self.client_ip(),
                      severity="warn")
                c.commit()
            raise
        with connect() as c:
            audit(c, user["username"], "telegram.test", "telegram",
                  "test message sent", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True})

    # -- syslog streaming out (Super-Admin-only)
    def _syslog_dest_public(self, c, row):
        row = dict(row)
        stats = c.execute(
            "SELECT status, COUNT(*) FROM syslog_history "
            "WHERE destination_id=? GROUP BY status",
            (row["id"],)).fetchall()
        queued = c.execute("SELECT COUNT(*) FROM syslog_queue WHERE "
                           "destination_id=? AND status='pending'",
                           (row["id"],)).fetchone()[0]
        return {"id": row["id"], "name": row["name"],
                "enabled": bool(row["enabled"]),
                "protocol": row["protocol"], "host": row["host"],
                "port": row["port"], "format": row["format"],
                "facility": row["facility"],
                "min_severity": row["min_severity"],
                "sources": _json_list(row["sources_json"]),
                "filters": _json_obj(row["filters_json"]),
                "tls_verify": bool(row["tls_verify"]),
                "queued": queued,
                "stats": {s: n for s, n in stats},
                "created_by": row["created_by"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    def api_syslog_get(self):
        with connect() as c:
            self.require_super_admin(c)
            dests = [self._syslog_dest_public(c, r) for r in c.execute(
                "SELECT * FROM syslog_destinations ORDER BY id")]
            history = [dict(r) for r in c.execute(
                "SELECT * FROM syslog_history ORDER BY id DESC LIMIT 50")]
            queue = [dict(r) for r in c.execute(
                "SELECT id,destination_id,attempts,status,last_error "
                "FROM syslog_queue ORDER BY id DESC LIMIT 50")]
        self.send_json(200, {"ok": True, "destinations": dests,
                             "history": history, "queue": queue,
                             "sources": list(SYSLOG_SOURCES)})

    def _validate_syslog_dest(self, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 120,
                    required=True)
        protocol = _str(body.get("protocol",
                                 existing.get("protocol", "udp")),
                        "protocol", 8).lower()
        if protocol not in ("udp", "tcp", "tls"):
            raise ApiError(400, "protocol must be udp, tcp or tls")
        host = _str(body.get("host", existing.get("host")), "host", 255,
                    required=True)
        if not valid_hostname(host):
            raise ApiError(400, "host is not a valid hostname/IP")
        port = _int_range(body.get("port", existing.get("port", 514)),
                          1, 65535, "port")
        fmt = _str(body.get("format", existing.get("format", "rfc5424")),
                   "format", 16).lower()
        if fmt not in ("rfc5424", "cef"):
            raise ApiError(400, "format must be rfc5424 or cef")
        facility = _int_range(body.get("facility",
                                       existing.get("facility", 16)),
                              0, 23, "facility")
        min_sev = _str(body.get("min_severity",
                                existing.get("min_severity", "info")),
                       "min_severity", 16).lower()
        if min_sev not in ("info", "warn", "critical"):
            raise ApiError(400, "min_severity must be info, warn or critical")
        sources = body.get("sources",
                           _json_list(existing.get("sources_json")))
        if not isinstance(sources, list) or \
                any(x not in SYSLOG_SOURCES for x in sources):
            raise ApiError(400, "sources must be drawn from "
                           + ", ".join(SYSLOG_SOURCES))
        filters = body.get("filters", _json_obj(existing.get("filters_json")))
        if not isinstance(filters, dict):
            raise ApiError(400, "filters must be an object")
        clean = {k: _str(filters[k], k, 300) for k in
                 ("username", "host", "protocol", "action", "pattern")
                 if filters.get(k) not in (None, "")}
        enabled = _bool(body.get("enabled", True), "enabled") \
            if "enabled" in body else bool(existing.get("enabled", 1))
        tls_verify = _bool(body.get("tls_verify", True), "tls_verify") \
            if "tls_verify" in body else bool(existing.get("tls_verify", 1))
        return {"name": name, "protocol": protocol, "host": host,
                "port": port, "format": fmt, "facility": facility,
                "min_severity": min_sev, "sources": sources,
                "filters": clean, "enabled": enabled,
                "tls_verify": tls_verify}

    def api_syslog_create(self):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            v = self._validate_syslog_dest(body)
            cur = c.execute(
                "INSERT INTO syslog_destinations(name,enabled,protocol,host,"
                "port,format,facility,min_severity,sources_json,"
                "filters_json,tls_verify,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (v["name"], 1 if v["enabled"] else 0, v["protocol"],
                 v["host"], v["port"], v["format"], v["facility"],
                 v["min_severity"], json.dumps(v["sources"]),
                 json.dumps(v["filters"]), 1 if v["tls_verify"] else 0,
                 user["username"], now_iso(), now_iso()))
            audit(c, user["username"], "syslog.create", v["name"],
                  f"{v['protocol']} {v['host']}:{v['port']} {v['format']}",
                  self.client_ip(), severity="warn")
            dest = self._syslog_dest_public(c, c.execute(
                "SELECT * FROM syslog_destinations WHERE id=?",
                (cur.lastrowid,)).fetchone())
            c.commit()
        self.send_json(201, {"ok": True, "destination": dest})

    def api_syslog_update(self, dest_id):
        body = self.body()
        with connect() as c:
            user = self.require_super_admin(c)
            row = c.execute("SELECT * FROM syslog_destinations WHERE id=?",
                            (dest_id,)).fetchone()
            if not row:
                raise ApiError(404, "destination not found")
            v = self._validate_syslog_dest(body, dict(row))
            c.execute("UPDATE syslog_destinations SET name=?, enabled=?, "
                      "protocol=?, host=?, port=?, format=?, facility=?, "
                      "min_severity=?, sources_json=?, filters_json=?, "
                      "tls_verify=?, updated_at=? WHERE id=?",
                      (v["name"], 1 if v["enabled"] else 0, v["protocol"],
                       v["host"], v["port"], v["format"], v["facility"],
                       v["min_severity"], json.dumps(v["sources"]),
                       json.dumps(v["filters"]),
                       1 if v["tls_verify"] else 0, now_iso(), dest_id))
            audit(c, user["username"], "syslog.update", v["name"],
                  f"{v['protocol']} {v['host']}:{v['port']} {v['format']}",
                  self.client_ip(), severity="warn")
            dest = self._syslog_dest_public(c, c.execute(
                "SELECT * FROM syslog_destinations WHERE id=?",
                (dest_id,)).fetchone())
            c.commit()
        self.send_json(200, {"ok": True, "destination": dest})

    def api_syslog_delete(self, dest_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required")
        with connect() as c:
            user = self.require_super_admin(c)
            row = c.execute("SELECT * FROM syslog_destinations WHERE id=?",
                            (dest_id,)).fetchone()
            if not row:
                raise ApiError(404, "destination not found")
            c.execute("DELETE FROM syslog_queue WHERE destination_id=?",
                      (dest_id,))
            c.execute("DELETE FROM syslog_destinations WHERE id=?",
                      (dest_id,))
            audit(c, user["username"], "syslog.delete", row["name"], "",
                  self.client_ip(), severity="warn")
            c.commit()
        self.send_json(200, {"ok": True})

    def api_syslog_test(self, dest_id):
        with connect() as c:
            user = self.require_super_admin(c)
            row = c.execute("SELECT * FROM syslog_destinations WHERE id=?",
                            (dest_id,)).fetchone()
            if not row:
                raise ApiError(404, "destination not found")
            event = {"action": "syslog.test", "username": user["username"],
                     "host": "", "connection": "", "protocol": "",
                     "severity": "info", "ip": self.client_ip(),
                     "detail": "MosGate syslog test message",
                     "ts": now_iso(), "source": "audit",
                     "title": "MosGate syslog test"}
            payload = syslog_format(row, event)
        try:
            syslog_send(row, payload)
        except Exception as exc:
            with connect() as c:
                c.execute("INSERT INTO syslog_history(destination_id,"
                          "destination_name,status,detail,sent_at,sent_epoch)"
                          " VALUES(?,?,'failed',?,?,?)",
                          (dest_id, row["name"],
                           redact_text(str(exc))[:300], now_iso(), now_ts()))
                audit(c, user["username"], "syslog.test_failed",
                      row["name"], redact_text(str(exc))[:300],
                      self.client_ip(), severity="warn")
                c.commit()
            raise ApiError(502, "syslog test failed: "
                           + redact_text(str(exc))[:200])
        with connect() as c:
            c.execute("INSERT INTO syslog_history(destination_id,"
                      "destination_name,status,detail,sent_at,sent_epoch) "
                      "VALUES(?,?,'sent','test',?,?)",
                      (dest_id, row["name"], now_iso(), now_ts()))
            audit(c, user["username"], "syslog.test", row["name"],
                  "test message sent", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True, "payload": payload})

    # -- saved views / snippets
    def api_views_list(self):
        with connect() as c:
            user = self.require_user(c)
            rows = c.execute("SELECT * FROM saved_views WHERE user_id=? "
                             "ORDER BY name", (user["id"],)).fetchall()
        self.send_json(200, {"ok": True, "views": [
            {"id": r["id"], "name": r["name"],
             "filters": _json_obj(r["filters_json"])} for r in rows]})

    def api_views_create(self):
        body = self.body()
        name = _str(body.get("name"), "name", 120, required=True)
        filters = body.get("filters") or {}
        if not isinstance(filters, dict):
            raise ApiError(400, "filters must be an object")
        with connect() as c:
            user = self.require_user(c)
            cur = c.execute("INSERT INTO saved_views(user_id,name,"
                            "filters_json,created_at) VALUES(?,?,?,?)",
                            (user["id"], name, json.dumps(filters), now_iso()))
            c.commit()
            view_id = cur.lastrowid
        self.send_json(201, {"ok": True, "view": {"id": view_id, "name": name,
                                                  "filters": filters}})

    def api_views_update(self, view_id):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM saved_views WHERE id=? AND "
                            "user_id=?", (view_id, user["id"])).fetchone()
            if not row:
                raise ApiError(404, "saved view not found")
            name = _str(body.get("name", row["name"]), "name", 120,
                        required=True)
            filters = body.get("filters", _json_obj(row["filters_json"]))
            if not isinstance(filters, dict):
                raise ApiError(400, "filters must be an object")
            c.execute("UPDATE saved_views SET name=?, filters_json=? "
                      "WHERE id=?", (name, json.dumps(filters), view_id))
            c.commit()
        self.send_json(200, {"ok": True, "view": {"id": view_id, "name": name,
                                                  "filters": filters}})

    def api_views_delete(self, view_id):
        with connect() as c:
            user = self.require_user(c)
            cur = c.execute("DELETE FROM saved_views WHERE id=? AND user_id=?",
                            (view_id, user["id"]))
            c.commit()
            if not cur.rowcount:
                raise ApiError(404, "saved view not found")
        self.send_json(200, {"ok": True})

    def api_snippets_list(self):
        with connect() as c:
            user = self.require_user(c)
            perms = user_permissions(c, user)
            if "snippets.use" not in perms and \
                    "snippets.manage" not in perms:
                raise ApiError(403, "Permission required: snippets.use")
            rows = c.execute("SELECT * FROM snippets WHERE is_global=1 OR "
                             "user_id=? ORDER BY is_global DESC, name",
                             (user["id"],)).fetchall()
        self.send_json(200, {"ok": True, "snippets": [
            {"id": r["id"], "name": r["name"], "command": r["command"],
             "global": bool(r["is_global"]), "is_global": bool(r["is_global"]),
             "created_by": r["created_by"]} for r in rows]})

    def api_snippets_create(self):
        body = self.body()
        name = _str(body.get("name"), "name", 120, required=True)
        command = _str(body.get("command"), "command", 4000, required=True)
        is_global = _bool(body.get("global", body.get("is_global")), "global")
        with connect() as c:
            user = self.require_user(c)
            perms = user_permissions(c, user)
            if "snippets.use" not in perms and \
                    "snippets.manage" not in perms:
                raise ApiError(403, "Permission required: snippets.use")
            if is_global and "snippets.manage" not in perms:
                raise ApiError(403, "Global snippets need the "
                                    "snippets.manage permission")
            cur = c.execute("INSERT INTO snippets(user_id,name,command,"
                            "is_global,created_by,created_at) "
                            "VALUES(?,?,?,?,?,?)",
                            (user["id"], name, command, 1 if is_global else 0,
                             user["username"], now_iso()))
            audit(c, user["username"], "snippet.create", name,
                  "global" if is_global else "personal", self.client_ip())
            c.commit()
            snippet_id = cur.lastrowid
        self.send_json(201, {"ok": True, "snippet": {
            "id": snippet_id, "name": name, "command": command,
            "global": is_global, "is_global": is_global}})

    def _snippet_owned(self, c, user, snippet_id):
        row = c.execute("SELECT * FROM snippets WHERE id=?",
                        (snippet_id,)).fetchone()
        if not row:
            raise ApiError(404, "snippet not found")
        if row["user_id"] != user["id"] and not (
                row["is_global"] and "snippets.manage" in
                user_permissions(c, user)):
            raise ApiError(403, "You can only change your own snippets")
        return dict(row)

    def api_snippets_update(self, snippet_id):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            row = self._snippet_owned(c, user, snippet_id)
            name = _str(body.get("name", row["name"]), "name", 120,
                        required=True)
            command = _str(body.get("command", row["command"]), "command",
                           4000, required=True)
            c.execute("UPDATE snippets SET name=?, command=? WHERE id=?",
                      (name, command, snippet_id))
            c.commit()
        self.send_json(200, {"ok": True, "snippet": {
            "id": snippet_id, "name": name, "command": command,
            "global": bool(row["is_global"]),
            "is_global": bool(row["is_global"])}})

    def api_snippets_delete(self, snippet_id):
        with connect() as c:
            user = self.require_user(c)
            row = self._snippet_owned(c, user, snippet_id)
            c.execute("DELETE FROM snippets WHERE id=?", (snippet_id,))
            audit(c, user["username"], "snippet.delete", row["name"], "",
                  self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True})

    # -- settings / status
    def _settings_public(self, c, user=None):
        quality = get_setting(c, "rdp_default_quality", "efficient")
        super_admin = is_super_admin(user) if user else False
        return {"recording_retention_days":
                get_setting_int(c, "recording_retention_days", 30)
                if super_admin else None,
                "recording_cap_mb":
                get_setting_int(c, "recording_cap_mb", 512)
                if super_admin else None,
                "sessionlog_retention_days":
                get_setting_int(c, "sessionlog_retention_days", 30)
                if super_admin else None,
                "recording_exclude_mouse":
                (get_setting(c, "recording_exclude_mouse", "1") == "1")
                if super_admin else None,
                "rdp_default_quality":
                quality if quality in RDP_QUALITY_PRESETS else "efficient",
                "session_max_minutes":
                get_setting_int(c, "session_max_minutes", 120),
                "health_interval_min":
                get_setting_int(c, "health_interval_min", 5),
                # Recording disk details are Super-Admin-only.
                "recording_disk": recording_disk_usage(c)
                if super_admin else None}

    def api_settings_get(self):
        with connect() as c:
            user = self.require_user(c)
            out = self._settings_public(c, user)
            out["can_manage_settings"] = \
                "settings.manage" in user_permissions(c, user)
            out["is_super_admin"] = is_super_admin(user)
            out["recording_status"] = (
                "Super Admin: own sessions recorded only if opted in"
                if is_super_admin(user) else
                "Your sessions are always recorded; recordings are "
                "available only to Super Admins")
        self.send_json(200, {"ok": True, "settings": out, **out})

    def api_settings_put(self):
        body = self.body()
        ranges = {"recording_retention_days": (1, 3650),
                  "sessionlog_retention_days": (1, 3650),
                  "recording_cap_mb": (1, 1048576),
                  "session_max_minutes": (0, 1440),  # 0 = no limit
                  "health_interval_min": (1, 1440)}
        updates = {}
        for key, (lo, hi) in ranges.items():
            if key in body and body[key] is not None:
                updates[key] = _int_range(body[key], lo, hi, key)
        if "recording_exclude_mouse" in body and \
                body["recording_exclude_mouse"] is not None:
            updates["recording_exclude_mouse"] = (
                "1" if _bool(body["recording_exclude_mouse"],
                             "recording_exclude_mouse") else "0")
        if "rdp_default_quality" in body and \
                body["rdp_default_quality"] is not None:
            quality = _str(body["rdp_default_quality"],
                           "rdp_default_quality", 16).lower()
            if quality not in RDP_QUALITY_PRESETS:
                raise ApiError(400, "rdp_default_quality must be turbo, "
                                    "efficient, balanced or quality")
            updates["rdp_default_quality"] = quality
        if not updates:
            raise ApiError(400, "no recognised settings supplied")
        with connect() as c:
            user = self.require_perm(c, "settings.manage")
            if any(k.startswith(("recording_", "sessionlog_"))
                   for k in updates) and \
                    not is_super_admin(user):
                raise ApiError(403, "Recording settings are "
                                    "Super-Admin-only")
            for key, value in updates.items():
                set_setting(c, key, value)
            audit(c, user["username"], "settings.update", "settings",
                  ", ".join(f"{k}={v}" for k, v in updates.items()),
                  self.client_ip(), severity="warn")
            deleted = enforce_retention(c, actor=user["username"])
            out = self._settings_public(c, user)
            c.commit()
        self.send_json(200, {"ok": True, "settings": out, **out,
                             "retention_deleted": deleted})

    def api_status(self):
        with connect() as c:
            user = self.current_user(c)
            base = {"ok": True, "version": VERSION, "app": "MosGate",
                    "setup_required": setup_required(c),
                    "authenticated": bool(user), "help": HELP}
            if not user:
                return self.send_json(200, base)
            _vis_conns = visible_connections(
                c, user, c.execute("SELECT * FROM connections").fetchall())
            _vis_ids = {r["id"] for r in _vis_conns}
            counts = {
                "connections": len(_vis_conns),
                "folders": len(visible_folders(
                    c, user,
                    c.execute("SELECT * FROM folders").fetchall())),
                "online": 0, "degraded": 0, "offline": 0, "unknown": 0,
                "active_sessions": c.execute(
                    "SELECT COUNT(*) FROM sessions WHERE status='active'")
                .fetchone()[0] if is_super_admin(user) else c.execute(
                    "SELECT COUNT(*) FROM sessions WHERE status='active' "
                    "AND user_id=?", (user["id"],)).fetchone()[0],
                # Recording counts are Super-Admin-only.
                "recordings_7d": c.execute(
                    "SELECT COUNT(*) FROM sessions WHERE recording_name<>'' "
                    "AND created_epoch>=?", (now_ts() - 7 * 86400,))
                .fetchone()[0] if is_super_admin(user) else None,
                "approvals": 0,  # approvals are Stage 2
                "anomalies_open": c.execute(
                    "SELECT COUNT(*) FROM anomalies WHERE "
                    "status='open'").fetchone()[0]
                if is_super_admin(user) else None,
            }
            for _r in _vis_conns:
                if _r["health_status"] in counts:
                    counts[_r["health_status"]] += 1
            attention = [{"id": r["id"], "name": r["name"],
                          "hostname": r["hostname"],
                          "protocol": r["protocol"],
                          "health_status": r["health_status"],
                          "status": r["health_status"],
                          "health_ms": r["health_ms"]}
                         for r in c.execute(
                             "SELECT * FROM connections WHERE "
                             "health_status IN ('degraded','offline') "
                             "ORDER BY health_status DESC, name LIMIT 100")
                         if r["id"] in _vis_ids][:20]
            disk = recording_disk_usage(c)
            disk = dict(disk, used_mb=disk["mb"])
            super_admin = is_super_admin(user)
            gw = gateway_status()
            gw = dict(gw, ok=gw["reachable"],
                      detail=gw["error"] or "guacd reachable")
            base.update({"user": public_user(user, c), "counts": counts,
                         "gateway": gw,
                         # Recording disk details: Super Admins only.
                         "recording_disk": disk if super_admin else None,
                         "recordings_disk": disk if super_admin else None,
                         "recording_policy": {
                             "record_all": False,
                             "record_non_super_admin": True,
                             "super_admin_default": False,
                             "super_admin_opt_in":
                             bool(user.get("record_own_sessions"))
                             if super_admin else None,
                             "recordings_super_admin_only": True,
                             "retention_days": disk["retention_days"]
                             if super_admin else None,
                             "cap_mb": disk["cap_mb"]
                             if super_admin else None,
                             "warning": disk["warning"]
                             if super_admin else False,
                             "compression": "gzip",
                             "exclude_mouse":
                             get_setting(c, "recording_exclude_mouse",
                                         "1") == "1",
                             "rdp_default_quality":
                             get_setting(c, "rdp_default_quality",
                                         "efficient")},
                         "attention": attention,
                         "roles": list(ROLES), "permissions": PERMISSIONS})
        self.send_json(200, base)

    # -- folders
    def api_folders_list(self):
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            rows = visible_folders(
                c, user,
                c.execute("SELECT * FROM folders ORDER BY name").fetchall())
            folders = [public_folder(c, r, user) for r in rows]
        self.send_json(200, {"ok": True, "folders": folders})

    def _validate_folder(self, c, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 120,
                    required=True)
        parent_id = body.get("parent_id", existing.get("parent_id"))
        parent_id = _optional_id(c, "folders", parent_id, "parent_id")
        credential_id = body.get("credential_id",
                                 existing.get("credential_id"))
        credential_id = _optional_id(c, "credentials", credential_id,
                                     "credential_id")
        policy = body.get("policy", _json_obj(existing.get("policy_json")))
        policy = validate_policy(policy)
        if existing.get("id") and parent_id:
            if parent_id == existing["id"] or any(
                    f["id"] == existing["id"]
                    for f in folder_chain(c, parent_id)):
                raise ApiError(400, "a folder cannot be moved inside "
                                    "itself or its own subtree")
        return name, parent_id, credential_id, policy

    def api_folders_create(self):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            perms = require_create(c, user, "folder")
            check_own_cap(c, user, "folder", perms)
            name, parent_id, credential_id, policy = \
                self._validate_folder(c, body)
            check_parent_folder(c, user, perms, parent_id, "folder")
            if credential_id and not can_access_credential(
                    c, user, credential_id):
                raise ApiError(404, "credential not found")
            cur = c.execute("INSERT INTO folders(parent_id,name,credential_id,"
                            "policy_json,created_by,created_at) "
                            "VALUES(?,?,?,?,?,?)",
                            (parent_id, name, credential_id,
                             json.dumps(policy), user["username"], now_iso()))
            apply_assignment_fields(c, user, "folder", cur.lastrowid, body, self.client_ip(),
                                    body.get("name") or "")
            audit(c, user["username"], "folder.create", name,
                  f"owner {user['username']}", self.client_ip())
            folder = public_folder(c, c.execute(
                "SELECT * FROM folders WHERE id=?",
                (cur.lastrowid,)).fetchone(), user)
            c.commit()
        self.send_json(201, {"ok": True, "folder": folder})

    def api_folders_update(self, folder_id):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM folders WHERE id=?",
                            (folder_id,)).fetchone()
            if not row or not can_access_folder(c, user, folder_id):
                raise ApiError(404, "folder not found")
            if not can_edit_object(c, user, "folder", row):
                raise ApiError(403, "This folder belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — you can use it, but only "
                                      "its owner or an administrator "
                                      "can change it")
            perms = user_permissions(c, user)
            name, parent_id, credential_id, policy = self._validate_folder(
                c, body, dict(row))
            if parent_id != row["parent_id"]:
                check_parent_folder(c, user, perms, parent_id,
                                    "folder")
            if credential_id and credential_id != row["credential_id"] \
                    and not can_access_credential(c, user,
                                                  credential_id):
                raise ApiError(404, "credential not found")
            if not credential_id and row["credential_id"] and \
                    not can_access_credential(c, user,
                                              row["credential_id"]):
                credential_id = row["credential_id"]
            c.execute("UPDATE folders SET parent_id=?, name=?, "
                      "credential_id=?, policy_json=? WHERE id=?",
                      (parent_id, name, credential_id, json.dumps(policy),
                       folder_id))
            apply_assignment_fields(c, user, "folder", folder_id, body, self.client_ip(),
                                    body.get("name") or "")
            audit(c, user["username"], "folder.update", name,
                  f"owner {row['created_by']}", self.client_ip())
            folder = public_folder(c, c.execute(
                "SELECT * FROM folders WHERE id=?", (folder_id,)).fetchone(), user)
            c.commit()
        self.send_json(200, {"ok": True, "folder": folder})

    def api_folders_delete(self, folder_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required to delete a folder")
        cascade = _bool(body.get("cascade"), "cascade")
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM folders WHERE id=?",
                            (folder_id,)).fetchone()
            if not row or not can_access_folder(c, user, folder_id):
                raise ApiError(404, "folder not found")
            if not can_edit_object(c, user, "folder", row):
                raise ApiError(403, "This folder belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — only its owner or an "
                                      "administrator can delete it")
            # Collect subtree.
            subtree, queue = [], [folder_id]
            while queue:
                current = queue.pop()
                subtree.append(current)
                queue += [r[0] for r in c.execute(
                    "SELECT id FROM folders WHERE parent_id=?", (current,))]
            if not is_super_admin(user) and \
                    "folders.manage" not in user_permissions(c, user):
                # Self-service delete must never take other users'
                # folders/hosts with it (cascade or unfiling).
                others = [r for fid in subtree for r in c.execute(
                    "SELECT * FROM folders WHERE id=?", (fid,))
                    if not is_owner(user, r)]
                others += [r for fid in subtree for r in c.execute(
                    "SELECT * FROM connections WHERE folder_id=?",
                    (fid,)) if not is_owner(user, r)]
                if others:
                    raise ApiError(409, "This folder contains items "
                                        "belonging to other users — "
                                        "a Super Admin must delete "
                                        "it")
            if not is_super_admin(user):
                hidden_kids = [r for r in c.execute(
                    "SELECT * FROM folders WHERE parent_id=?",
                    (folder_id,)) if not can_access_folder(c, user,
                                                           r["id"])]
                hidden_conns = [r for r in c.execute(
                    "SELECT * FROM connections WHERE folder_id=?",
                    (folder_id,))
                    if not can_access_connection(c, user, r)]
                if hidden_kids or hidden_conns:
                    raise ApiError(409, "folder contains items not "
                                        "visible to you — a Super "
                                        "Admin must delete it")
                if cascade:
                    for fid in subtree:
                        if any(not can_access_connection(c, user, r)
                               for r in c.execute(
                                   "SELECT * FROM connections "
                                   "WHERE folder_id=?", (fid,))):
                            raise ApiError(
                                409, "folder contains items not "
                                     "visible to you — a Super "
                                     "Admin must delete it")
            placeholders = ",".join("?" * len(subtree))
            conn_count = c.execute(
                f"SELECT COUNT(*) FROM connections WHERE folder_id IN "
                f"({placeholders})", subtree).fetchone()[0]
            if cascade:
                # Explicit cascade: delete subtree and its connections.
                if conn_count:
                    c.execute(f"DELETE FROM connections WHERE folder_id IN "
                              f"({placeholders})", subtree)
                c.execute(f"DELETE FROM folders WHERE id IN ({placeholders})",
                          subtree)
                c.execute("DELETE FROM assignments WHERE "
                          "object_type='folder' AND object_id IN "
                          f"({placeholders})", subtree)
                deleted_folders, deleted_conns, unfiled = len(subtree), conn_count, 0
            else:
                # Default (safe): delete only this folder. Its connections
                # become unfiled and subfolders move up to its parent.
                # Folder delete never silently deletes connections.
                unfiled = c.execute(
                    "UPDATE connections SET folder_id=NULL WHERE folder_id=?",
                    (folder_id,)).rowcount
                c.execute("UPDATE folders SET parent_id=? WHERE parent_id=?",
                          (row["parent_id"], folder_id))
                c.execute("DELETE FROM folders WHERE id=?", (folder_id,))
                c.execute("DELETE FROM assignments WHERE "
                          "object_type='folder' AND object_id=?",
                          (folder_id,))
                deleted_folders, deleted_conns = 1, 0
            audit(c, user["username"], "folder.delete", row["name"],
                  f"{deleted_folders} folder(s), {deleted_conns} connection(s) "
                  f"deleted, {unfiled} unfiled",
                  self.client_ip(), severity="critical")
            c.commit()
        self.send_json(200, {"ok": True, "deleted_folders": deleted_folders,
                             "deleted_connections": deleted_conns,
                             "unfiled_connections": unfiled})

    # -- connections
    def api_connections_list(self, params):
        where, args = [], []
        if params.get("protocol"):
            where.append("protocol=?")
            args.append(params["protocol"].lower())
        if params.get("status") or params.get("health_status"):
            where.append("health_status=?")
            args.append(params.get("status") or params.get("health_status"))
        if params.get("folder_id") not in (None, ""):
            where.append("folder_id=?")
            args.append(_int_range(params["folder_id"], 1, 10 ** 9,
                                   "folder_id"))
        if params.get("tag"):
            where.append("(',' || tags || ',') LIKE ? ESCAPE '\\'")
            args.append("%," + params["tag"].lower()
                        .replace("%", "\\%").replace("_", "\\_") + ",%")
        if params.get("q"):
            where.append("(name LIKE ? ESCAPE '\\' OR hostname LIKE ? "
                         "ESCAPE '\\' OR username LIKE ? ESCAPE '\\' "
                         "OR tags LIKE ? ESCAPE '\\' OR notes LIKE ? "
                         "ESCAPE '\\')")
            args += [_like(params["q"])] * 5
        sql = "SELECT * FROM connections"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY name COLLATE NOCASE"
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            rows = visible_connections(c, user, c.execute(sql, args).fetchall())
            fav_ids = user_favourite_ids(c, user)
            if params.get("favourite") in ("1", "true"):
                rows = [r for r in rows if r["id"] in fav_ids]
            rows.sort(key=lambda r: (r["id"] not in fav_ids,
                                     (r["name"] or "").lower()))
            connections = [public_connection(c, r, user) for r in rows]
            folders = [public_folder(c, r, user) for r in visible_folders(
                c, user, c.execute("SELECT * FROM folders ORDER BY name")
                .fetchall())]
        self.send_json(200, {"ok": True, "connections": connections,
                             "folders": folders})

    def api_connections_export(self, params):
        """Per-user CSV export (1.2.2, Manage -> Import / Export).

        scope=mine: only connections the user created.
        scope=visible (default): own + linked + visible-to-all —
        exactly what the tree shows them, never anyone else's
        private hosts. scope=all: Super Admin only. Credentials
        and passwords are never exported."""
        scope = str(params.get("scope") or "visible").lower()
        if scope not in ("mine", "visible", "all"):
            raise ApiError(400, "scope must be mine, visible or all")
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            if scope == "all" and not is_super_admin(user):
                raise ApiError(403, "Exporting all connections is "
                                    "Super Admin only")
            rows = c.execute(
                "SELECT * FROM connections ORDER BY name COLLATE NOCASE"
            ).fetchall()
            if scope == "mine":
                rows = [r for r in rows
                        if r["created_by"] == user["username"]]
            elif scope == "visible":
                rows = visible_connections(c, user, rows)
            folders = {r["id"]: r["name"] for r in visible_folders(
                c, user, c.execute("SELECT * FROM folders").fetchall())}
            fav_ids = user_favourite_ids(c, user)
            audit(c, user["username"], "connections.export", scope,
                  f"{len(rows)} connection(s), scope={scope} "
                  "(no credentials)", self.client_ip())
            c.commit()
        import csv as _csv
        import io as _io
        buf = _io.StringIO()
        writer = _csv.writer(buf)
        writer.writerow(["name", "protocol", "hostname", "port",
                         "username", "domain", "folder", "tags",
                         "favourite", "owner"])
        for r in rows:
            writer.writerow([
                r["name"], r["protocol"], r["hostname"], r["port"],
                r["username"], r["domain"],
                folders.get(r["folder_id"], ""),
                ";".join(t for t in (r["tags"] or "").split(",") if t),
                "yes" if r["id"] in fav_ids else "no",
                r["created_by"]])
        self.send_bytes(
            200, buf.getvalue().encode(), "text/csv; charset=utf-8",
            {"Content-Disposition":
             'attachment; filename="mosgate-connections.csv"'})

    def _validate_connection(self, c, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 120,
                    required=True)
        protocol = _str(body.get("protocol", existing.get("protocol")),
                        "protocol", 16, required=True).lower()
        if protocol not in PROTOCOLS:
            raise ApiError(400, "protocol must be rdp, ssh, vnc or telnet")
        hostname = _str(body.get("hostname", existing.get("hostname")),
                        "hostname", 253, required=True)
        if not valid_hostname(hostname):
            raise ApiError(400, "hostname must be a host name or IP address "
                                "(no scheme, port or spaces)")
        if "port" in body and body["port"] not in (None, ""):
            port = _int_range(body["port"], 1, 65535, "port")
        elif existing.get("port") and body.get("protocol") in (None,
                                                               protocol):
            port = existing["port"]
        else:
            port = DEFAULT_PORTS[protocol]
        folder_id = _optional_id(
            c, "folders", body.get("folder_id", existing.get("folder_id")),
            "folder_id")
        credential_id = _optional_id(
            c, "credentials",
            body.get("credential_id", existing.get("credential_id")),
            "credential_id")
        options = body.get("options", _json_obj(existing.get("options_json")))
        options = validate_options(options)
        if isinstance(body.get("policy"), dict):
            merged = dict(options.get("policy") or {})
            merged.update(validate_policy(body["policy"]))
            options["policy"] = merged
        tags = normalise_tags(body.get("tags", existing.get("tags", "")))
        return {"name": name, "protocol": protocol, "hostname": hostname,
                "port": port, "folder_id": folder_id,
                "credential_id": credential_id, "options": options,
                "tags": tags,
                "username": _str(body.get("username",
                                          existing.get("username", "")),
                                 "username", 200),
                "domain": _str(body.get("domain",
                                        existing.get("domain", "")),
                               "domain", 200),
                "favourite": (_bool(body.get("favourite"), "favourite")
                              if body.get("favourite") is not None
                              else None),
                "notes": _str(body.get("notes", existing.get("notes", "")),
                              "notes", 2000)}

    def api_connections_create(self):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            perms = require_create(c, user, "connection")
            check_own_cap(c, user, "connection", perms)
            v = self._validate_connection(c, body)
            check_parent_folder(c, user, perms, v["folder_id"],
                                "connection")
            if v["credential_id"] and not can_access_credential(
                    c, user, v["credential_id"]):
                raise ApiError(404, "credential not found")
            cur = c.execute(
                "INSERT INTO connections(folder_id,name,protocol,hostname,"
                "port,username,domain,credential_id,tags,favourite,notes,"
                "options_json,created_by,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (v["folder_id"], v["name"], v["protocol"], v["hostname"],
                 v["port"], v["username"], v["domain"], v["credential_id"],
                 ",".join(v["tags"]), 0, v["notes"],
                 json.dumps(v["options"]), user["username"], now_iso()))
            if v["favourite"]:
                set_user_favourite(c, user, cur.lastrowid, True)
            apply_assignment_fields(c, user, "connection", cur.lastrowid, body, self.client_ip(),
                                    body.get("name") or "")
            audit(c, user["username"], "connection.create", v["name"],
                  f"{v['protocol']} {v['hostname']}:{v['port']} "
                  f"owner {user['username']}",
                  self.client_ip(), protocol=v["protocol"],
                  host=v["hostname"])
            conn = public_connection(c, c.execute(
                "SELECT * FROM connections WHERE id=?",
                (cur.lastrowid,)).fetchone(), user)
            c.commit()
        self.send_json(201, {"ok": True, "connection": conn})

    def api_connections_get(self, connection_id):
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            conn = public_connection(c, row, user)
            hist_sql = ("SELECT * FROM sessions WHERE connection_id=?")
            hist_args = [connection_id]
            if not is_super_admin(user) and \
                    "sessions.manage" not in user_permissions(c, user):
                hist_sql += " AND user_id=?"
                hist_args.append(user["id"])
            hist_sql += " ORDER BY created_epoch DESC LIMIT 20"
            history = [public_session(
                r, include_recording=is_super_admin(user))
                for r in c.execute(hist_sql, hist_args)]
        self.send_json(200, {"ok": True, "connection": conn,
                             "history": history})

    def api_connections_update(self, connection_id):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            if not can_edit_object(c, user, "connection", row):
                raise ApiError(403, "This connection belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — you can connect to it, "
                                      "but only its owner or an "
                                      "administrator can change it")
            perms = user_permissions(c, user)
            v = self._validate_connection(c, body, dict(row))
            if v["folder_id"] != row["folder_id"]:
                check_parent_folder(c, user, perms, v["folder_id"],
                                    "connection")
            if v["credential_id"] and \
                    v["credential_id"] != row["credential_id"] and \
                    not can_access_credential(c, user,
                                              v["credential_id"]):
                raise ApiError(404, "credential not found")
            if not v["credential_id"] and row["credential_id"] and \
                    not can_access_credential(c, user,
                                              row["credential_id"]):
                # Editor cannot see the linked credential: saving
                # must not silently clear it.
                v["credential_id"] = row["credential_id"]
            c.execute(
                "UPDATE connections SET folder_id=?, name=?, protocol=?, "
                "hostname=?, port=?, username=?, domain=?, credential_id=?, "
                "tags=?, notes=?, options_json=? WHERE id=?",
                (v["folder_id"], v["name"], v["protocol"], v["hostname"],
                 v["port"], v["username"], v["domain"], v["credential_id"],
                 ",".join(v["tags"]), v["notes"],
                 json.dumps(v["options"]), connection_id))
            if v["favourite"] is not None:
                set_user_favourite(c, user, connection_id,
                                   v["favourite"])
            apply_assignment_fields(c, user, "connection",
                                    connection_id, body,
                                    self.client_ip(), v["name"])
            audit(c, user["username"], "connection.update", v["name"],
                  f"{v['protocol']} {v['hostname']}:{v['port']} "
                  f"owner {row['created_by']}",
                  self.client_ip(), protocol=v["protocol"],
                  host=v["hostname"])
            conn = public_connection(c, c.execute(
                "SELECT * FROM connections WHERE id=?",
                (connection_id,)).fetchone(), user)
            c.commit()
        self.send_json(200, {"ok": True, "connection": conn})

    def api_connections_delete(self, connection_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required to delete a "
                                "connection")
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            perms = user_permissions(c, user)
            if not (is_super_admin(user)
                    or "connections.delete" in perms
                    or ("connections.create.own" in perms
                        and is_owner(user, row))):
                raise ApiError(403, "This connection belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — only its owner or an "
                                      "administrator can delete it")
            c.execute("DELETE FROM assignments WHERE "
                      "object_type='connection' AND object_id=?",
                      (connection_id,))
            c.execute("DELETE FROM user_favourites WHERE "
                      "connection_id=?", (connection_id,))
            c.execute("DELETE FROM connections WHERE id=?", (connection_id,))
            audit(c, user["username"], "connection.delete", row["name"],
                  f"{row['protocol']} {row['hostname']}:{row['port']} "
                  f"owner {row['created_by']}",
                  self.client_ip(), severity="critical",
                  protocol=row["protocol"], host=row["hostname"])
            c.commit()
        self.send_json(200, {"ok": True})

    def api_connections_bulk(self):
        body = self.body()
        ids = body.get("ids") or []
        action = _str(body.get("action"), "action", 32, required=True)
        if not isinstance(ids, list) or not ids or len(ids) > 500:
            raise ApiError(400, "ids must be a non-empty list (max 500)")
        ids = [_int_range(i, 1, 10 ** 9, "id") for i in ids]
        if action not in ("tag", "untag", "move", "favourite",
                          "unfavourite", "health"):
            raise ApiError(400, "action must be tag, untag, move, favourite, "
                                "unfavourite or health")
        results = []
        with connect() as c:
            user = self.require_user(c)
            perms = user_permissions(c, user)
            if action in ("health", "favourite", "unfavourite"):
                if "connections.view" not in perms:
                    raise ApiError(403, "Permission required: "
                                        "connections.view")
            elif not (is_super_admin(user)
                      or "connections.manage" in perms
                      or "connections.create.own" in perms):
                raise ApiError(403, "Permission required: "
                                    "connections.create.own (or "
                                    "connections.manage)")
            folder_id = None
            if action == "move":
                folder_id = _optional_id(
                    c, "folders",
                    body.get("folder_id", body.get("value")),
                    "folder_id")
                check_parent_folder(c, user, perms, folder_id,
                                    "connection")
            tags = normalise_tags(body.get("tag") or body.get("tags")
                                  or (body.get("value")
                                      if action in ("tag", "untag")
                                      else None))
            if action in ("tag", "untag") and not tags:
                raise ApiError(400, "tag is required")
            for connection_id in ids:
                row = c.execute("SELECT * FROM connections WHERE id=?",
                                (connection_id,)).fetchone()
                if not row or not can_access_connection(c, user, row):
                    results.append({"id": connection_id, "ok": False,
                                    "error": "not found"})
                    continue
                if action in ("tag", "untag", "move") and not (
                        is_super_admin(user)
                        or "connections.manage" in perms
                        or is_owner(user, row)):
                    results.append({"id": connection_id, "ok": False,
                                    "error": "not your connection"})
                    continue
                if action == "health":
                    status, ms = check_connection_health(
                        c, row, actor=user["username"], ip=self.client_ip())
                    results.append({"id": connection_id, "ok": True,
                                    "health_status": status,
                                    "health_ms": ms})
                elif action == "move":
                    c.execute("UPDATE connections SET folder_id=? WHERE id=?",
                              (folder_id, connection_id))
                    results.append({"id": connection_id, "ok": True})
                elif action in ("favourite", "unfavourite"):
                    set_user_favourite(c, user, connection_id,
                                       action == "favourite")
                    results.append({"id": connection_id, "ok": True})
                else:
                    current = normalise_tags(row["tags"])
                    if action == "tag":
                        current += [t for t in tags if t not in current]
                    else:
                        current = [t for t in current if t not in tags]
                    c.execute("UPDATE connections SET tags=? WHERE id=?",
                              (",".join(current), connection_id))
                    results.append({"id": connection_id, "ok": True,
                                    "tags": current})
            audit(c, user["username"], "connection.bulk", action,
                  f"{len(ids)} connection(s)", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True, "action": action,
                             "results": results})

    def api_connection_health(self, connection_id):
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            status, ms = check_connection_health(
                c, row, actor=user["username"], ip=self.client_ip())
            conn = public_connection(c, c.execute(
                "SELECT * FROM connections WHERE id=?",
                (connection_id,)).fetchone(), user)
            c.commit()
        self.send_json(200, {"ok": True, "health_status": status,
                             "health_ms": ms, "connection": conn})

    def api_connection_wol(self, connection_id):
        with connect() as c:
            user = self.require_perm(c, "connections.view")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            mac = _json_obj(row["options_json"]).get("mac") or \
                (self.body().get("mac") or "")
            if not mac:
                raise ApiError(400, "no MAC address in this connection's "
                                    "options — add one to use Wake-on-LAN")
            try:
                send_wol_packet(mac)
            except ApiError:
                raise
            except OSError as exc:
                raise ApiError(502, f"Wake-on-LAN send failed: {exc}")
            audit(c, user["username"], "connection.wol", row["name"],
                  f"magic packet to {mac}", self.client_ip(),
                  protocol=row["protocol"], host=row["hostname"])
            c.commit()
        self.send_json(200, {"ok": True, "mac": mac})

    # -- vault
    def api_credentials_list(self):
        with connect() as c:
            user = self.require_user(c)
            perms = user_permissions(c, user)
            if not (is_super_admin(user)
                    or {"vault.view", "vault.manage",
                        "vault.create.own"} & set(perms)):
                raise ApiError(403, "Permission required: vault.view")
            rows = [r for r in c.execute(
                "SELECT * FROM credentials ORDER BY name").fetchall()
                if can_access_credential(c, user, r["id"])]
            credentials = [public_credential(r, c, user) for r in rows]
        self.send_json(200, {"ok": True, "credentials": credentials})

    def _validate_credential(self, body, existing=None):
        existing = existing or {}
        name = _str(body.get("name", existing.get("name")), "name", 120,
                    required=True)
        kind = _str(body.get("kind", existing.get("kind", "password")),
                    "kind", 16).lower()
        if kind not in ("password", "ssh_key"):
            raise ApiError(400, "kind must be password or ssh_key")
        secret = body.get("secret")
        if secret is not None and not isinstance(secret, str):
            raise ApiError(400, "secret must be text")
        if secret and len(secret) > 65536:
            raise ApiError(400, "secret is too long")
        passphrase = body.get("passphrase")
        if passphrase is not None and not isinstance(passphrase, str):
            raise ApiError(400, "passphrase must be text")
        return {"name": name, "kind": kind,
                "username": _str(body.get("username",
                                          existing.get("username", "")),
                                 "username", 200),
                "notes": _str(body.get("notes", existing.get("notes", "")),
                              "notes", 2000),
                "secret": secret, "passphrase": passphrase}

    def api_credentials_create(self):
        body = self.body()
        v = self._validate_credential(body)
        if not v["secret"]:
            raise ApiError(400, "secret is required")
        with connect() as c:
            user = self.require_user(c)
            perms = require_create(c, user, "credential")
            check_own_cap(c, user, "credential", perms)
            cur = c.execute(
                "INSERT INTO credentials(name,kind,username,secret_enc,"
                "passphrase_enc,notes,created_by,created_at,rotated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (v["name"], v["kind"], v["username"],
                 encrypt_secret(v["secret"]),
                 encrypt_secret(v["passphrase"] or ""), v["notes"],
                 user["username"], now_iso(), now_iso()))
            apply_assignment_fields(c, user, "credential", cur.lastrowid, body, self.client_ip(),
                                    body.get("name") or "")
            audit(c, user["username"], "vault.create", v["name"],
                  f"kind {v['kind']} owner {user['username']}",
                  self.client_ip(), severity="warn")
            cred = public_credential(c.execute(
                "SELECT * FROM credentials WHERE id=?",
                (cur.lastrowid,)).fetchone(), c, user)
            c.commit()
        self.send_json(201, {"ok": True, "credential": cred})

    def api_credentials_update(self, credential_id):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM credentials WHERE id=?",
                            (credential_id,)).fetchone()
            if not row or not can_access_credential(c, user, credential_id):
                raise ApiError(404, "credential not found")
            if not can_edit_object(c, user, "credential", row):
                raise ApiError(403, "This credential belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — you can use it on hosts "
                                      "you can access, but only its "
                                      "owner or an administrator can "
                                      "change or rotate it")
            v = self._validate_credential(body, dict(row))
            secret_enc = encrypt_secret(v["secret"]) if v["secret"] \
                else row["secret_enc"]  # blank secret keeps existing
            passphrase_enc = encrypt_secret(v["passphrase"]) \
                if v["passphrase"] else row["passphrase_enc"]
            rotated = now_iso() if v["secret"] else row["rotated_at"]
            apply_assignment_fields(c, user, "credential", credential_id, body, self.client_ip(),
                                    body.get("name") or "")
            c.execute("UPDATE credentials SET name=?, kind=?, username=?, "
                      "secret_enc=?, passphrase_enc=?, notes=?, "
                      "rotated_at=? WHERE id=?",
                      (v["name"], v["kind"], v["username"], secret_enc,
                       passphrase_enc, v["notes"], rotated, credential_id))
            audit(c, user["username"], "vault.update", v["name"],
                  ("secret rotated" if v["secret"]
                   else "metadata updated")
                  + f" owner {row['created_by']}",
                  self.client_ip(), severity="warn")
            cred = public_credential(c.execute(
                "SELECT * FROM credentials WHERE id=?",
                (credential_id,)).fetchone(), c, user)
            c.commit()
        self.send_json(200, {"ok": True, "credential": cred})

    def api_credentials_delete(self, credential_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required to delete a "
                                "credential")
        force = _bool(body.get("force"), "force")
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM credentials WHERE id=?",
                            (credential_id,)).fetchone()
            if not row or not can_access_credential(c, user, credential_id):
                raise ApiError(404, "credential not found")
            if not can_edit_object(c, user, "credential", row):
                raise ApiError(403, "This credential belongs to "
                                    + (row["created_by"] or "another "
                                       "user")
                                    + " — only its owner or an "
                                      "administrator can delete it")
            if force and not is_super_admin(user) and \
                    "vault.manage" not in user_permissions(c, user):
                # Force-clearing must not strip the credential from
                # other users' hosts/folders.
                foreign = c.execute(
                    "SELECT (SELECT COUNT(*) FROM connections WHERE "
                    "credential_id=? AND created_by<>?) + "
                    "(SELECT COUNT(*) FROM folders WHERE "
                    "credential_id=? AND created_by<>?)",
                    (credential_id, user["username"], credential_id,
                     user["username"])).fetchone()[0]
                if foreign:
                    raise ApiError(409, "This credential is used by "
                                        "items belonging to other "
                                        "users — a Super Admin must "
                                        "delete it")
            refs = c.execute(
                "SELECT (SELECT COUNT(*) FROM connections WHERE "
                "credential_id=?) + (SELECT COUNT(*) FROM folders WHERE "
                "credential_id=?)", (credential_id, credential_id)) \
                .fetchone()[0]
            if refs and not force:
                raise ApiError(409, f"credential is in use by {refs} "
                                    "connection(s)/folder(s) — pass "
                                    "force:true to delete anyway")
            if refs:
                c.execute("UPDATE connections SET credential_id=NULL WHERE "
                          "credential_id=?", (credential_id,))
                c.execute("UPDATE folders SET credential_id=NULL WHERE "
                          "credential_id=?", (credential_id,))
            c.execute("DELETE FROM assignments WHERE "
                      "object_type='credential' AND object_id=?",
                      (credential_id,))
            c.execute("DELETE FROM credentials WHERE id=?", (credential_id,))
            audit(c, user["username"], "vault.delete", row["name"],
                  (f"{refs} reference(s) cleared " if refs else "")
                  + f"owner {row['created_by']}",
                  self.client_ip(), severity="critical")
            c.commit()
        self.send_json(200, {"ok": True})

    # -- import (1.1.2): mRemoteNG XML / CSV / .rdp
    def _import_parse(self, c, user, body):
        require_create(c, user, "connection")
        items = parse_import_files(import_files_from_body(body),
                                   str(body.get("format") or "auto")
                                   .lower())
        return mark_import_duplicates(c, user, items)

    def api_import_preview(self):
        body = self.body()
        with connect() as c:
            user = self.require_user(c)
            items = self._import_parse(c, user, body)
            counts = {}
            for i in items:
                counts[i["status"]] = counts.get(i["status"], 0) + 1
            folders = sorted({"/".join(i["folder_path"])
                              for i in items if i["folder_path"]})
        self.send_json(200, {
            "ok": True,
            "items": [public_import_item(i) for i in items],
            "counts": counts, "folders": folders,
            "has_passwords": any(i["password"] for i in items),
            "password_note": "mRemoteNG passwords are encrypted "
                             "with its master password and are "
                             "never imported. CSV passwords are "
                             "only imported if you tick the vault "
                             "option on confirm."})

    def api_import_confirm(self):
        body = self.body()
        dedupe = str(body.get("dedupe") or "skip").lower()
        if dedupe not in ("skip", "import", "update"):
            raise ApiError(400, "dedupe must be skip, import or "
                                "update")
        import_passwords = _bool(body.get("import_passwords"),
                                 "import_passwords")
        username_creds = _bool(body.get("username_credentials"),
                               "username_credentials")
        with connect() as c:
            user = self.require_user(c)
            perms = require_create(c, user, "connection")
            items = self._import_parse(c, user, body)
            if any(i["folder_path"] for i in items):
                require_create(c, user, "folder")
            if (import_passwords or username_creds):
                require_create(c, user, "credential")
            dest_id = _optional_id(c, "folders",
                                   body.get("destination_folder_id"),
                                   "destination_folder_id")
            check_parent_folder(c, user, perms, dest_id,
                                "connection")
            if body.get("assignments") is not None or \
                    body.get("visible_to_all") is not None:
                if "assignments.manage" not in perms and \
                        not is_super_admin(user):
                    raise ApiError(
                        403, "Sharing imported items (linking / "
                             "Visible to all) needs the "
                             "assignments permission")
            # Quota pre-check: nothing is created if it would bust
            # the self-service cap.
            to_create = [i for i in items if i["status"] == "new"
                         or (i["status"] == "duplicate"
                             and dedupe == "import")]
            if not is_super_admin(user) and \
                    "connections.manage" not in perms:
                own = c.execute(
                    "SELECT COUNT(*) FROM connections WHERE "
                    "created_by=?", (user["username"],)).fetchone()[0]
                if own + len(to_create) > MAX_OWN_OBJECTS:
                    raise ApiError(
                        409, f"Import would take you to "
                             f"{own + len(to_create)} own "
                             f"connections (limit "
                             f"{MAX_OWN_OBJECTS}) — nothing "
                             "imported")
            folder_cache = {}

            def ensure_folder(path):
                parent = dest_id
                key = []
                for part in path:
                    key.append(part)
                    cache_key = (dest_id, tuple(
                        x.lower() for x in key))
                    if cache_key in folder_cache:
                        parent = folder_cache[cache_key]
                        continue
                    row = None
                    for r in c.execute(
                            "SELECT * FROM folders WHERE name=? "
                            "AND parent_id IS ?",
                            (part, parent)).fetchall() \
                            if parent is None else c.execute(
                            "SELECT * FROM folders WHERE name=? "
                            "AND parent_id=?",
                            (part, parent)).fetchall():
                        if is_super_admin(user) or \
                                is_owner(user, r) or \
                                can_access_folder(c, user, r["id"]):
                            row = r
                            break
                    if row is None:
                        parent = c.execute(
                            "INSERT INTO folders(parent_id,name,"
                            "policy_json,created_by,created_at) "
                            "VALUES(?,?,'{}',?,?)",
                            (parent, part, user["username"],
                             now_iso())).lastrowid
                        created_folders.append(parent)
                    else:
                        if not is_super_admin(user) and \
                                "folders.manage" not in perms and \
                                not is_owner(user, row):
                            raise ApiError(
                                403, "Import folder path collides "
                                     "with a folder belonging to "
                                     "another user")
                        parent = row["id"]
                    folder_cache[cache_key] = parent
                return parent

            created, updated, skipped = [], [], []
            created_folders = []
            for item in items:
                if item["status"] in ("unsupported", "invalid"):
                    skipped.append({"name": item["name"],
                                    "status": item["status"],
                                    "reason": item["reason"]})
                    continue
                if item["status"] == "duplicate" and \
                        dedupe == "skip":
                    skipped.append({"name": item["name"],
                                    "status": "duplicate",
                                    "reason": "skipped duplicate"})
                    continue
                folder_id = ensure_folder(item["folder_path"])
                credential_id = None
                if item["password"] and import_passwords:
                    credential_id = c.execute(
                        "INSERT INTO credentials(name,kind,"
                        "username,secret_enc,passphrase_enc,notes,"
                        "created_by,created_at,rotated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (item["name"] + " (imported)", "password",
                         item["username"],
                         encrypt_secret(item["password"]),
                         encrypt_secret(""),
                         "Imported from CSV", user["username"],
                         now_iso(), now_iso())).lastrowid
                elif username_creds and item["username"]:
                    credential_id = c.execute(
                        "INSERT INTO credentials(name,kind,"
                        "username,secret_enc,passphrase_enc,notes,"
                        "created_by,created_at,rotated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (item["name"] + " (imported)", "password",
                         item["username"], encrypt_secret(""),
                         encrypt_secret(""),
                         "Imported username only — add the secret "
                         "in the vault", user["username"],
                         now_iso(), now_iso())).lastrowid
                if item["status"] == "duplicate" and \
                        dedupe == "update":
                    existing_id = item.get("_existing_id")
                    row = c.execute(
                        "SELECT * FROM connections WHERE id=?",
                        (existing_id,)).fetchone() \
                        if existing_id else None
                    if not row or not (is_super_admin(user)
                                       or is_owner(user, row)):
                        skipped.append(
                            {"name": item["name"],
                             "status": "duplicate",
                             "reason": "existing connection is "
                                       "not yours to update"})
                        continue
                    c.execute(
                        "UPDATE connections SET folder_id=?, "
                        "port=?, username=?, domain=?, tags=?, "
                        "notes=? WHERE id=?",
                        (folder_id, item["port"], item["username"],
                         item["domain"], ",".join(item["tags"]),
                         item["notes"], existing_id))
                    if credential_id:
                        c.execute(
                            "UPDATE connections SET "
                            "credential_id=? WHERE id=?",
                            (credential_id, existing_id))
                    updated.append(item["name"])
                    continue
                conn_id = c.execute(
                    "INSERT INTO connections(folder_id,name,"
                    "protocol,hostname,port,username,domain,"
                    "credential_id,tags,favourite,notes,"
                    "options_json,created_by,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,0,?,'{}',?,?)",
                    (folder_id, item["name"], item["protocol"],
                     item["hostname"], item["port"],
                     item["username"], item["domain"],
                     credential_id, ",".join(item["tags"]),
                     item["notes"], user["username"],
                     now_iso())).lastrowid
                created.append(conn_id)
                if body.get("assignments") is not None or \
                        body.get("visible_to_all") is not None:
                    apply_assignment_fields(
                        c, user, "connection", conn_id, body,
                        self.client_ip(), item["name"])
            if body.get("assignments") is not None or \
                    body.get("visible_to_all") is not None:
                for fid in created_folders:
                    apply_assignment_fields(
                        c, user, "folder", fid, body,
                        self.client_ip(), "imported folder")
            audit(c, user["username"], "connection.import",
                  f"{len(created)} created",
                  f"owner {user['username']}; {len(updated)} "
                  f"updated; {len(skipped)} skipped; dedupe "
                  f"{dedupe}", self.client_ip(), severity="warn")
            c.commit()
        self.send_json(201, {"ok": True, "created": len(created),
                             "updated": len(updated),
                             "skipped": skipped,
                             "folders_created":
                             len(created_folders)})

    def api_import_template(self):
        with connect() as c:
            self.require_perm(c, "connections.view")
        self.send_bytes(200, IMPORT_CSV_TEMPLATE,
                        "text/csv; charset=utf-8",
                        {"Content-Disposition":
                         "attachment; "
                         "filename=mosgate-import-template.csv"})


    # -- sessions
    def api_sessions_create(self):
        body = self.body()
        connection_id = _int_range(body.get("connection_id"), 1, 10 ** 9,
                                   "connection_id")
        width = _int_range(body.get("width", 1280), 320, 7680, "width")
        height = _int_range(body.get("height", 720), 200, 4320, "height")
        timezone_name = _str(body.get("timezone") or "UTC", "timezone", 64)
        if not _TIMEZONE_RE.match(timezone_name):
            raise ApiError(400, "timezone is not a valid IANA name")
        with connect() as c:
            user = self.require_perm(c, "sessions.connect")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (connection_id,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            # Expire stale pending sessions before counting the limit.
            c.execute("UPDATE sessions SET status='failed', ended_at=?, "
                      "detail='tunnel token expired before connect' WHERE "
                      "status='pending' AND tunnel_expires_at<?",
                      (now_iso(), now_ts()))
            active = c.execute(
                "SELECT COUNT(*) FROM sessions WHERE user_id=? AND "
                "status IN ('active','pending')", (user["id"],)).fetchone()[0]
            if active >= MAX_SESSIONS_PER_USER:
                raise ApiError(429, f"Session limit reached (max "
                                    f"{MAX_SESSIONS_PER_USER} per user) — "
                                    "disconnect a session first")
            eff = effective_connection(c, row)
            if eff["credential_id"] and not c.execute(
                    "SELECT 1 FROM credentials WHERE id=?",
                    (eff["credential_id"],)).fetchone():
                raise ApiError(409, "the effective vault credential no "
                                    "longer exists")
            session_id = uuid.uuid4().hex
            token = secrets.token_urlsafe(32)
            recording = recording_enabled_for_user(user)
            c.execute(
                "INSERT INTO sessions(id,user_id,username,connection_id,"
                "connection_name,hostname,protocol,started_at,status,"
                "recording_name,recording_enabled,client_ip,width,height,"
                "timezone,tunnel_token_hash,tunnel_expires_at,"
                "created_epoch) "
                "VALUES(?,?,?,?,?,?,?,?, 'pending',?,?,?,?,?,?,?,?,?)",
                (session_id, user["id"], user["username"], connection_id,
                 row["name"], row["hostname"], row["protocol"], now_iso(),
                 session_id if recording else "", 1 if recording else 0,
                 self.client_ip(), width, height, timezone_name,
                 hashlib.sha256(token.encode()).hexdigest(),
                 now_ts() + TUNNEL_TOKEN_TTL_S, now_ts()))
            audit(c, user["username"], "session.request", row["name"],
                  f"{row['protocol']} session requested ("
                  + ("recorded" if recording else
                     "not recorded — Super Admin default") + ")",
                  self.client_ip(), protocol=row["protocol"],
                  host=row["hostname"])
            c.commit()
        # Frontend: new Guacamole.WebSocketTunnel(ws_url) then
        # tunnel.connect(connect_data). Token is one-time, short-lived.
        self.send_json(201, {
            "ok": True, "session_id": session_id, "tunnel_token": token,
            "ws_url": f"/ws/session/{session_id}",
            "connect_data": f"token={urllib.parse.quote(token)}",
            "protocol": row["protocol"], "connection_id": connection_id,
            "connection_name": row["name"], "recording": recording,
            "rdp_quality": eff.get("rdp_quality", "efficient"),
            "adaptive_quality": bool(eff.get("adaptive_quality")),
            "expires_in_s": TUNNEL_TOKEN_TTL_S})

    def api_sessions_list(self, params):
        where, args = [], []
        if params.get("status"):
            where.append("status=?")
            args.append(params["status"])
        if params.get("user"):
            where.append("username=?")
            args.append(params["user"])
        if params.get("connection_id"):
            where.append("connection_id=?")
            args.append(_int_range(params["connection_id"], 1, 10 ** 9,
                                   "connection_id"))
        page, per = parse_pagination(params)
        with connect() as c:
            user = self.require_perm(c, "sessions.view")
            if not is_super_admin(user) and \
                    "sessions.manage" not in user_permissions(c, user):
                where.append("user_id=?")
                args.append(user["id"])
            sql_where = (" WHERE " + " AND ".join(where)) if where else ""
            all_rows = c.execute(
                f"SELECT * FROM sessions{sql_where} ORDER BY "
                "created_epoch DESC", args).fetchall()
            if not is_super_admin(user):
                vis_ids = {r["id"] for r in visible_connections(
                    c, user,
                    c.execute("SELECT * FROM connections").fetchall())}
                all_rows = [r for r in all_rows
                            if r["connection_id"] in vis_ids]
            total = len(all_rows)
            rows = all_rows[(page - 1) * per:(page - 1) * per + per]
        items = [public_session(r, include_recording=is_super_admin(user))
                 for r in rows]
        self.send_json(200, {"ok": True, "total": total, "page": page,
                             "per": per, "sessions": items, "items": items})

    def api_session_perf(self, session_id):
        """Store browser-measured perf for own session (1.3.0).
        Super Admin sees all via sessions list/reports; users own."""
        body = self.body()
        perf = sanitise_perf(body)
        with connect() as c:
            user = self.require_user(c)
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row or (row["user_id"] != user["id"]
                           and not is_super_admin(user)):
                raise ApiError(404, "session not found")
            c.execute("UPDATE sessions SET perf_json=? WHERE id=?",
                      (json.dumps(perf), session_id))
            for e in perf.get("adaptive_events", []):
                audit(c, user["username"], "session.adaptive",
                      row["connection_name"],
                      f"resolution scale {e['scale']}"
                      + (f" at RTT {e['rtt_ms']} ms"
                         if e.get("rtt_ms") is not None else ""),
                      self.client_ip(), protocol=row["protocol"],
                      host=row["hostname"])
            c.commit()
        self.send_json(200, {"ok": True, "perf": perf})

    def api_sessions_end(self, session_id):
        body = self.body()
        if not _bool(body.get("confirm", True), "confirm"):
            raise ApiError(400, "confirm:true is required")
        with connect() as c:
            user = self.require_perm(c, "sessions.view")
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row:
                raise ApiError(404, "session not found")
            if row["user_id"] != user["id"] and not is_super_admin(user) \
                    and "sessions.manage" not in user_permissions(c, user):
                raise ApiError(403, "You can only end your own sessions")
            if row["status"] == "pending":
                c.execute("UPDATE sessions SET status='ended', ended_at=?, "
                          "detail='cancelled before connect', "
                          "tunnel_token_hash='' WHERE id=?",
                          (now_iso(), session_id))
                audit(c, user["username"], "session.end",
                      row["connection_name"], "pending session cancelled",
                      self.client_ip(), protocol=row["protocol"],
                      host=row["hostname"])
                c.commit()
                return self.send_json(200, {"ok": True, "ended": True})
            if row["status"] != "active":
                return self.send_json(200, {"ok": True, "ended": False,
                                            "status": row["status"]})
            audit(c, user["username"], "session.force_end",
                  row["connection_name"], "force-ended by " + user["username"],
                  self.client_ip(), severity="warn",
                  protocol=row["protocol"], host=row["hostname"])
            c.commit()
        with _active_lock:
            entry = _active_tunnels.get(session_id)
        if entry:
            for sock in entry:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        self.send_json(200, {"ok": True, "ended": True})

    # -- audit / recordings / reports
    def _audit_where(self, params):
        where, args = [], []
        if params.get("from"):
            where.append("ts>=?")
            args.append(params["from"])
        if params.get("to"):
            where.append("ts<=?")
            args.append(params["to"])
        if params.get("user") or params.get("username"):
            where.append("username=?")
            args.append(params.get("user") or params.get("username"))
        if params.get("host"):
            where.append("(host LIKE ? ESCAPE '\\' OR obj LIKE ? "
                         "ESCAPE '\\')")
            args += [_like(params["host"])] * 2
        if params.get("protocol"):
            where.append("protocol=?")
            args.append(params["protocol"].lower())
        if params.get("severity"):
            if params["severity"] not in ("info", "warn", "critical"):
                raise ApiError(400, "severity must be info, warn or critical")
            where.append("severity=?")
            args.append(params["severity"])
        if params.get("action"):
            where.append("action LIKE ? ESCAPE '\\'")
            args.append(_like(params["action"]))
        if params.get("q"):
            where.append("(action LIKE ? ESCAPE '\\' OR obj LIKE ? "
                         "ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR "
                         "username LIKE ? ESCAPE '\\' OR host LIKE ? "
                         "ESCAPE '\\')")
            args += [_like(params["q"])] * 5
        return ((" WHERE " + " AND ".join(where)) if where else ""), args

    def api_audit_list(self, params):
        page, per = parse_pagination(params)
        where, args = self._audit_where(params)
        with connect() as c:
            user = self.require_perm(c, "audit.view")
            all_rows = c.execute(
                f"SELECT * FROM audit{where} ORDER BY id DESC LIMIT 5000",
                args).fetchall()
            visible = [r for r in all_rows
                       if audit_visible_to(c, user, r)]
            total = len(visible)
            rows = visible[(page - 1) * per:(page - 1) * per + per]
        items = [public_audit(r) for r in rows]
        self.send_json(200, {"ok": True, "total": total, "page": page,
                             "per": per, "audit": items, "items": items})

    def api_audit_export(self, params):
        where, args = self._audit_where(params)
        with connect() as c:
            user = self.require_perm(c, "audit.view")
            rows = [r for r in c.execute(
                f"SELECT * FROM audit{where} ORDER BY id DESC LIMIT 10000",
                args).fetchall() if audit_visible_to(c, user, r)]
            audit(c, user["username"], "audit.export", "audit",
                  f"{len(rows)} row(s) exported as CSV", self.client_ip())
            c.commit()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["id", "ts", "username", "action", "object",
                         "detail", "severity", "protocol", "host", "ip"])
        for r in rows:
            writer.writerow([r["id"], r["ts"], r["username"], r["action"],
                             r["obj"], r["detail"], r["severity"],
                             r["protocol"], r["host"], r["ip"]])
        self.send_bytes(200, out.getvalue(), "text/csv; charset=utf-8",
                        {"Content-Disposition":
                         'attachment; filename="mosgate-audit.csv"'})

    def api_recordings_list(self, params):
        where, args = ["recording_name<>''"], []
        if params.get("user"):
            where.append("username=?")
            args.append(params["user"])
        if params.get("host"):
            where.append("(hostname LIKE ? ESCAPE '\\' OR "
                         "connection_name LIKE ? ESCAPE '\\')")
            args += [_like(params["host"])] * 2
        if params.get("protocol"):
            where.append("protocol=?")
            args.append(params["protocol"].lower())
        if params.get("from"):
            where.append("started_at>=?")
            args.append(params["from"])
        if params.get("to"):
            where.append("started_at<=?")
            args.append(params["to"])
        page, per = parse_pagination(params)
        sql_where = " WHERE " + " AND ".join(where)
        with connect() as c:
            self.require_perm(c, "recordings.view")
            total = c.execute(f"SELECT COUNT(*) FROM sessions{sql_where}",
                              args).fetchone()[0]
            rows = c.execute(f"SELECT * FROM sessions{sql_where} ORDER BY "
                             "created_epoch DESC LIMIT ? OFFSET ?",
                             (*args, per, (page - 1) * per)).fetchall()
            disk = recording_disk_usage(c)
        recordings = []
        for r in rows:
            item = public_session(r)
            raw, gz = find_recording_files(r["recording_name"])
            on_disk = raw is not None or gz is not None
            if r["recording_deleted"]:
                state = "deleted"
            elif r["status"] in ("active", "pending"):
                state = "recording"
            elif on_disk:
                state = "available"
            else:
                state = "missing"
            item["state"] = state
            item["available"] = state == "available"
            stored = sum(p.stat().st_size for p in (raw, gz) if p)
            original = item["recording_original_bytes"]
            if state == "available":
                if gz is not None and not original:
                    try:
                        _h, original = _gzip_sha256_and_size(gz)
                    except (OSError, EOFError):
                        original = stored
                elif raw is not None and gz is None:
                    original = stored
            item["recording_stored_bytes"] = stored
            item["recording_bytes"] = stored
            item["recording_original_bytes"] = original
            item["recording_compressed"] = gz is not None
            item["recording_saving_pct"] = (
                round(100.0 * (1 - stored / original), 1)
                if original and stored < original else 0.0)
            recordings.append(item)
        self.send_json(200, {
            "ok": True, "total": total, "page": page, "per": per,
            "recordings": recordings, "items": recordings,
            "recording_disk": disk, "recordings_disk": disk,
            "playback": "Play recordings in the browser from the "
                        "Recordings view, or download the raw .guac "
                        "file (Guacamole format, not MP4). Finished "
                        "recordings are gzip-compressed at rest; "
                        "sizes show stored vs original."})

    def api_recording_download(self, session_id, inline=False):
        with connect() as c:
            user = self.require_perm(c, "recordings.view")
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row or not row["recording_name"]:
                raise ApiError(404, "recording not found")
            if row["recording_deleted"]:
                raise ApiError(410, "recording deleted by retention policy")
            if row["status"] in ("active", "pending"):
                raise ApiError(409, "session still recording — "
                                    "wait for it to end")
            try:
                data = read_recording_bytes(row["recording_name"])
            except (OSError, EOFError):
                raise ApiError(500, "recording file is corrupt and "
                                    "cannot be decompressed")
            if data is None:
                raise ApiError(404, "recording file not found on disk")
            audit(c, user["username"],
                  "recording.play" if inline else "recording.download",
                  row["connection_name"],
                  f"session {session_id}, {len(data)} bytes",
                  self.client_ip(), severity="warn",
                  protocol=row["protocol"], host=row["hostname"])
            c.commit()
        disposition = "inline" if inline else "attachment"
        self.send_bytes(200, data, "application/octet-stream",
                        {"Content-Disposition":
                         f'{disposition}; filename="{session_id}.guac"'})

    def api_reports_summary(self, params):
        cfg = _report_config({"days": params.get("days") or 30})
        with connect() as c:
            user = self.require_perm(c, "reports.view")
            data = report_data(c, user, cfg)
            summary = {
                "days": cfg["days"],
                "sessions_total": data["kpis"][0]["value"],
                "sessions_failed": data["kpis"][1]["value"],
                "by_user": [{"key": x["label"], "sessions": x["value"]}
                            for x in data["series"]["sessions_user"]],
                "by_host": [{"key": x["label"], "sessions": x["value"]}
                            for x in data["series"]["sessions_host"]],
                "by_protocol": [{"key": x["label"], "sessions": x["value"]}
                                for x in
                                data["series"]["sessions_protocol"]],
                "recording_bytes": data["recording"]["stored_bytes"]
                if data["recording"] else None,
                "recording_original_bytes":
                    data["recording"]["original_bytes"]
                    if data["recording"] else None,
                "recording_disk": recording_disk_usage(c)
                if data["super_admin"] else None,
                "credentials": [public_credential(r, c, user) for r in c.execute(
                    "SELECT * FROM credentials ORDER BY rotated_at")
                    if can_access_credential(c, user, r["id"])],
                "health": {x["label"]: x["value"]
                           for x in data["series"]["health"]},
                "kpis": data["kpis"], "series": data["series"],
            }
        self.send_json(200, {"ok": True, "report": summary})

    def _report_from_body(self, perm="reports.view"):
        body = self.body()
        cfg = _report_config(body)
        with connect() as c:
            user = self.require_perm(c, perm)
            data = report_data(c, user, cfg)
            audit(c, user["username"], "report.generate", cfg["title"],
                  f"{len(cfg['sections'])} section(s), {cfg['days']}d",
                  self.client_ip())
            c.commit()
        return cfg, data

    def api_reports_preview(self):
        cfg, data = self._report_from_body()
        charts = {section: chart_svg(data["series"].get(section, []),
                                      cfg["chart_type"])
                  for section in cfg["sections"]
                  if section not in ("sessions_table", "audit_table")
                  and not (section == "recordings"
                           and not data["super_admin"])}
        self.send_json(200, {"ok": True, "config": cfg,
                             "kpis": data["kpis"],
                             "series": data["series"],
                             "charts": charts,
                             "titles": SECTION_TITLES,
                             "sessions": [
                                 {k: x.get(k) for k in
                                  ("created_at", "username",
                                   "connection_name", "protocol",
                                   "status")}
                                 for x in data["sessions"][:60]],
                             "audit": [
                                 {k: x.get(k) for k in
                                  ("ts", "username", "action", "obj",
                                   "detail", "severity")}
                                 for x in data["audit"][:60]],
                             "performance": data.get("performance"),
                             "generated_at": data["generated_at"],
                             "super_admin": data["super_admin"]})

    def api_reports_pdf(self):
        cfg, data = self._report_from_body("reports.export")
        pdf = report_pdf(data)
        self.send_bytes(200, pdf, "application/pdf",
                        {"Content-Disposition":
                         'attachment; filename="mosgate-report.pdf"'})

    def api_reports_csv(self):
        cfg, data = self._report_from_body("reports.export")
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["MosGate report", cfg["title"],
                         data["generated_at"]])
        writer.writerow([])
        writer.writerow(["KPI", "Value"])
        for kpi in data["kpis"]:
            writer.writerow([kpi["label"], kpi["value"]])
        for section in cfg["sections"]:
            if section in ("sessions_table", "audit_table"):
                continue
            if section == "recordings" and not data["super_admin"]:
                continue
            writer.writerow([])
            writer.writerow([SECTION_TITLES[section], "Value"])
            for item in data["series"].get(section, []):
                writer.writerow([item["label"], item["value"]])
        if "sessions_table" in cfg["sections"]:
            writer.writerow([])
            writer.writerow(["When", "User", "Host", "Protocol", "Status"])
            for x in data["sessions"]:
                writer.writerow([x.get("created_at"), x.get("username"),
                                 x.get("connection_name"),
                                 x.get("protocol"), x.get("status")])
        self.send_bytes(200, out.getvalue().encode(), "text/csv",
                        {"Content-Disposition":
                         'attachment; filename="mosgate-report.csv"'})

    def api_report_templates_list(self):
        with connect() as c:
            user = self.require_perm(c, "reports.view")
            rows = c.execute(
                "SELECT t.*, u.username AS owner FROM report_templates t "
                "JOIN users u ON u.id=t.user_id WHERE t.user_id=? OR "
                "t.shared=1 ORDER BY t.name", (user["id"],)).fetchall()
            templates = [{"id": r["id"], "name": r["name"],
                          "config": _json_obj(r["config_json"]),
                          "shared": bool(r["shared"]),
                          "owner": r["owner"],
                          "mine": r["user_id"] == user["id"]}
                         for r in rows]
        self.send_json(200, {"ok": True, "templates": templates})

    def api_report_templates_create(self):
        body = self.body()
        name = _str(body.get("name"), "name", 120, required=True)
        cfg = _report_config(body.get("config") or {})
        shared = _bool(body.get("shared"), "shared")
        with connect() as c:
            user = self.require_perm(c, "reports.templates")
            if shared and not is_super_admin(user):
                raise ApiError(403, "Only a Super Admin can share "
                                    "report templates")
            cur = c.execute(
                "INSERT INTO report_templates(user_id,name,config_json,"
                "shared,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                (user["id"], name, json.dumps(cfg),
                 1 if shared else 0, now_iso(), now_iso()))
            audit(c, user["username"], "report.template_create", name,
                  "shared" if shared else "personal", self.client_ip())
            c.commit()
            tid = cur.lastrowid
        self.send_json(201, {"ok": True, "template": {
            "id": tid, "name": name, "config": cfg, "shared": shared}})

    def api_report_templates_delete(self, template_id):
        body = self.body()
        if not _bool(body.get("confirm"), "confirm"):
            raise ApiError(400, "confirm:true is required")
        with connect() as c:
            user = self.require_perm(c, "reports.templates")
            row = c.execute("SELECT * FROM report_templates WHERE id=?",
                            (template_id,)).fetchone()
            if not row:
                raise ApiError(404, "template not found")
            if row["user_id"] != user["id"] and not is_super_admin(user):
                raise ApiError(403, "You can only delete your own "
                                    "templates")
            c.execute("DELETE FROM report_templates WHERE id=?",
                      (template_id,))
            audit(c, user["username"], "report.template_delete",
                  row["name"], "", self.client_ip())
            c.commit()
        self.send_json(200, {"ok": True})

    # -- 1.2.1: live sessions + shadowing
    def api_live_sessions(self):
        with connect() as c:
            user = self.require_perm(c, "sessions.shadow")
            rows = c.execute(
                "SELECT * FROM sessions WHERE status='active' AND "
                "(shadow_of='' OR shadow_of IS NULL) "
                "ORDER BY created_epoch DESC").fetchall()
            items = []
            for r in rows:
                with _shadow_lock:
                    entry = _shadow_registry.get(r["id"], {})
                    watchers = list(entry.get("watchers", {}).values())
                items.append({
                    "id": r["id"], "session_id": r["id"],
                    "username": r["username"],
                    "connection_id": r["connection_id"],
                    "connection_name": r["connection_name"],
                    "hostname": r["hostname"], "protocol": r["protocol"],
                    "started_at": r["started_at"],
                    "recording": bool(r["recording_enabled"]),
                    "client_ip": r["client_ip"],
                    "watchers": watchers,
                    "joinable": bool(entry.get("ready_id"))})
        self.send_json(200, {"ok": True, "sessions": items,
                             "items": items})

    def api_session_shadow(self, session_id):
        body = self.body()
        control = _bool(body.get("control"), "control")
        width = _int_range(body.get("width", 1280), 320, 7680, "width")
        height = _int_range(body.get("height", 720), 200, 4320, "height")
        with connect() as c:
            user = self.require_perm(c, "sessions.shadow")
            if control and "sessions.shadow.control" not in \
                    user_permissions(c, user):
                raise ApiError(403, "Permission required: "
                                    "sessions.shadow.control")
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row or row["status"] != "active" or \
                    row["shadow_of"]:
                raise ApiError(404, "live session not found")
            with _shadow_lock:
                ready = _shadow_registry.get(session_id, {}) \
                    .get("ready_id")
            if not ready:
                raise ApiError(409, "session is not joinable yet — "
                                    "try again in a moment")
            shadow_id = uuid.uuid4().hex
            token = secrets.token_urlsafe(32)
            c.execute(
                "INSERT INTO sessions(id,user_id,username,connection_id,"
                "connection_name,hostname,protocol,started_at,status,"
                "recording_name,recording_enabled,client_ip,width,"
                "height,timezone,tunnel_token_hash,tunnel_expires_at,"
                "created_epoch,shadow_of,shadow_control,detail) "
                "VALUES(?,?,?,?,?,?,?,?, 'pending','',0,?,?,?,?,?,?,?,?,?,?)",
                (shadow_id, user["id"], user["username"],
                 row["connection_id"], row["connection_name"],
                 row["hostname"], row["protocol"], now_iso(),
                 self.client_ip(), width, height, row["timezone"],
                 hashlib.sha256(token.encode()).hexdigest(),
                 now_ts() + TUNNEL_TOKEN_TTL_S, now_ts(), session_id,
                 1 if control else 0,
                 f"shadow of {row['username']}"))
            audit(c, user["username"],
                  "session.shadow_control" if control
                  else "session.shadow_start",
                  row["connection_name"],
                  f"{'Taking control of' if control else 'Watching'} "
                  f"{row['username']}'s {row['protocol']} session "
                  "(banner shown to them)", self.client_ip(),
                  severity="warn", protocol=row["protocol"],
                  host=row["hostname"])
            c.commit()
        self.send_json(201, {
            "ok": True, "session_id": shadow_id, "tunnel_token": token,
            "ws_url": f"/ws/session/{shadow_id}",
            "connect_data": f"token={urllib.parse.quote(token)}",
            "protocol": row["protocol"],
            "connection_id": row["connection_id"],
            "connection_name": row["connection_name"],
            "shadow_of": session_id, "owner": row["username"],
            "control": control, "recording": False})

    def api_me_shadowed(self):
        """Who is watching MY live sessions (banner; no covert
        shadowing)."""
        with connect() as c:
            user = self.require_user(c)
            rows = c.execute(
                "SELECT id, connection_name FROM sessions WHERE "
                "user_id=? AND status='active' AND "
                "(shadow_of='' OR shadow_of IS NULL)",
                (user["id"],)).fetchall()
        out = []
        for r in rows:
            with _shadow_lock:
                watchers = list(_shadow_registry.get(r["id"], {})
                                .get("watchers", {}).values())
            if watchers:
                out.append({"session_id": r["id"],
                            "connection_name": r["connection_name"],
                            "watchers": watchers})
        self.send_json(200, {"ok": True, "shadowed": out})

    # -- 1.2.1: session command log (Super-Admin-only)
    def _sessionlog_where(self, params):
        where, args = [], []
        if params.get("user"):
            where.append("username=?")
            args.append(params["user"])
        if params.get("host"):
            where.append("(host LIKE ? ESCAPE '\\' OR "
                         "connection_name LIKE ? ESCAPE '\\')")
            args += [_like(params["host"])] * 2
        if params.get("protocol"):
            where.append("protocol=?")
            args.append(params["protocol"].lower())
        if params.get("session_id"):
            where.append("session_id=?")
            args.append(params["session_id"])
        if params.get("from"):
            where.append("ts>=?")
            args.append(params["from"])
        if params.get("to"):
            where.append("ts<=?")
            args.append(params["to"])
        if params.get("q"):
            where.append("command LIKE ? ESCAPE '\\'")
            args.append(_like(params["q"]))
        return ((" WHERE " + " AND ".join(where)) if where else ""), args

    def api_sessionlog_list(self, params):
        page, per = parse_pagination(params)
        where, args = self._sessionlog_where(params)
        with connect() as c:
            self.require_perm(c, "sessionlog.view")
            purge_session_commands(c)
            c.commit()
            total = c.execute(
                f"SELECT COUNT(*) FROM session_commands{where}",
                args).fetchone()[0]
            rows = c.execute(
                f"SELECT * FROM session_commands{where} ORDER BY id "
                "DESC LIMIT ? OFFSET ?", (*args, per, (page - 1) * per)
            ).fetchall()
            retention = get_setting_int(c, "sessionlog_retention_days",
                                        30)
        items = [{"id": r["id"], "session_id": r["session_id"],
                  "username": r["username"],
                  "connection_name": r["connection_name"],
                  "host": r["host"], "protocol": r["protocol"],
                  "command": r["command"], "masked": bool(r["masked"]),
                  "ts": r["ts"]} for r in rows]
        self.send_json(200, {"ok": True, "total": total, "page": page,
                             "per": per, "items": items,
                             "commands": items,
                             "retention_days": retention})

    def api_sessionlog_export(self, params):
        where, args = self._sessionlog_where(params)
        with connect() as c:
            user = self.require_perm(c, "sessionlog.view")
            rows = c.execute(
                f"SELECT * FROM session_commands{where} ORDER BY id "
                "DESC LIMIT 20000", args).fetchall()
            audit(c, user["username"], "sessionlog.export",
                  "session log", f"{len(rows)} command(s) exported")
            c.commit()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["ts", "username", "connection", "host",
                         "protocol", "session_id", "masked", "command"])
        for r in rows:
            writer.writerow([r["ts"], r["username"],
                             r["connection_name"], r["host"],
                             r["protocol"], r["session_id"],
                             int(r["masked"]), r["command"]])
        self.send_bytes(200, out.getvalue(), "text/csv; charset=utf-8",
                        {"Content-Disposition":
                         'attachment; filename="mosgate-session-log.csv"'})

    # -- 1.2.1: anomaly alerts (Super-Admin-only)
    def api_anomalies_list(self, params):
        page, per = parse_pagination(params)
        where, args = [], []
        if params.get("status"):
            where.append("status=?")
            args.append(params["status"])
        if params.get("rule"):
            where.append("rule=?")
            args.append(params["rule"])
        if params.get("user"):
            where.append("username=?")
            args.append(params["user"])
        sql_where = (" WHERE " + " AND ".join(where)) if where else ""
        with connect() as c:
            self.require_perm(c, "anomalies.view")
            total = c.execute(f"SELECT COUNT(*) FROM anomalies{sql_where}",
                              args).fetchone()[0]
            rows = c.execute(
                f"SELECT * FROM anomalies{sql_where} ORDER BY id DESC "
                "LIMIT ? OFFSET ?", (*args, per, (page - 1) * per)
            ).fetchall()
            open_count = c.execute(
                "SELECT COUNT(*) FROM anomalies WHERE status='open'"
            ).fetchone()[0]
            config = anomaly_config(c)
        items = [{"id": r["id"], "rule": r["rule"],
                  "severity": r["severity"], "username": r["username"],
                  "host": r["host"], "detail": r["detail"],
                  "status": r["status"], "ts": r["ts"],
                  "ack_by": r["ack_by"]} for r in rows]
        self.send_json(200, {"ok": True, "total": total, "page": page,
                             "per": per, "items": items,
                             "anomalies": items, "open_count": open_count,
                             "rules": config})

    def api_anomaly_update(self, anomaly_id):
        body = self.body()
        status = _str(body.get("status"), "status", 20, required=True)
        if status not in ("acknowledged", "dismissed", "open"):
            raise ApiError(400, "status must be acknowledged, "
                                "dismissed or open")
        with connect() as c:
            user = self.require_perm(c, "anomalies.manage")
            row = c.execute("SELECT * FROM anomalies WHERE id=?",
                            (anomaly_id,)).fetchone()
            if not row:
                raise ApiError(404, "anomaly not found")
            c.execute("UPDATE anomalies SET status=?, ack_by=? "
                      "WHERE id=?", (status, user["username"],
                                     anomaly_id))
            audit(c, user["username"], "anomaly." + status,
                  row["rule"], row["detail"])
            c.commit()
        self.send_json(200, {"ok": True, "status": status})

    def api_anomaly_rules_put(self):
        body = self.body()
        rules = body.get("rules")
        if not isinstance(rules, dict):
            raise ApiError(400, "rules must be an object")
        with connect() as c:
            user = self.require_perm(c, "anomalies.manage")
            config = anomaly_config(c)
            for key, value in rules.items():
                if key not in ANOMALY_DEFAULTS or \
                        not isinstance(value, dict):
                    raise ApiError(400, f"unknown anomaly rule: {key}")
                merged = dict(config[key])
                for field, val in value.items():
                    if field == "enabled":
                        merged[field] = _bool(val, "enabled")
                    elif field in merged:
                        merged[field] = _int_range(val, 0, 100000, field)
                    else:
                        raise ApiError(400, f"unknown field {field} "
                                            f"for rule {key}")
                config[key] = merged
            set_setting(c, "anomaly_rules_json", json.dumps(config))
            audit(c, user["username"], "anomaly.rules_update",
                  "anomalies", "rule thresholds updated")
            c.commit()
        self.send_json(200, {"ok": True, "rules": config})

    # -- 1.2.1: macros / scheduled commands
    def _macro_public(self, row):
        row = dict(row)
        schedule = _json_obj(row.get("schedule_json"))
        return {"id": row["id"], "owner": row["owner"],
                "name": row["name"], "command": row["command"],
                "variables": macro_variables(row["command"]),
                "connection_ids": _json_list(
                    row.get("connection_ids_json")),
                "schedule_type": row["schedule_type"],
                "schedule": {k: v for k, v in schedule.items()
                             if k != "values"},
                "enabled": bool(row["enabled"]),
                "next_run_epoch": row["next_run_epoch"],
                "next_run_at": (datetime.fromtimestamp(
                    row["next_run_epoch"], timezone.utc)
                    .isoformat(timespec="seconds")
                    if row["next_run_epoch"] else ""),
                "last_run_at": row["last_run_at"],
                "last_status": row["last_status"],
                "warnings": macro_warnings(row["command"]),
                "created_at": row["created_at"]}

    def _macro_visible(self, c, user, row):
        return is_super_admin(user) or row["owner"] == user["username"]

    def api_macros_list(self):
        with connect() as c:
            user = self.require_perm(c, "macros.manage.own")
            rows = c.execute("SELECT * FROM macros ORDER BY name") \
                .fetchall()
            items = [self._macro_public(r) for r in rows
                     if self._macro_visible(c, user, r)]
            runs = [dict(r) for r in c.execute(
                "SELECT * FROM macro_runs ORDER BY id DESC LIMIT 50")
                .fetchall()
                if is_super_admin(user) or
                r["username"] == user["username"]]
            can_schedule = "macros.schedule" in \
                user_permissions(c, user)
        for run in runs:
            run["results"] = _json_list(run.pop("results_json"))
        self.send_json(200, {"ok": True, "macros": items,
                             "items": items, "runs": runs,
                             "can_schedule": can_schedule})

    def _macro_validate(self, c, user, body, existing=None):
        name = _str(body.get("name", existing["name"] if existing else ""),
                    "name", 120, required=True)
        command = body.get("command",
                           existing["command"] if existing else "")
        if not isinstance(command, str) or not command.strip():
            raise ApiError(400, "command is required")
        command = command.strip()[:8000]
        ids = body.get("connection_ids",
                       _json_list(existing["connection_ids_json"])
                       if existing else [])
        if not isinstance(ids, list) or not ids:
            raise ApiError(400, "pick at least one SSH host")
        if len(ids) > 50:
            raise ApiError(400, "max 50 hosts per macro")
        clean_ids = []
        for cid in ids:
            cid = _int_range(cid, 1, 10 ** 9, "connection_id")
            row = c.execute("SELECT * FROM connections WHERE id=?",
                            (cid,)).fetchone()
            if not row or not can_access_connection(c, user, row):
                raise ApiError(404, "connection not found")
            if row["protocol"] != "ssh":
                raise ApiError(400, f"{row['name']} is not SSH — "
                                    "macros run over SSH")
            clean_ids.append(cid)
        schedule_type = _str(body.get(
            "schedule_type",
            existing["schedule_type"] if existing else "none"),
            "schedule_type", 20)
        if schedule_type not in ("none", "interval", "daily", "weekly"):
            raise ApiError(400, "schedule_type must be none, interval, "
                                "daily or weekly")
        schedule = body.get("schedule",
                            _json_obj(existing["schedule_json"])
                            if existing else {})
        if not isinstance(schedule, dict):
            raise ApiError(400, "schedule must be an object")
        enabled = _bool(body.get("enabled",
                                 bool(existing["enabled"])
                                 if existing else False), "enabled")
        if schedule_type != "none" and enabled and \
                "macros.schedule" not in user_permissions(c, user):
            raise ApiError(403, "Permission required: macros.schedule")
        return name, command, clean_ids, schedule_type, schedule, enabled

    def api_macros_create(self):
        body = self.body()
        with connect() as c:
            user = self.require_perm(c, "macros.manage.own")
            name, command, ids, stype, schedule, enabled = \
                self._macro_validate(c, user, body)
            warnings = macro_warnings(command)
            if warnings and not _bool(body.get("confirm_warnings"),
                                      "confirm_warnings"):
                raise ApiError(409, "macro warnings need confirmation: "
                                    + "; ".join(warnings),
                               {"warnings": warnings})
            nxt = macro_next_run(stype, schedule) if enabled else 0
            cur = c.execute(
                "INSERT INTO macros(owner,name,command,"
                "connection_ids_json,schedule_type,schedule_json,"
                "enabled,next_run_epoch,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (user["username"], name, command, json.dumps(ids),
                 stype, json.dumps(schedule), 1 if enabled else 0, nxt,
                 now_iso(), now_iso()))
            audit(c, user["username"], "macro.create", name,
                  f"{len(ids)} host(s), schedule {stype}"
                  + (" enabled" if enabled else ""))
            c.commit()
            row = c.execute("SELECT * FROM macros WHERE id=?",
                            (cur.lastrowid,)).fetchone()
        self.send_json(201, {"ok": True,
                             "macro": self._macro_public(row),
                             "warnings": warnings})

    def api_macros_update(self, macro_id):
        body = self.body()
        with connect() as c:
            user = self.require_perm(c, "macros.manage.own")
            row = c.execute("SELECT * FROM macros WHERE id=?",
                            (macro_id,)).fetchone()
            if not row or not self._macro_visible(c, user, row):
                raise ApiError(404, "macro not found")
            if row["owner"] != user["username"] and \
                    not is_super_admin(user):
                raise ApiError(403, "You can only edit your own macros")
            name, command, ids, stype, schedule, enabled = \
                self._macro_validate(c, user, body, existing=dict(row))
            warnings = macro_warnings(command)
            if warnings and not _bool(body.get("confirm_warnings"),
                                      "confirm_warnings"):
                raise ApiError(409, "macro warnings need confirmation: "
                                    + "; ".join(warnings),
                               {"warnings": warnings})
            nxt = macro_next_run(stype, schedule) if enabled else 0
            c.execute(
                "UPDATE macros SET name=?, command=?, "
                "connection_ids_json=?, schedule_type=?, "
                "schedule_json=?, enabled=?, next_run_epoch=?, "
                "updated_at=? WHERE id=?",
                (name, command, json.dumps(ids), stype,
                 json.dumps(schedule), 1 if enabled else 0, nxt,
                 now_iso(), macro_id))
            audit(c, user["username"], "macro.update", name,
                  f"schedule {stype}" + (" enabled" if enabled else ""))
            c.commit()
            row = c.execute("SELECT * FROM macros WHERE id=?",
                            (macro_id,)).fetchone()
        self.send_json(200, {"ok": True,
                             "macro": self._macro_public(row)})

    def api_macros_delete(self, macro_id):
        with connect() as c:
            user = self.require_perm(c, "macros.manage.own")
            row = c.execute("SELECT * FROM macros WHERE id=?",
                            (macro_id,)).fetchone()
            if not row or not self._macro_visible(c, user, row):
                raise ApiError(404, "macro not found")
            if row["owner"] != user["username"] and \
                    not is_super_admin(user):
                raise ApiError(403, "You can only delete your own macros")
            c.execute("DELETE FROM macros WHERE id=?", (macro_id,))
            audit(c, user["username"], "macro.delete", row["name"], "")
            c.commit()
        self.send_json(200, {"ok": True})

    def api_macros_run(self, macro_id):
        body = self.body()
        values = body.get("values") or {}
        if not isinstance(values, dict):
            raise ApiError(400, "values must be an object")
        with connect() as c:
            user = self.require_perm(c, "macros.manage.own")
            row = c.execute("SELECT * FROM macros WHERE id=?",
                            (macro_id,)).fetchone()
            if not row or not self._macro_visible(c, user, row):
                raise ApiError(404, "macro not found")
            # Re-check host visibility at run time.
            for cid in _json_list(row["connection_ids_json"]):
                conn = c.execute(
                    "SELECT * FROM connections WHERE id=?",
                    (cid,)).fetchone()
                if conn and not can_access_connection(c, user, conn) \
                        and not is_super_admin(user):
                    raise ApiError(404, "connection not found")
            macro = dict(row)
            username = user["username"]
        warnings = macro_warnings(macro["command"])
        if warnings and not _bool(body.get("confirm_warnings"),
                                  "confirm_warnings"):
            raise ApiError(409, "macro warnings need confirmation: "
                                + "; ".join(warnings),
                           {"warnings": warnings})
        run = execute_macro(macro, username, trigger="manual",
                            values=values)
        self.send_json(200, {"ok": True, "run": run})

    # -- 1.2.1: SFTP file transfer (SSH sessions)
    def _files_conn(self, c, user, connection_id):
        row = c.execute("SELECT * FROM connections WHERE id=?",
                        (connection_id,)).fetchone()
        if not row or not can_access_connection(c, user, row):
            raise ApiError(404, "connection not found")
        if row["protocol"] != "ssh":
            raise ApiError(400, "File transfer is SFTP for SSH "
                                "connections; RDP drive redirection "
                                "and VNC/Telnet file transfer are "
                                "not available")
        return row

    def api_files_list(self, params):
        connection_id = _int_range(params.get("connection_id"), 1,
                                   10 ** 9, "connection_id")
        path = sftp_normalise_path(params.get("path") or ".")
        with connect() as c:
            user = self.require_perm(c, "files.transfer")
            conn = self._files_conn(c, user, connection_id)
            client, sftp = sftp_client_for(c, conn)
        try:
            if path == ".":
                path = sftp.normalize(".")
            entries = []
            for attr in sftp.listdir_attr(path):
                import stat as stat_mod
                entries.append({
                    "name": attr.filename,
                    "is_dir": stat_mod.S_ISDIR(attr.st_mode or 0),
                    "size": attr.st_size or 0,
                    "modified": attr.st_mtime or 0})
            entries.sort(key=lambda e: (not e["is_dir"],
                                        e["name"].lower()))
        finally:
            client.close()
        parent = path.rstrip("/").rsplit("/", 1)[0] or "/"
        self.send_json(200, {"ok": True, "path": path,
                             "parent": parent, "entries": entries})

    def api_files_download(self, params):
        connection_id = _int_range(params.get("connection_id"), 1,
                                   10 ** 9, "connection_id")
        path = sftp_normalise_path(params.get("path") or "")
        if not path or path in (".", "/"):
            raise ApiError(400, "path is required")
        with connect() as c:
            user = self.require_perm(c, "files.transfer")
            conn = self._files_conn(c, user, connection_id)
            client, sftp = sftp_client_for(c, conn)
            username, conn_name, host = (user["username"],
                                         conn["name"], conn["hostname"])
        try:
            size = sftp.stat(path).st_size or 0
            if size > MAX_TRANSFER_BYTES:
                raise ApiError(413, "file is larger than the 25 MB "
                                    "transfer cap")
            buf = io.BytesIO()
            sftp.getfo(path, buf)
            data = buf.getvalue()
        finally:
            client.close()
        with connect() as c:
            c.execute("INSERT INTO file_transfers(username,"
                      "connection_name,host,direction,filename,bytes,"
                      "ts,epoch) VALUES(?,?,?,'download',?,?,?,?)",
                      (username, conn_name, host,
                       Path(path).name, len(data), now_iso(), now_ts()))
            audit(c, username, "file.download", conn_name,
                  f"{Path(path).name} ({len(data)} bytes) via SFTP",
                  self.client_ip(), protocol="ssh", host=host)
            c.commit()
        anomaly_check_transfer(username, conn_name, host, len(data),
                               "download")
        self.send_bytes(200, data, "application/octet-stream",
                        {"Content-Disposition":
                         'attachment; filename="'
                         + Path(path).name.replace('"', "") + '"'})

    def api_files_upload(self):
        body = self.body(limit=40_000_000)
        connection_id = _int_range(body.get("connection_id"), 1,
                                   10 ** 9, "connection_id")
        directory = sftp_normalise_path(body.get("path") or ".")
        filename = Path(_str(body.get("filename"), "filename", 255,
                             required=True)).name
        if not filename:
            raise ApiError(400, "filename is required")
        try:
            data = base64.b64decode(body.get("content_b64") or "",
                                    validate=True)
        except Exception:
            raise ApiError(400, "content_b64 must be base64")
        if len(data) > MAX_TRANSFER_BYTES:
            raise ApiError(413, "file is larger than the 25 MB "
                                "transfer cap")
        with connect() as c:
            user = self.require_perm(c, "files.transfer")
            conn = self._files_conn(c, user, connection_id)
            client, sftp = sftp_client_for(c, conn)
            username, conn_name, host = (user["username"],
                                         conn["name"], conn["hostname"])
        try:
            remote = (directory.rstrip("/") + "/" + filename) \
                if directory != "." else filename
            sftp.putfo(io.BytesIO(data), remote)
        finally:
            client.close()
        with connect() as c:
            c.execute("INSERT INTO file_transfers(username,"
                      "connection_name,host,direction,filename,bytes,"
                      "ts,epoch) VALUES(?,?,?,'upload',?,?,?,?)",
                      (username, conn_name, host, filename, len(data),
                       now_iso(), now_ts()))
            audit(c, username, "file.upload", conn_name,
                  f"{filename} ({len(data)} bytes) via SFTP",
                  self.client_ip(), protocol="ssh", host=host)
            c.commit()
        anomaly_check_transfer(username, conn_name, host, len(data),
                               "upload")
        self.send_json(201, {"ok": True, "filename": filename,
                             "bytes": len(data), "path": remote})

    def api_files_action(self):
        body = self.body()
        connection_id = _int_range(body.get("connection_id"), 1,
                                   10 ** 9, "connection_id")
        action = _str(body.get("action"), "action", 20, required=True)
        path = sftp_normalise_path(body.get("path") or "")
        if action not in ("mkdir", "rename", "delete"):
            raise ApiError(400, "action must be mkdir, rename or delete")
        if not path or path in (".", "/"):
            raise ApiError(400, "path is required")
        with connect() as c:
            user = self.require_perm(c, "files.transfer")
            conn = self._files_conn(c, user, connection_id)
            client, sftp = sftp_client_for(c, conn)
            username, conn_name, host = (user["username"],
                                         conn["name"], conn["hostname"])
        try:
            if action == "mkdir":
                sftp.mkdir(path)
            elif action == "rename":
                new_path = sftp_normalise_path(
                    body.get("new_path") or "")
                if not new_path or new_path in (".", "/"):
                    raise ApiError(400, "new_path is required")
                sftp.rename(path, new_path)
            else:
                if not _bool(body.get("confirm"), "confirm"):
                    raise ApiError(400, "confirm:true is required to "
                                        "delete")
                import stat as stat_mod
                attr = sftp.stat(path)
                if stat_mod.S_ISDIR(attr.st_mode or 0):
                    sftp.rmdir(path)
                else:
                    sftp.remove(path)
        finally:
            client.close()
        with connect() as c:
            audit(c, username, "file." + action, conn_name,
                  f"{path} via SFTP", self.client_ip(),
                  severity="warn" if action == "delete" else "info",
                  protocol="ssh", host=host)
            c.commit()
        self.send_json(200, {"ok": True, "action": action,
                             "path": path})

    # -- 1.2.1: MP4 export (Super-Admin-only, ungrantable)
    def api_mp4_create(self, session_id):
        body = self.body()
        quality = _str(body.get("quality") or "efficient", "quality",
                       20).lower()
        if quality not in MP4_QUALITY:
            raise ApiError(400, "quality must be efficient, balanced "
                                "or quality")
        with connect() as c:
            user = self.require_perm(c, "recordings.export.mp4")
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row or not row["recording_name"]:
                raise ApiError(404, "recording not found")
            if row["status"] in ("active", "pending"):
                raise ApiError(409, "session is still recording — "
                                    "export after it ends")
            raw, gz = find_recording_files(row["recording_name"])
            if raw is None and gz is None:
                raise ApiError(404, "recording file missing")
            cur = c.execute(
                "INSERT INTO mp4_jobs(session_id,username,"
                "connection_name,quality,status,created_at) "
                "VALUES(?,?,?,?,'queued',?)",
                (session_id, user["username"], row["connection_name"],
                 quality, now_iso()))
            job_id = cur.lastrowid
            audit(c, user["username"], "recording.mp4_queue",
                  row["connection_name"],
                  f"MP4 export queued ({quality})")
            c.commit()
        threading.Thread(target=mp4_worker, args=(job_id,),
                         daemon=True).start()
        self.send_json(202, {"ok": True, "job_id": job_id,
                             "status": "queued"})

    def api_mp4_list(self):
        with connect() as c:
            self.require_perm(c, "recordings.export.mp4")
            rows = c.execute("SELECT * FROM mp4_jobs ORDER BY id DESC "
                             "LIMIT 50").fetchall()
        items = [{"id": r["id"], "session_id": r["session_id"],
                  "username": r["username"],
                  "connection_name": r["connection_name"],
                  "quality": r["quality"], "status": r["status"],
                  "progress": r["progress"], "detail": r["detail"],
                  "output_bytes": r["output_bytes"],
                  "created_at": r["created_at"],
                  "finished_at": r["finished_at"]} for r in rows]
        self.send_json(200, {"ok": True, "jobs": items,
                             "items": items})

    def api_mp4_download(self, job_id):
        with connect() as c:
            user = self.require_perm(c, "recordings.export.mp4")
            row = c.execute("SELECT * FROM mp4_jobs WHERE id=?",
                            (job_id,)).fetchone()
            if not row or row["status"] != "done" or \
                    not row["output_name"]:
                raise ApiError(404, "MP4 not ready")
            audit(c, user["username"], "recording.mp4_download",
                  row["connection_name"], row["output_name"])
            c.commit()
        path = RECORDINGS_DIR / "mp4" / Path(row["output_name"]).name
        if not path.is_file():
            raise ApiError(404, "MP4 file missing")
        self.send_bytes(200, path.read_bytes(), "video/mp4",
                        {"Content-Disposition":
                         'attachment; filename="'
                         + path.name + '"'})

    def api_mp4_cancel(self, job_id):
        with connect() as c:
            self.require_perm(c, "recordings.export.mp4")
            row = c.execute("SELECT * FROM mp4_jobs WHERE id=?",
                            (job_id,)).fetchone()
            if not row:
                raise ApiError(404, "job not found")
            if row["status"] in ("queued", "running"):
                with _mp4_lock:
                    _mp4_cancel.add(job_id)
                c.execute("UPDATE mp4_jobs SET status='cancelled' "
                          "WHERE id=? AND status='queued'", (job_id,))
                c.commit()
        self.send_json(200, {"ok": True})

    def api_mp4_delete(self, job_id):
        with connect() as c:
            user = self.require_perm(c, "recordings.export.mp4")
            row = c.execute("SELECT * FROM mp4_jobs WHERE id=?",
                            (job_id,)).fetchone()
            if not row:
                raise ApiError(404, "job not found")
            if row["output_name"]:
                path = RECORDINGS_DIR / "mp4" / \
                    Path(row["output_name"]).name
                try:
                    path.unlink()
                except OSError:
                    pass
            c.execute("DELETE FROM mp4_jobs WHERE id=?", (job_id,))
            audit(c, user["username"], "recording.mp4_delete",
                  row["connection_name"], "")
            c.commit()
        self.send_json(200, {"ok": True})


    # -- WebSocket tunnel endpoint
    def ws_session(self, session_id, params):
        origin = self.headers.get("Origin", "")
        if origin:
            origin_host = urlparse(origin).netloc
            if origin_host and origin_host != self.headers.get("Host", ""):
                return self.error(403, "Origin check failed")
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key or "websocket" not in \
                self.headers.get("Upgrade", "").lower():
            return self.error(400, "WebSocket upgrade required")
        token = params.get("token", "").split("?")[0].split("&")[0]
        if not token:
            return self.error(403, "Tunnel token required")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with connect() as c:
            user = self.current_user(c)
            if not user:
                return self.error(401, "Sign in required")
            row = c.execute("SELECT * FROM sessions WHERE id=?",
                            (session_id,)).fetchone()
            if not row or row["user_id"] != user["id"]:
                return self.error(404, "Session not found")
            perms = user_permissions(c, user)
            if row["shadow_of"]:
                if "sessions.shadow" not in perms:
                    return self.error(403, "Permission required: "
                                           "sessions.shadow")
                if row["shadow_control"] and \
                        "sessions.shadow.control" not in perms:
                    return self.error(403, "Permission required: "
                                           "sessions.shadow.control")
            elif "sessions.connect" not in perms:
                return self.error(403, "Permission required: sessions.connect")
            if row["status"] != "pending" or \
                    not hmac.compare_digest(row["tunnel_token_hash"],
                                            token_hash) or \
                    row["tunnel_expires_at"] < now_ts():
                return self.error(403, "Tunnel token invalid or expired — "
                                       "click Connect again")
            # One-time token: consume atomically.
            cur = c.execute("UPDATE sessions SET tunnel_token_hash='', "
                            "status='active', started_at=? WHERE id=? AND "
                            "tunnel_token_hash=? AND status='pending'",
                            (now_iso(), session_id, token_hash))
            if not cur.rowcount:
                return self.error(403, "Tunnel token already used")
            session = dict(row)
            conn_row = c.execute("SELECT * FROM connections WHERE id=?",
                                 (session["connection_id"],)).fetchone()
            if not conn_row:
                c.execute("UPDATE sessions SET status='failed', ended_at=?, "
                          "detail='connection deleted before connect' "
                          "WHERE id=?", (now_iso(), session_id))
                c.commit()
                return self.error(404, "Connection no longer exists")
            conn = dict(conn_row)
            eff = effective_connection(c, conn)
            credential = None
            if eff["credential_id"]:
                cred_row = c.execute("SELECT * FROM credentials WHERE id=?",
                                     (eff["credential_id"],)).fetchone()
                if cred_row:
                    credential = {
                        "kind": cred_row["kind"],
                        "username": cred_row["username"],
                        "secret": decrypt_secret(cred_row["secret_enc"]),
                        "passphrase": decrypt_secret(
                            cred_row["passphrase_enc"])}
            global_minutes = get_setting_int(c, "session_max_minutes", 120)
            exclude_mouse = get_setting(
                c, "recording_exclude_mouse", "1") == "1"
            c.execute("UPDATE connections SET last_session_at=? WHERE id=?",
                      (now_iso(), conn["id"]))
            c.commit()
        policy_minutes = eff["policy"].get("session_minutes")
        limits = [m for m in (global_minutes, policy_minutes) if m]
        max_minutes = min(limits) if limits else None  # None = no limit
        recording = bool(session.get("recording_enabled", 1))
        params_map = build_connection_params(
            conn, eff, credential, session_id, session["width"],
            session["height"], recording_exclude_mouse=exclude_mouse,
            recording_enabled=recording)
        # Handshake with guacd BEFORE the 101 upgrade where possible;
        # on failure we still upgrade so the JS client receives a
        # proper Guacamole error instruction + numeric close reason.
        guacd_sock, parser, queued, failure = None, None, [], None
        ready_id = ""
        try:
            guacd_sock = socket.create_connection((GUACD_HOST, GUACD_PORT),
                                                  timeout=10)
            if session.get("shadow_of"):
                # Join the owner's live guacd connection (verified:
                # select with the owner's ready id). Read-only unless
                # this shadow was granted control. No new recording.
                with _shadow_lock:
                    owner_ready = _shadow_registry.get(
                        session["shadow_of"], {}).get("ready_id")
                if not owner_ready:
                    raise GuacError("the session being watched has "
                                    "ended", 516)
                join_params = dict(params_map)
                join_params["read-only"] = _bool_param(
                    not session.get("shadow_control"))
                ready_id, parser, queued = guacd_handshake(
                    guacd_sock, owner_ready, join_params,
                    session["width"], session["height"],
                    session["timezone"])
            else:
                ready_id, parser, queued = guacd_handshake(
                    guacd_sock, conn["protocol"], params_map,
                    session["width"], session["height"],
                    session["timezone"])
        except GuacError as exc:
            failure = exc
        except OSError as exc:
            failure = GuacError(f"gateway unreachable: {exc}", 519)
        # 101 response MUST be HTTP/1.1 for browsers.
        self.close_connection = True
        sock = self.connection
        sock.settimeout(None)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        offered = [p.strip() for p in
                   self.headers.get("Sec-WebSocket-Protocol", "").split(",")]
        response = (b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: " + ws_accept_key(key).encode()
                    + b"\r\n")
        if "guacamole" in offered:
            response += b"Sec-WebSocket-Protocol: guacamole\r\n"
        response += b"\r\n"
        started = time.time()
        reason, code, client_closed = "session ended", 0, False
        try:
            try:
                self.wfile.flush()
            except Exception:
                pass
            sock.sendall(response)
            # First message: tunnel UUID as an internal instruction —
            # this is what moves the JS client to OPEN (see header).
            sock.sendall(ws_encode_frame(
                guac_instruction("", session_id), opcode=1))
            if failure is not None:
                reason, code = failure.message, failure.code
                sock.sendall(ws_encode_frame(
                    guac_instruction("error", reason, code), opcode=1))
            else:
                with connect() as c:
                    audit(c, user["username"], "session.start", conn["name"],
                          f"{conn['protocol']} session started ("
                          + ("recorded, " if recording else
                             "not recorded — Super Admin default, ")
                          + (f"max {max_minutes} min" if max_minutes
                             else "no time limit") + ")", self.client_ip(),
                          protocol=conn["protocol"], host=conn["hostname"])
                    c.commit()
                with _active_lock:
                    _active_tunnels[session_id] = (sock, guacd_sock)
                with _shadow_lock:
                    if session.get("shadow_of"):
                        entry = _shadow_registry.setdefault(
                            session["shadow_of"], {"watchers": {}})
                        entry.setdefault("watchers", {})[session_id] = \
                            user["username"] + \
                            (" (control)" if session.get(
                                "shadow_control") else "")
                    else:
                        entry = _shadow_registry.setdefault(
                            session_id, {"watchers": {}})
                        entry["ready_id"] = ready_id
                if not session.get("shadow_of"):
                    threading.Thread(
                        target=anomaly_check_session,
                        args=(user["username"], conn["name"],
                              conn["hostname"], conn["protocol"]),
                        daemon=True).start()
                tracker = None
                if conn["protocol"] in ("ssh", "telnet") and \
                        (not session.get("shadow_of")
                         or session.get("shadow_control")):
                    tracker = CommandTracker({
                        "username": user["username"],
                        "host": conn["hostname"],
                        "connection": conn["name"],
                        "protocol": conn["protocol"],
                        "session_id": session.get("shadow_of")
                        or session_id,
                        "log_enabled":
                            recording_enabled_for_user(user),
                        "prev_line": "",
                        # Shadow-control joins mid-session (shell);
                        # fresh sessions start in login phase and
                        # exit it on echo/shell-ready signals.
                        "phase": ("shell" if session.get("shadow_of")
                                  else "initial"),
                        # Vault secret/key supplied: guacd logs in
                        # itself, first typed line is a command.
                        # Otherwise guacd prompts in-terminal and
                        # echoes the password as asterisks, so the
                        # initial phase must consume username +
                        # password before trusting command shape.
                        "auth_mode": ("auto" if credential and
                                      (credential.get("secret")
                                       or credential.get("passphrase"))
                                      else "manual"),
                        "auth_answers": 0,
                        "auth_cap": INITIAL_MASK_LINES,
                        "folder_id": conn.get("folder_id")})
                def _on_key(keysym, pressed, _t=tracker):
                    if _t is None:
                        return
                    result = _t.feed_key(keysym, pressed)
                    if result:
                        line, signals = result
                        enqueue_command_line(_t.context, line,
                                             signals)
                def _on_output(opcode, nbytes, _t=tracker):
                    if _t is not None:
                        _t.feed_output(opcode, nbytes)
                reason, code, client_closed = tunnel_pipe(
                    sock, guacd_sock, parser, queued,
                    deadline_epoch=(started + max_minutes * 60
                                    if max_minutes else None),
                    on_key=_on_key if tracker else None,
                    on_output=_on_output if tracker else None)
        except OSError as exc:
            reason, code = f"connection lost: {exc}", 515
        finally:
            with _active_lock:
                _active_tunnels.pop(session_id, None)
            with _shadow_lock:
                if session.get("shadow_of"):
                    entry = _shadow_registry.get(session["shadow_of"])
                    if entry:
                        entry.get("watchers", {}).pop(session_id, None)
                else:
                    _shadow_registry.pop(session_id, None)
            if not client_closed:
                try:
                    close_payload = struct.pack(">H", 1000 if code == 0
                                                else 1011) + \
                        str(code).encode()  # numeric Guacamole status
                    sock.sendall(ws_encode_frame(close_payload, opcode=8))
                except OSError:
                    pass
            for obj in (guacd_sock, sock):
                try:
                    if obj:
                        obj.close()
                except OSError:
                    pass
            self._finish_session(session, conn, user, reason, code,
                                 started)

    def _finish_session(self, session, conn, user, reason, code, started):
        """Mark ended/failed, wait for guacd to flush the recording,
        gzip it at rest (verified; original kept on any failure),
        audit, enforce retention, warn on disk."""
        session_id = session["id"]
        if not session.get("recording_enabled", 1) or \
                not session.get("recording_name"):
            # Unrecorded (Super Admin default): audit metadata only.
            status = "failed" if code else "ended"
            duration = int(time.time() - started)
            try:
                with connect() as c:
                    c.execute(
                        "UPDATE sessions SET status=?, ended_at=?, "
                        "detail=? WHERE id=?",
                        (status, now_iso(),
                         redact_text(reason)[:500], session_id))
                    audit(c, user["username"],
                          "session.shadow_end"
                          if session.get("shadow_of") else
                          ("session.failed" if code else "session.end"),
                          conn["name"],
                          f"{reason}; {duration}s; "
                          + ("shadow ended" if session.get("shadow_of")
                             else "not recorded (Super Admin default)"),
                          self.client_ip(),
                          severity="warn" if code else "info",
                          protocol=conn["protocol"],
                          host=conn["hostname"])
                    c.commit()
            except Exception:
                pass
            return
        raw, _gz = find_recording_files(session["recording_name"])
        last_size, stable = -1, 0
        for attempt in range(25):  # up to ~5s for guacd flush
            raw, _gz = find_recording_files(session["recording_name"])
            size = raw.stat().st_size if raw else 0
            if size and size == last_size:
                stable += 1
                if stable >= 2:
                    break
            else:
                stable = 0
            last_size = size
            time.sleep(0.2)
        result = compress_recording_file(session["recording_name"])
        original_bytes = result["original_bytes"]
        stored_bytes = result["stored_bytes"]
        compressed = 1 if result["status"] in ("compressed", "already") \
            else 0
        status = "failed" if code else "ended"
        duration = int(time.time() - started)
        try:
            with connect() as c:
                c.execute(
                    "UPDATE sessions SET status=?, ended_at=?, "
                    "recording_bytes=?, recording_original_bytes=?, "
                    "recording_stored_bytes=?, recording_compressed=?, "
                    "detail=? WHERE id=?",
                    (status, now_iso(), stored_bytes, original_bytes,
                     stored_bytes, compressed,
                     redact_text(reason)[:500], session_id))
                audit(c, user["username"],
                      "session.failed" if code else "session.end",
                      conn["name"],
                      f"{reason}; {duration}s; recording "
                      f"{original_bytes} bytes original, "
                      f"{stored_bytes} stored"
                      + (" (gzip)" if compressed else ""),
                      self.client_ip(),
                      severity="warn" if code else "info",
                      protocol=conn["protocol"], host=conn["hostname"])
                if result["status"] == "failed":
                    audit(c, user["username"], "recording.compress_failed",
                          conn["name"],
                          result.get("error", "compression failed")[:300],
                          self.client_ip(), severity="warn",
                          protocol=conn["protocol"],
                          host=conn["hostname"])
                enforce_retention(c)
                disk = recording_disk_usage(c)
                c.commit()
            if disk["warning"]:
                emit_event({
                    "type": "disk_warning", "trigger": "disk_warning",
                    "source": "recordings", "action": "recording.disk_warning",
                    "title": "MosGate recording disk warning",
                    "detail": f"Recordings at {disk['pct']}% of the "
                              f"{disk['cap_mb']} MB cap "
                              f"({disk['mb']} MB used)",
                    "event_key": "disk_warning"})
        except Exception:
            pass  # session teardown must never crash the handler

    # -- static
    def serve_static(self, path):
        static = {"/guacamole-common.min.js":
                  ("guacamole-common.min.js", "text/javascript"),
                  "/icon.png": ("icon.png", "image/png"),
                  "/favicon.png": ("favicon.png", "image/png")}
        if path in static:
            filename, ctype = static[path]
            target = APP_DIR / filename
            if not target.is_file():
                return self.error(404, "not found")
            return self.send_bytes(200, target.read_bytes(), ctype,
                                   {"Cache-Control": "public, max-age=86400"})
        if path in ("/", "/index.html") or \
                re.fullmatch(r"/console/\d+", path):
            index = APP_DIR / "index.html"
            if index.is_file():
                return self.send_bytes(200, index.read_bytes(),
                                       "text/html; charset=utf-8",
                                       {"Cache-Control": "no-cache"})
            return self.send_bytes(
                200, "<!doctype html><title>MosGate</title>"
                     "<h1>MosGate</h1><p>Frontend not installed yet. "
                     "API is running at /api/status.</p>",
                "text/html; charset=utf-8")
        return self.error(404, "not found")

    # -- routing
    def route(self):
        # Handler instances are reused across keep-alive requests: reset
        # per-request state, and drain any unread body so leftover bytes
        # cannot corrupt the next request on this connection.
        self._body_cache = None
        try:
            self._route()
        finally:
            if self._body_cache is None:
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    if 0 < length <= 5_000_000:
                        self.rfile.read(length)
                except Exception:
                    self.close_connection = True

    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        method = self.command
        try:
            if path.startswith("/api/"):
                maybe_enforce_retention()
            if method == "GET" and path == "/healthz":
                with connect() as c:
                    required = setup_required(c)
                return self.send_json(200, {"status": "ok",
                                            "version": VERSION,
                                            "setup_required": required})
            match = re.fullmatch(r"/ws/session/([A-Za-z0-9-]+)", path)
            if method == "GET" and match:
                return self.ws_session(match.group(1), params)
            if method == "GET" and not path.startswith("/api/"):
                return self.serve_static(path)
            # API
            if path == "/api/status" and method == "GET":
                return self.api_status()
            if path == "/api/help" and method == "GET":
                with connect() as c:
                    self.require_user(c)
                return self.send_json(200, HELP)
            if path == "/api/setup" and method == "POST":
                return self.api_setup()
            if path == "/api/login" and method == "POST":
                return self.api_login()
            if path == "/api/logout" and method == "POST":
                return self.api_logout()
            if path == "/api/me" and method == "GET":
                return self.api_me()
            if path == "/api/me/recording" and method in ("PUT", "POST"):
                return self.api_me_recording()
            match = re.fullmatch(r"/api/me/favourites/(\d+)", path)
            if match and method in ("PUT", "POST"):
                return self.api_me_favourite(int(match.group(1)))
            if path == "/api/me/password" and method == "POST":
                return self.api_change_password()
            if path == "/api/me/totp/enrol" and method == "POST":
                return self.api_totp_enrol()
            if path == "/api/me/totp/confirm" and method == "POST":
                return self.api_totp_confirm()
            if path == "/api/me/totp/disable" and method == "POST":
                return self.api_totp_disable()
            if path in ("/api/me/telegram", "/api/telegram",
                        "/api/telegram/config") and method == "GET":
                return self.api_telegram_get()
            if path in ("/api/me/telegram", "/api/telegram",
                        "/api/telegram/config") and method in ("PUT", "POST"):
                return self.api_telegram_put()
            if path in ("/api/me/telegram/test", "/api/telegram/test") \
                    and method == "POST":
                return self.api_telegram_test()
            if path == "/api/telegram/rules" and method == "POST":
                return self.api_telegram_rule_create()
            if path == "/api/telegram/preview" and method == "POST":
                return self.api_telegram_preview()
            match = re.fullmatch(r"/api/telegram/rules/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_telegram_rule_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_telegram_rule_delete(int(match.group(1)))
            if path == "/api/syslog" and method == "GET":
                return self.api_syslog_get()
            if path == "/api/syslog" and method == "POST":
                return self.api_syslog_create()
            match = re.fullmatch(r"/api/syslog/(\d+)/test", path)
            if match and method == "POST":
                return self.api_syslog_test(int(match.group(1)))
            match = re.fullmatch(r"/api/syslog/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_syslog_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_syslog_delete(int(match.group(1)))
            if path == "/api/profiles" and method == "GET":
                return self.api_profiles_list()
            if path == "/api/profiles" and method == "POST":
                return self.api_profiles_create()
            match = re.fullmatch(r"/api/profiles/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_profiles_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_profiles_delete(int(match.group(1)))
            if path == "/api/assignments" and method == "GET":
                return self.api_assignments_get(params)
            if path == "/api/assignments" and method in ("PUT", "POST"):
                return self.api_assignments_put()
            if path == "/api/me/views" and method == "GET":
                return self.api_views_list()
            if path == "/api/me/views" and method == "POST":
                return self.api_views_create()
            match = re.fullmatch(r"/api/me/views/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_views_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_views_delete(int(match.group(1)))
            if path == "/api/settings" and method == "GET":
                return self.api_settings_get()
            if path == "/api/settings" and method in ("PUT", "POST"):
                return self.api_settings_put()
            if path == "/api/users" and method == "GET":
                return self.api_users_list()
            if path == "/api/users" and method == "POST":
                return self.api_users_create()
            match = re.fullmatch(r"/api/users/(\d+)/reset-password", path)
            if match and method == "POST":
                return self.api_users_reset_password(int(match.group(1)))
            match = re.fullmatch(r"/api/users/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_users_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_users_delete(int(match.group(1)))
            if path == "/api/folders" and method == "GET":
                return self.api_folders_list()
            if path == "/api/folders" and method == "POST":
                return self.api_folders_create()
            match = re.fullmatch(r"/api/folders/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_folders_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_folders_delete(int(match.group(1)))
            if path == "/api/connections" and method == "GET":
                return self.api_connections_list(params)
            if path == "/api/connections" and method == "POST":
                return self.api_connections_create()
            if path == "/api/connections/export.csv" and method == "GET":
                return self.api_connections_export(params)
            if path == "/api/connections/bulk" and method == "POST":
                return self.api_connections_bulk()
            if path == "/api/import/preview" and method == "POST":
                return self.api_import_preview()
            if path == "/api/import/confirm" and method == "POST":
                return self.api_import_confirm()
            if path == "/api/import/template.csv" and method == "GET":
                return self.api_import_template()
            match = re.fullmatch(r"/api/connections/(\d+)/health", path)
            if match and method == "POST":
                return self.api_connection_health(int(match.group(1)))
            match = re.fullmatch(r"/api/connections/(\d+)/wol", path)
            if match and method == "POST":
                return self.api_connection_wol(int(match.group(1)))
            match = re.fullmatch(r"/api/connections/(\d+)", path)
            if match and method == "GET":
                return self.api_connections_get(int(match.group(1)))
            if match and method in ("PUT", "PATCH"):
                return self.api_connections_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_connections_delete(int(match.group(1)))
            if path in ("/api/credentials", "/api/vault") and method == "GET":
                return self.api_credentials_list()
            if path in ("/api/credentials", "/api/vault") and method == "POST":
                return self.api_credentials_create()
            match = re.fullmatch(r"/api/(?:credentials|vault)/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_credentials_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_credentials_delete(int(match.group(1)))
            if path == "/api/sessions" and method == "POST":
                return self.api_sessions_create()
            if path == "/api/sessions" and method == "GET":
                return self.api_sessions_list(params)
            match = re.fullmatch(r"/api/sessions/([A-Za-z0-9-]+)/end", path)
            if match and method == "POST":
                return self.api_sessions_end(match.group(1))
            match = re.fullmatch(r"/api/sessions/([A-Za-z0-9-]+)/perf",
                                 path)
            if match and method == "POST":
                return self.api_session_perf(match.group(1))
            if path == "/api/audit" and method == "GET":
                return self.api_audit_list(params)
            if path == "/api/audit/export.csv" and method == "GET":
                return self.api_audit_export(params)
            if path == "/api/recordings" and method == "GET":
                return self.api_recordings_list(params)
            match = re.fullmatch(
                r"/api/recordings/([A-Za-z0-9-]+)/(download|stream)", path)
            if match and method == "GET":
                return self.api_recording_download(
                    match.group(1), inline=match.group(2) == "stream")
            if path in ("/api/reports/summary", "/api/reports") and \
                    method == "GET":
                return self.api_reports_summary(params)
            if path == "/api/reports/preview" and method == "POST":
                return self.api_reports_preview()
            if path == "/api/reports/pdf" and method == "POST":
                return self.api_reports_pdf()
            if path == "/api/reports/csv" and method == "POST":
                return self.api_reports_csv()
            if path == "/api/reports/templates" and method == "GET":
                return self.api_report_templates_list()
            if path == "/api/reports/templates" and method == "POST":
                return self.api_report_templates_create()
            match = re.fullmatch(r"/api/reports/templates/(\d+)", path)
            if match and method == "DELETE":
                return self.api_report_templates_delete(
                    int(match.group(1)))
            if path == "/api/sessions/live" and method == "GET":
                return self.api_live_sessions()
            match = re.fullmatch(r"/api/sessions/([A-Za-z0-9-]+)/shadow",
                                 path)
            if match and method == "POST":
                return self.api_session_shadow(match.group(1))
            if path == "/api/me/shadowed" and method == "GET":
                return self.api_me_shadowed()
            if path == "/api/sessionlog" and method == "GET":
                return self.api_sessionlog_list(params)
            if path == "/api/sessionlog/export.csv" and method == "GET":
                return self.api_sessionlog_export(params)
            if path == "/api/anomalies" and method == "GET":
                return self.api_anomalies_list(params)
            if path == "/api/anomalies/rules" and method in ("PUT", "POST"):
                return self.api_anomaly_rules_put()
            match = re.fullmatch(r"/api/anomalies/(\d+)", path)
            if match and method in ("PUT", "PATCH", "POST"):
                return self.api_anomaly_update(int(match.group(1)))
            if path == "/api/macros" and method == "GET":
                return self.api_macros_list()
            if path == "/api/macros" and method == "POST":
                return self.api_macros_create()
            match = re.fullmatch(r"/api/macros/(\d+)/run", path)
            if match and method == "POST":
                return self.api_macros_run(int(match.group(1)))
            match = re.fullmatch(r"/api/macros/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_macros_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_macros_delete(int(match.group(1)))
            if path == "/api/files/list" and method == "GET":
                return self.api_files_list(params)
            if path == "/api/files/download" and method == "GET":
                return self.api_files_download(params)
            if path == "/api/files/upload" and method == "POST":
                return self.api_files_upload()
            if path == "/api/files/action" and method == "POST":
                return self.api_files_action()
            if path == "/api/recordings/mp4" and method == "GET":
                return self.api_mp4_list()
            match = re.fullmatch(
                r"/api/recordings/([A-Za-z0-9-]+)/mp4", path)
            if match and method == "POST":
                return self.api_mp4_create(match.group(1))
            match = re.fullmatch(r"/api/recordings/mp4/(\d+)/download",
                                 path)
            if match and method == "GET":
                return self.api_mp4_download(int(match.group(1)))
            match = re.fullmatch(r"/api/recordings/mp4/(\d+)/cancel",
                                 path)
            if match and method == "POST":
                return self.api_mp4_cancel(int(match.group(1)))
            match = re.fullmatch(r"/api/recordings/mp4/(\d+)", path)
            if match and method == "DELETE":
                return self.api_mp4_delete(int(match.group(1)))
            if path == "/api/snippets" and method == "GET":
                return self.api_snippets_list()
            if path == "/api/snippets" and method == "POST":
                return self.api_snippets_create()
            match = re.fullmatch(r"/api/snippets/(\d+)", path)
            if match and method in ("PUT", "PATCH"):
                return self.api_snippets_update(int(match.group(1)))
            if match and method == "DELETE":
                return self.api_snippets_delete(int(match.group(1)))
            return self.error(404, "not found")
        except ApiError as exc:
            return self.error(exc.status, exc.message, exc.extra)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # honest 500, never a stack to the client
            try:
                return self.error(500, f"internal error: "
                                       f"{type(exc).__name__}")
            except Exception:
                pass

# ------------------------------------------------------- background / main
def health_loop():
    """Probe all connections every settings.health_interval_min
    (MOSGATE_HEALTH_INTERVAL seconds overrides; 0 disables)."""
    if HEALTH_INTERVAL_ENV == "0":
        return
    while True:
        try:
            if HEALTH_INTERVAL_ENV:
                interval = max(5, int(HEALTH_INTERVAL_ENV))
            else:
                with connect() as c:
                    interval = max(60, get_setting_int(
                        c, "health_interval_min", 5) * 60)
        except Exception:
            interval = 300
        time.sleep(interval)
        try:
            with connect() as c:
                rows = c.execute("SELECT * FROM connections").fetchall()
                for row in rows:
                    check_connection_health(c, row, actor="system")
                c.commit()
        except Exception:
            pass  # health loop must never take the app down

def ensure_certificate():
    """Self-signed cert in the data dir (MosVM pattern). Returns
    (None, None) honestly when cryptography is unavailable."""
    cert, key = DATA_DIR / "tls.crt", DATA_DIR / "tls.key"
    if cert.exists() and key.exists():
        return cert, key
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        private = rsa.generate_private_key(public_exponent=65537,
                                           key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                "MosGate")])
        sans = [x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        certificate = (x509.CertificateBuilder().subject_name(subject)
                       .issuer_name(subject).public_key(private.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(datetime.now(timezone.utc)
                                         - timedelta(days=1))
                       .not_valid_after(datetime.now(timezone.utc)
                                        + timedelta(days=3650))
                       .add_extension(x509.SubjectAlternativeName(sans),
                                      critical=False)
                       .sign(private, hashes.SHA256()))
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        key.chmod(0o600)
        return cert, key
    except Exception:
        return None, None

class QuietHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # Browsers dropping keep-alive/WS sockets is routine, not an
        # application error worth a traceback.
        pass

def make_server(host, port):
    server = QuietHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server

def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    RECORDINGS_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    # Compress any pre-1.0.2 recordings at rest (verified per file;
    # failures leave originals untouched). Synchronous so the deploy
    # log carries exact before/after numbers.
    try:
        with connect() as c:
            reaped = reap_stale_sessions(c)
            stats = migrate_recordings(c)
            enforce_retention(c)
            c.commit()
        if reaped:
            print(f"reaped {reaped} stale session(s) from before "
                  "restart", flush=True)
        print("recording compression migration: "
              f"{stats['compressed']} compressed, "
              f"{stats['already']} already, {stats['missing']} missing, "
              f"{stats['failed']} failed; {stats['before_bytes']} -> "
              f"{stats['after_bytes']} bytes", flush=True)
        for failure in stats["failures"]:
            print(f"recording migration failure {failure['id']}: "
                  f"{failure['error']}", flush=True)
    except Exception as exc:
        print(f"recording compression migration failed: {exc}",
              flush=True)
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=event_loop, daemon=True).start()
    threading.Thread(target=macro_scheduler_loop, daemon=True).start()
    server = make_server(HOST, PORT)
    print(f"MosGate {VERSION} listening on http://{HOST}:{PORT} "
          f"(guacd {GUACD_HOST}:{GUACD_PORT})", flush=True)
    if HTTPS_PORT:
        cert, key = ensure_certificate()
        if cert:
            try:
                https_server = make_server(HOST, HTTPS_PORT)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                https_server.socket = context.wrap_socket(
                    https_server.socket, server_side=True)
                threading.Thread(target=https_server.serve_forever,
                                 daemon=True).start()
                print(f"MosGate {VERSION} listening on "
                      f"https://{HOST}:{HTTPS_PORT}", flush=True)
            except Exception as exc:
                print(f"HTTPS disabled: {exc}", flush=True)
        else:
            print("HTTPS disabled: could not create self-signed "
                  "certificate (cryptography unavailable)", flush=True)
    server.serve_forever()

if __name__ == "__main__":
    import sys
    if "--migrate-recordings" in sys.argv:
        init_db()
        with connect() as _c:
            _stats = migrate_recordings(_c)
            _c.commit()
        print(json.dumps(_stats))
    else:
        main()
