#!/usr/bin/env python3
"""MosGate tests — pure helpers + API + fake-guacd tunnel end-to-end.

Run from repo root:  python3 -m unittest discover -s tests
Bare Python 3.12: no argon2/cryptography required (dev fallbacks),
no real guacd/hosts/credentials — a fake guacd TCP server in this file
speaks the Guacamole handshake and the browser side is a raw socket
doing a real HTTP WebSocket upgrade.
"""
import base64, gzip, hashlib, http.client, json, os, socket, struct, sys
import tempfile, threading, time, unittest, urllib.error, urllib.request
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["MOSGATE_DATA"] = tempfile.mkdtemp(prefix="mosgate-test-data-")
os.environ["MOSGATE_RECORDINGS"] = tempfile.mkdtemp(
    prefix="mosgate-test-recordings-")
os.environ["MOSGATE_HEALTH_INTERVAL"] = "0"
os.environ["MOSGATE_HTTPS_PORT"] = "0"
import app  # noqa: E402

BASE = None
COOKIES = {}


def req(method, path, body=None, cookie=None, raw=False):
    request = urllib.request.Request(
        BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Cookie": cookie} if cookie else {})})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            data = resp.read()
            return resp.status, (data if raw else
                                 json.loads(data or b"{}")), resp.headers
    except urllib.error.HTTPError as exc:
        data = exc.read()
        if raw:
            return exc.code, data, exc.headers
        try:
            return exc.code, json.loads(data or b"{}"), exc.headers
        except ValueError:
            return exc.code, {"raw": data.decode("utf-8", "replace")}, \
                exc.headers


def login(username, password, totp=None):
    body = {"username": username, "password": password}
    if totp:
        body["totp"] = totp
    status, data, headers = req("POST", "/api/login", body)
    cookie = (headers.get("Set-Cookie") or "").split(";")[0]
    return status, data, cookie


def setUpModule():
    global BASE
    app.init_db()
    server = app.make_server("127.0.0.1", 0)
    BASE = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    status, data, headers = req("POST", "/api/setup", {
        "username": "admin", "password": "test-password-123",
        "display_name": "Test Admin"})
    assert status == 201, data
    COOKIES["admin"] = headers.get("Set-Cookie").split(";")[0]
    for username, role in (("operator1", "Operator"),
                           ("readonly1", "Read-only"),
                           ("auditor1", "Auditor"),
                           ("admin1", "Admin")):
        status, data, _ = req("POST", "/api/users", {
            "username": username, "password": "test-password-123",
            "role": role}, COOKIES["admin"])
        assert status == 201, data
        status, data, cookie = login(username, "test-password-123")
        assert status == 200, data
        COOKIES[username] = cookie


def make_connection(cookie=None, **overrides):
    # Legacy tests exercise other features as non-super users;
    # strict-visibility tests opt out explicitly.
    body = {"name": "box-" + os.urandom(3).hex(), "protocol": "ssh",
            "hostname": "127.0.0.1", "visible_to_all": True}
    body.update(overrides)
    status, data, _ = req("POST", "/api/connections", body,
                          cookie or COOKIES["admin"])
    assert status == 201, data
    return data["connection"]


def make_credential(cookie=None, **overrides):
    body = {"name": "cred-" + os.urandom(3).hex(), "kind": "password",
            "username": "svc", "secret": "s3cret-value-123",
            "visible_to_all": True}
    body.update(overrides)
    status, data, _ = req("POST", "/api/credentials", body,
                          cookie or COOKIES["admin"])
    assert status == 201, data
    return data["credential"]


class A_PureTests(unittest.TestCase):
    def test_version_and_roles(self):
        self.assertEqual(app.VERSION, "1.3.0")
        self.assertEqual(set(app.role_permissions("Super Admin")),
                         set(app.PERMISSIONS))
        self.assertNotIn("users.manage", app.role_permissions("Admin"))
        self.assertIn("settings.manage", app.role_permissions("Admin"))
        self.assertIn("sessions.connect", app.role_permissions("Operator"))
        # 1.1.2 self-service: Operator creates own private items.
        self.assertIn("vault.view", app.role_permissions("Operator"))
        for perm in app.OWN_PERMISSIONS:
            self.assertIn(perm, app.role_permissions("Operator"))
            self.assertIn(perm, app.role_permissions("Admin"))
            self.assertNotIn(perm, app.role_permissions("Auditor"))
            self.assertNotIn(perm, app.role_permissions("Read-only"))
        # Recordings are Super-Admin-only (Mo, 2026-12-16).
        self.assertIn("recordings.view",
                      app.role_permissions("Super Admin"))
        for role in ("Admin", "Operator", "Auditor", "Read-only"):
            self.assertNotIn("recordings.view",
                             app.role_permissions(role), role)
        self.assertNotIn("sessions.connect",
                         app.role_permissions("Auditor"))
        self.assertEqual(app.role_permissions("Read-only"),
                         ["dashboard.view", "connections.view"])
        self.assertEqual(app.role_permissions("nope"), [])

    def test_help_sections(self):
        for key in ("Overview", "Connections", "Sessions & recording",
                    "Vault", "Users, profiles & assignments",
                    "Audit & reports", "Telegram (Super Admin only)",
                    "Log streaming (Super Admin only)", "Snippets",
                    "Limits"):
            self.assertIn(key, app.HELP)
        self.assertIn("only to Super Admins",
                      app.HELP["Sessions & recording"])
        self.assertIn("NOT recorded by default",
                      app.HELP["Sessions & recording"])
        self.assertIn("Audit metadata", app.HELP["Sessions & recording"])
        self.assertIn("Session tabs", app.HELP)
        self.assertIn("Alt+click", app.HELP["Session tabs"])
        self.assertIn("Stage 2", app.HELP["Limits"])
        self.assertIn("drive redirection is off", app.HELP["Limits"])

    def test_guac_instruction_encode(self):
        self.assertEqual(app.guac_instruction("select", "ssh"),
                         "6.select,3.ssh;")
        self.assertEqual(app.guac_instruction("", "abc"), "0.,3.abc;")
        self.assertEqual(app.guac_instruction("size", 1024, 768, 96),
                         "4.size,4.1024,3.768,2.96;")
        # Lengths are Unicode code points, not bytes/UTF-16 units.
        self.assertEqual(app.guac_instruction("key", "\U0001F600"),
                         "3.key,1.\U0001F600;")

    def test_guac_parser_partial_and_multiple(self):
        parser = app.GuacParser()
        self.assertEqual(parser.feed("4.sync,3.12"), [])
        out = parser.feed("3;3.nop;0.,4.ping,2.42;")
        self.assertEqual([o[0] for o in out], ["sync", "nop", ""])
        self.assertEqual(out[0][1], ["123"])
        self.assertEqual(out[2][1], ["ping", "42"])
        self.assertEqual(out[1][2], "3.nop;")

    def test_guac_parser_malformed(self):
        with self.assertRaises(app.GuacError):
            app.GuacParser().feed("x.bad;")
        with self.assertRaises(app.GuacError):
            app.GuacParser().feed("3.key!1.a;")

    def test_ws_accept_key_rfc6455_vector(self):
        self.assertEqual(
            app.ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_ws_frame_encode_lengths(self):
        small = app.ws_encode_frame("hi", opcode=1)
        self.assertEqual(small, b"\x81\x02hi")
        medium = app.ws_encode_frame(b"x" * 200, opcode=1)
        self.assertEqual(medium[1], 126)
        self.assertEqual(struct.unpack(">H", medium[2:4])[0], 200)
        large = app.ws_encode_frame(b"x" * 70000, opcode=2)
        self.assertEqual(large[1], 127)
        self.assertEqual(struct.unpack(">Q", large[2:10])[0], 70000)

    def _masked_frame(self, payload, opcode=1, fin=True):
        if isinstance(payload, str):
            payload = payload.encode()
        mask = b"\x01\x02\x03\x04"
        header = bytearray([(0x80 if fin else 0) | opcode])
        if len(payload) < 126:
            header.append(0x80 | len(payload))
        else:
            header.append(0x80 | 126)
            header += struct.pack(">H", len(payload))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return bytes(header) + mask + masked

    def test_ws_decoder_masked_and_fragmented(self):
        decoder = app.WSFrameDecoder()
        frame = self._masked_frame("3.key,1.a;")
        self.assertEqual(decoder.feed(frame[:3]), [])  # partial
        self.assertEqual(decoder.feed(frame[3:]), [(1, b"3.key,1.a;")])
        decoder = app.WSFrameDecoder()
        out = decoder.feed(self._masked_frame("hel", fin=False) +
                           self._masked_frame("lo", opcode=0))
        self.assertEqual(out, [(1, b"hello")])
        out = decoder.feed(self._masked_frame(b"", opcode=9))
        self.assertEqual(out, [(9, b"")])

    def test_secret_roundtrip_not_plaintext(self):
        token = app.encrypt_secret("correct horse battery staple")
        self.assertNotIn("correct horse", token)
        self.assertTrue(token.startswith(("fernet:", "dev1:")))
        self.assertEqual(app.decrypt_secret(token),
                         "correct horse battery staple")
        self.assertEqual(app.encrypt_secret(""), "")
        self.assertEqual(app.decrypt_secret(""), "")

    def test_password_hash(self):
        hashed = app.hash_password("a-very-long-password")
        self.assertNotIn("a-very-long", hashed)
        self.assertTrue(app.check_password("a-very-long-password", hashed))
        self.assertFalse(app.check_password("nope-nope-nope", hashed))

    def test_redact(self):
        self.assertNotIn("hunter2", app.redact_text("password=hunter2 ok"))
        key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
        self.assertNotIn("abc", app.redact_text(key))

    def test_totp_and_recovery(self):
        secret = app.generate_totp_secret()
        code = app.totp_code(secret, at_epoch=1_700_000_000)
        self.assertTrue(app.verify_totp(secret, code,
                                        at_epoch=1_700_000_000))
        self.assertTrue(app.verify_totp(secret, code,
                                        at_epoch=1_700_000_030))
        self.assertFalse(app.verify_totp(secret, "000000",
                                         at_epoch=1_700_000_000)
                         and code == "000000")
        self.assertIn("otpauth://totp/MosGate%3Aadmin",
                      app.otpauth_uri("admin", secret))
        codes = app.generate_recovery_codes()
        hashed = [app.hash_recovery_code(c) for c in codes]
        ok, remaining = app.check_recovery_code(codes[0], hashed)
        self.assertTrue(ok)
        self.assertEqual(len(remaining), len(codes) - 1)
        ok, _ = app.check_recovery_code(codes[0], remaining)
        self.assertFalse(ok)

    def test_validation_helpers(self):
        self.assertTrue(app.valid_hostname("host-1.example.local"))
        self.assertTrue(app.valid_hostname("192.168.1.10"))
        self.assertFalse(app.valid_hostname("https://host"))
        self.assertFalse(app.valid_hostname("host:22"))
        self.assertFalse(app.valid_hostname("-bad"))
        self.assertTrue(app.valid_mac("aa:bb:cc:dd:ee:ff"))
        self.assertFalse(app.valid_mac("aa:bb:cc"))
        self.assertTrue(app.valid_username("mo.islam"))
        self.assertFalse(app.valid_username("a b"))
        self.assertEqual(app.normalise_tags("Prod, ssh,prod,"),
                         ["prod", "ssh"])
        self.assertEqual(app.normalise_tags(["A", "b"]), ["a", "b"])

    def test_policy_validation(self):
        self.assertEqual(app.validate_policy({"disable_copy": True}),
                         {"clipboard_copy": False})
        self.assertEqual(app.validate_policy({"session_minutes": 30}),
                         {"session_minutes": 30})
        with self.assertRaises(app.ApiError):
            app.validate_policy({"bogus": True})
        with self.assertRaises(app.ApiError):
            app.validate_policy({"session_minutes": 0})
        self.assertEqual(app.validate_policy({"rdp_quality": "balanced"}),
                         {"rdp_quality": "balanced"})
        with self.assertRaises(app.ApiError):
            app.validate_policy({"rdp_quality": "ultra"})

    def test_options_validation(self):
        out = app.validate_options({"security": "TLS", "ignore_cert": True,
                                    "mac": "AA:BB:CC:DD:EE:FF"})
        self.assertEqual(out["security"], "tls")
        self.assertEqual(out["mac"], "aa:bb:cc:dd:ee:ff")
        with self.assertRaises(app.ApiError):
            app.validate_options({"security": "kerberos"})
        with self.assertRaises(app.ApiError):
            app.validate_options({"unknown_option": 1})
        with self.assertRaises(app.ApiError):
            app.validate_options({"mac": "not-a-mac"})
        self.assertEqual(
            app.validate_options({"rdp_quality": "quality"}),
            {"rdp_quality": "quality"})
        with self.assertRaises(app.ApiError):
            app.validate_options({"rdp_quality": "32bit"})

    def _params(self, protocol, options=None, credential=None, policy=None):
        conn = {"protocol": protocol, "hostname": "host1", "port": 1234,
                "username": "", "domain": "CORP",
                "options_json": json.dumps(options or {})}
        eff = {"credential_id": 1, "credential_source": "connection",
               "policy": dict(app.POLICY_DEFAULTS, **(policy or {}))}
        return app.build_connection_params(conn, eff, credential,
                                           "sess123", 1600, 900)

    def test_params_rdp_recording_and_policy(self):
        params = self._params(
            "rdp", {"security": "nla", "ignore_cert": True},
            {"kind": "password", "username": "alice", "secret": "pw123"},
            {"clipboard_copy": False})
        self.assertEqual(params["recording-path"], "/recordings")
        self.assertEqual(params["recording-name"], "sess123")
        self.assertEqual(params["create-recording-path"], "true")
        self.assertEqual(params["recording-include-keys"], "true")
        self.assertEqual(params["recording-exclude-output"], "false")
        self.assertEqual(params["recording-exclude-mouse"], "true")
        # Default preset is Efficient (existing RDP conns inherit it).
        self.assertEqual(params["color-depth"], "16")
        self.assertEqual(params["enable-wallpaper"], "false")
        self.assertEqual(params["password"], "pw123")
        self.assertEqual(params["username"], "alice")
        self.assertEqual(params["domain"], "CORP")
        self.assertEqual(params["ignore-cert"], "true")
        self.assertEqual(params["disable-copy"], "true")
        self.assertEqual(params["disable-paste"], "false")
        self.assertEqual(params["enable-drive"], "false")
        self.assertEqual(params["width"], "1600")
        self.assertEqual(params["dpi"], "96")

    def test_params_ssh_key(self):
        params = self._params(
            "ssh", {"font_size": 14, "color_scheme": "gray-black",
                    "host_key": "AAAA"},
            {"kind": "ssh_key", "username": "root",
             "secret": "PRIVATE", "passphrase": "phrase"})
        self.assertEqual(params["private-key"], "PRIVATE")
        self.assertEqual(params["passphrase"], "phrase")
        self.assertEqual(params["password"], "")
        self.assertEqual(params["font-name"], "monospace")
        self.assertEqual(params["font-size"], "14")
        self.assertEqual(params["host-key"], "AAAA")

    def test_params_vnc_read_only(self):
        params = self._params(
            "vnc", {}, {"kind": "password", "username": "",
                        "secret": "vncpw"}, {"read_only": True})
        self.assertEqual(params["password"], "vncpw")
        self.assertEqual(params["read-only"], "true")

    def test_rdp_quality_presets_exact(self):
        # Verified against Guacamole manual 1.5.x: color-depth max 24
        # (no 32), effects are enable-* booleans off by default.
        self.assertEqual(app.rdp_quality_params("efficient"), {
            "color-depth": "16", "enable-wallpaper": "false",
            "enable-theming": "false", "enable-font-smoothing": "false",
            "enable-full-window-drag": "false",
            "enable-desktop-composition": "false",
            "enable-menu-animations": "false",
            "resize-method": "display-update", "force-lossless": "false",
            "disable-bitmap-caching": "false",
            "disable-offscreen-caching": "false"})
        self.assertEqual(app.rdp_quality_params("balanced"), {
            "color-depth": "24", "enable-wallpaper": "false",
            "enable-theming": "false", "enable-font-smoothing": "true",
            "enable-full-window-drag": "false",
            "enable-desktop-composition": "false",
            "enable-menu-animations": "false",
            "resize-method": "display-update", "force-lossless": "false",
            "disable-bitmap-caching": "false",
            "disable-offscreen-caching": "false"})
        self.assertEqual(app.rdp_quality_params("quality"), {
            "color-depth": "24", "enable-wallpaper": "true",
            "enable-theming": "true", "enable-font-smoothing": "true",
            "enable-full-window-drag": "true",
            "enable-desktop-composition": "true",
            "enable-menu-animations": "true",
            "resize-method": "display-update", "force-lossless": "true",
            "disable-bitmap-caching": "false",
            "disable-offscreen-caching": "false"})
        self.assertEqual(app.rdp_quality_params("bogus"),
                         app.rdp_quality_params("efficient"))
        params = self._params("rdp", {"rdp_quality": "quality"})
        self.assertEqual(params["color-depth"], "24")
        self.assertEqual(params["force-lossless"], "true")

    def test_turbo_preset_exact_and_adaptive_option(self):
        self.assertEqual(app.rdp_quality_params("turbo"), {
            "color-depth": "16", "enable-wallpaper": "false",
            "enable-theming": "false", "enable-font-smoothing": "false",
            "enable-full-window-drag": "false",
            "enable-desktop-composition": "false",
            "enable-menu-animations": "false",
            "resize-method": "display-update", "force-lossless": "false",
            "disable-bitmap-caching": "false",
            "disable-offscreen-caching": "false",
            "disable-glyph-caching": "false", "disable-gfx": "true",
            "disable-audio": "true", "enable-audio-input": "false",
            "enable-printing": "false", "enable-drive": "false",
            "enable-touch": "false"})
        self.assertEqual(app.validate_options(
            {"rdp_quality": "turbo", "adaptive_quality": True}),
            {"rdp_quality": "turbo", "adaptive_quality": True})
        self.assertEqual(app.validate_policy(
            {"adaptive_quality": True}), {"adaptive_quality": True})
        conn = make_connection(name="rdp-turbo", protocol="rdp",
                               port=3389, options={
                                   "rdp_quality": "turbo",
                                   "adaptive_quality": True})
        self.assertEqual(conn["effective_rdp_quality"], "turbo")
        self.assertTrue(conn["adaptive_quality"])

    def test_adaptive_scale_hysteresis(self):
        # One laggy sample: no change. Two: step down.
        scale, bad, good, changed = app.adaptive_next_scale(
            1.0, 300, 20, 100, 0, 0)
        self.assertEqual((scale, changed), (1.0, False))
        scale, bad, good, changed = app.adaptive_next_scale(
            scale, 300, 20, 100, bad, good)
        self.assertEqual((scale, changed), (0.85, True))
        # Headroom needs four good evaluations to step back up.
        for _ in range(3):
            scale, bad, good, changed = app.adaptive_next_scale(
                scale, 20, 30, 40, bad, good)
            self.assertFalse(changed)
        scale, bad, good, changed = app.adaptive_next_scale(
            scale, 20, 30, 40, bad, good)
        self.assertEqual((scale, changed), (1.0, True))
        # Floor at 0.55, never below.
        scale, bad = 0.55, 1
        scale, bad, good, changed = app.adaptive_next_scale(
            scale, 900, 2, 900, bad, 0)
        self.assertEqual(scale, 0.55)

    def test_perf_sanitise_and_endpoint_ownership(self):
        perf = app.sanitise_perf({
            "avg_latency_ms": 42, "avg_fps": 9999, "preset": "turbo",
            "adaptive": True, "adaptive_scale": 0.7,
            "adaptive_events": [{"scale": 0.7, "rtt_ms": 300}],
            "secret": "hunter2", "note": "free text"})
        self.assertEqual(perf["avg_latency_ms"], 42)
        self.assertEqual(perf["avg_fps"], 240)  # clamped
        self.assertNotIn("secret", perf)
        self.assertNotIn("note", perf)
        conn = make_connection(name="perf-ssh", protocol="ssh", port=22)
        status, data, _ = req("POST", "/api/sessions", {
            "connection_id": conn["id"], "width": 1280, "height": 720},
            COOKIES["admin"])
        self.assertEqual(status, 201, data)
        sid = data["session_id"]
        status, data, _ = req(
            "POST", f"/api/sessions/{sid}/perf",
            {"avg_latency_ms": 35, "p95_latency_ms": 90,
             "avg_rtt_ms": 12, "avg_fps": 24, "bytes_in": 123456,
             "preset": "turbo", "adaptive": True,
             "adaptive_scale": 0.85,
             "adaptive_events": [{"scale": 0.85, "rtt_ms": 260}]},
            COOKIES["admin"])
        self.assertEqual(status, 200, data)
        self.assertEqual(data["perf"]["avg_latency_ms"], 35)
        # Another user cannot write perf for admin's session.
        status, _d, _ = req("POST", f"/api/sessions/{sid}/perf",
                            {"avg_fps": 1}, COOKIES["operator1"])
        self.assertEqual(status, 404)
        # Stored + visible in session list + report aggregation.
        status, data, _ = req("GET", "/api/sessions", None,
                              COOKIES["admin"])
        mine = [x for x in data["sessions"] if x["id"] == sid]
        self.assertTrue(mine and mine[0]["perf"]["avg_fps"] == 24)
        status, data, _ = req("POST", "/api/reports/preview",
                              {"sections": ["performance"]},
                              COOKIES["admin"])
        self.assertEqual(status, 200, data)
        self.assertGreaterEqual(
            data["performance"]["sessions_measured"], 1)
        req("POST", f"/api/sessions/{sid}/end", {"confirm": True},
            COOKIES["admin"])

    def test_frontend_perf_overlay_markers(self):
        html = (Path(app.__file__).parent / "index.html").read_text()
        for marker in ("perfoverlay", "perf-toggle", "mosgate-ping",
                       "adaptiveNextScale", "Turbo — fastest",
                       "Adaptive quality", "browser↔MosGate",
                       "requestAnimationFrame", "postPerf"):
            self.assertIn(marker, html, marker)

    def test_recording_policy_by_role(self):
        self.assertTrue(app.recording_enabled_for_user(
            {"role": "Operator", "record_own_sessions": 0}))
        self.assertTrue(app.recording_enabled_for_user(
            {"role": "Admin", "record_own_sessions": 0}))
        self.assertTrue(app.recording_enabled_for_user(
            {"role": "Auditor"}))
        self.assertFalse(app.recording_enabled_for_user(
            {"role": "Super Admin", "record_own_sessions": 0}))
        self.assertFalse(app.recording_enabled_for_user(
            {"role": "Super Admin"}))
        self.assertTrue(app.recording_enabled_for_user(
            {"role": "Super Admin", "record_own_sessions": 1}))
        # Unrecorded session: no recording-* params sent to guacd.
        conn = {"protocol": "ssh", "hostname": "h", "port": 22,
                "username": "", "domain": "", "options_json": "{}"}
        eff = {"credential_id": None, "policy": dict(app.POLICY_DEFAULTS)}
        params = app.build_connection_params(
            conn, eff, None, "sessX", recording_enabled=False)
        self.assertFalse([k for k in params
                          if k.startswith("recording-")])

    def test_frontend_tab_behaviour(self):
        html = (Path(app.__file__).parent / "index.html").read_text()
        # Click-to-open with focus-existing dedupe (mRemote-style).
        self.assertIn("function openConnection(c)", html)
        self.assertIn("focusSessionTab(existing.key)", html)
        self.assertIn("if(e.altKey)inspectConnection(id)", html)
        self.assertIn('data-act="inspect-conn"', html)
        self.assertNotIn("double-click to connect", html)
        self.assertNotIn("dblclick", html)
        # Tab strip: state + REC, menu actions, shortcuts, overflow.
        for marker in ("tabrec", "Not recorded", "duplicate-session",
                       "split-with", "popout-session", "reconnect",
                       "closeSessionTab", "overflow-x:auto",
                       "e.key===']'", "Alt+click or \u24d8 inspects"):
            self.assertIn(marker, html, marker)
        # Tab strip lives outside centreSessions so Manage views keep it.
        self.assertLess(html.index('id="sesstabs"'),
                        html.index('id="centreSessions"'))

    def test_wol_packet(self):
        packet = app.build_wol_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:12], bytes.fromhex("aabbccddeeff"))
        self.assertEqual(packet[12:18], bytes.fromhex("aabbccddeeff"))
        with self.assertRaises(app.ApiError):
            app.build_wol_packet("zz:bb:cc:dd:ee:ff")

    def test_tcp_health_closed_port(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        status, ms, error = app.tcp_health("127.0.0.1", port, timeout=2)
        self.assertEqual(status, "offline")
        self.assertIsNone(ms)
        self.assertTrue(error)

    def test_telegram_quiet_and_matching(self):
        self.assertTrue(app.in_quiet_hours(
            "22:00", "07:00", now=datetime(2026, 1, 1, 23, 30)))
        self.assertTrue(app.in_quiet_hours(
            "22:00", "07:00", now=datetime(2026, 1, 1, 6, 0)))
        self.assertFalse(app.in_quiet_hours(
            "22:00", "07:00", now=datetime(2026, 1, 1, 12, 0)))
        self.assertFalse(app.in_quiet_hours("", "", now=datetime.now()))
        rule = {"enabled": 1, "trigger_type": "host_down",
                "filters_json": "{}", "quiet_start": "", "quiet_end": ""}
        self.assertTrue(app.telegram_rule_matches(
            rule, {"type": "host_down"}))
        self.assertFalse(app.telegram_rule_matches(
            rule, {"type": "host_up"}))
        self.assertFalse(app.telegram_rule_matches(
            dict(rule, enabled=0), {"type": "host_down"}))
        self.assertEqual(app.mask_token("123456:abcdefwxyz"), "••••wxyz")
        self.assertNotIn("abcdef", app.mask_token("123456:abcdefwxyz"))

    def test_recording_path_traversal_safe(self):
        path = app.recording_file_path("../../etc/passwd")
        self.assertEqual(path.parent, app.RECORDINGS_DIR)
        self.assertEqual(path.name, "passwd")
        self.assertIsNone(app.recording_file_path(""))

    def test_handshake_args_order_and_version(self):
        """Fake guacd over a socketpair: params map onto args order,
        unknown args get empty strings, VERSION_ is echoed first."""
        client, server = socket.socketpair()
        captured = {}

        def fake_guacd():
            parser = app.GuacParser()
            buf = []
            while True:
                data = server.recv(65536)
                if not data:
                    return
                for opcode, args, _raw in parser.feed(data.decode()):
                    buf.append((opcode, args))
                    if opcode == "select":
                        server.sendall(app.guac_instruction(
                            "args", "VERSION_1_5_0", "hostname", "password",
                            "recording-name", "some-unknown-param",
                            "port").encode())
                    elif opcode == "connect":
                        captured["instructions"] = buf
                        captured["connect"] = args
                        server.sendall(
                            (app.guac_instruction("ready", "ready-id-1") +
                             app.guac_instruction("sync", "42")).encode())
                        return
        thread = threading.Thread(target=fake_guacd, daemon=True)
        thread.start()
        ready, _parser, queued = app.guacd_handshake(
            client, "ssh",
            {"hostname": "h1", "password": "pw", "recording-name": "s1",
             "port": "22", "not-asked": "never-sent"},
            1024, 768, "Europe/London")
        thread.join(timeout=5)
        self.assertEqual(ready, "ready-id-1")
        self.assertEqual([q[0] for q in queued], ["sync"])
        opcodes = [i[0] for i in captured["instructions"]]
        self.assertEqual(opcodes, ["select", "size", "audio", "video",
                                   "image", "timezone", "connect"])
        self.assertEqual(captured["connect"],
                         ["VERSION_1_5_0", "h1", "pw", "s1", "", "22"])
        tz = [i for i in captured["instructions"]
              if i[0] == "timezone"][0]
        self.assertEqual(tz[1], ["Europe/London"])
        client.close()
        server.close()

    def test_handshake_error_instruction(self):
        client, server = socket.socketpair()

        def fake_guacd():
            parser = app.GuacParser()
            while True:
                data = server.recv(65536)
                if not data:
                    return
                for opcode, _args, _raw in parser.feed(data.decode()):
                    if opcode == "select":
                        server.sendall(app.guac_instruction(
                            "args", "hostname").encode())
                    elif opcode == "connect":
                        server.sendall(app.guac_instruction(
                            "error", "Connection refused", "519").encode())
                        return
        threading.Thread(target=fake_guacd, daemon=True).start()
        with self.assertRaises(app.GuacError) as ctx:
            app.guacd_handshake(client, "vnc", {"hostname": "h"})
        self.assertEqual(ctx.exception.code, 519)
        client.close()
        server.close()


class B_ApiTests(unittest.TestCase):
    def test_healthz_and_status_unauthenticated(self):
        status, data, _ = req("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(data["version"], "1.3.0")
        self.assertFalse(data["setup_required"])
        status, data, _ = req("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(data["authenticated"])
        self.assertNotIn("counts", data)

    def test_second_setup_rejected_and_login_flow(self):
        status, _data, _ = req("POST", "/api/setup", {
            "username": "second", "password": "test-password-123"})
        self.assertEqual(status, 409)
        status, data, _cookie = login("admin", "wrong-password")
        self.assertEqual(status, 401)
        status, data, cookie = login("admin", "test-password-123")
        self.assertEqual(status, 200)
        self.assertEqual(data["user"]["role"], "Super Admin")
        status, data, _ = req("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        status, _data, _ = req("POST", "/api/logout", {}, cookie)
        self.assertEqual(status, 200)
        status, _data, _ = req("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 401)

    def test_status_authenticated_shape(self):
        status, data, _ = req("GET", "/api/status", cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertTrue(data["authenticated"])
        for key in ("connections", "online", "degraded", "offline",
                    "active_sessions", "recordings_7d", "approvals"):
            self.assertIn(key, data["counts"])
        self.assertEqual(data["counts"]["approvals"], 0)  # Stage 2
        self.assertIn("reachable", data["gateway"])
        policy = data["recording_policy"]
        self.assertFalse(policy["record_all"])
        self.assertTrue(policy["record_non_super_admin"])
        self.assertFalse(policy["super_admin_default"])
        self.assertTrue(policy["recordings_super_admin_only"])
        self.assertEqual(policy["compression"], "gzip")
        self.assertTrue(policy["exclude_mouse"])
        self.assertEqual(policy["rdp_default_quality"], "efficient")
        self.assertIn("warning", data["recording_disk"])
        self.assertIsInstance(data["attention"], list)

    def test_rbac_denials(self):
        status, _d, _ = req("POST", "/api/connections",
                            {"name": "x", "protocol": "ssh",
                             "hostname": "h"}, COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("GET", "/api/connections",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/audit",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        conn = make_connection()
        status, _d, _ = req("POST", "/api/sessions",
                            {"connection_id": conn["id"]},
                            COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("POST", "/api/sessions",
                            {"connection_id": conn["id"]},
                            COOKIES["auditor1"])
        self.assertEqual(status, 403)
        for path in ("/api/audit", "/api/reports/summary"):
            status, _d, _ = req("GET", path, cookie=COOKIES["auditor1"])
            self.assertEqual(status, 200, path)
        # Recordings list/play/download: Super Admins only.
        for who in ("admin1", "operator1", "auditor1", "readonly1"):
            for path in ("/api/recordings",
                         "/api/recordings/whatever/download",
                         "/api/recordings/whatever/stream"):
                status, _d, _ = req("GET", path, cookie=COOKIES[who])
                self.assertEqual(status, 403, (who, path))
        # No recording counts/disk leak in status for non-Super-Admins.
        status, data, _ = req("GET", "/api/status",
                              cookie=COOKIES["operator1"])
        self.assertIsNone(data["counts"]["recordings_7d"])
        self.assertIsNone(data["recording_disk"])
        self.assertIsNone(data["recordings_disk"])
        status, data, _ = req("GET", "/api/reports/summary",
                              cookie=COOKIES["auditor1"])
        self.assertIsNone(data["report"]["recording_bytes"])
        self.assertIsNone(data["report"]["recording_disk"])
        status, data, _ = req("GET", "/api/settings",
                              cookie=COOKIES["admin1"])
        self.assertEqual(status, 200)
        self.assertIsNone(data["settings"]["recording_cap_mb"])
        self.assertIsNone(data["settings"]["recording_disk"])
        status, _d, _ = req("PUT", "/api/settings",
                            {"recording_cap_mb": 256}, COOKIES["admin1"])
        self.assertEqual(status, 403)
        # 1.1.2: Operator lists vault (own/linked/visible only);
        # Read-only still cannot.
        status, _d, _ = req("GET", "/api/credentials",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/credentials",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("GET", "/api/users", cookie=COOKIES["admin1"])
        self.assertEqual(status, 403)  # Admin cannot manage users
        status, _d, _ = req("GET", "/api/settings", cookie=COOKIES["admin1"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/connections")  # no cookie
        self.assertEqual(status, 401)

    def test_users_crud_and_guards(self):
        status, data, _ = req("POST", "/api/users", {
            "username": "tempuser", "role": "Operator"}, COOKIES["admin"])
        self.assertEqual(status, 201)
        self.assertIn("temp_password", data)  # generated, shown once
        self.assertTrue(data["user"]["must_change_password"])
        temp_id = data["user"]["id"]
        status, _d, _ = req("POST", "/api/users", {
            "username": "tempuser", "password": "test-password-123"},
            COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("POST", "/api/users", {
            "username": "weakuser", "password": "short"}, COOKIES["admin"])
        self.assertEqual(status, 400)
        status, data, _ = req("POST",
                              f"/api/users/{temp_id}/reset-password", {},
                              COOKIES["admin"])
        self.assertEqual(status, 200)
        status, data, _cookie = login("tempuser", data["temp_password"])
        self.assertEqual(status, 200)
        # Self / last-Super-Admin guards (admin is id 1, only Super Admin)
        status, _d, _ = req("DELETE", "/api/users/1", {"confirm": True},
                            COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("PUT", "/api/users/1", {"active": False},
                            COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("PUT", "/api/users/1", {"role": "Admin"},
                            COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("DELETE", f"/api/users/{temp_id}", {},
                            COOKIES["admin"])
        self.assertEqual(status, 400)  # confirm required
        status, _d, _ = req("DELETE", f"/api/users/{temp_id}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)

    def test_login_rate_limit(self):
        req("POST", "/api/users", {"username": "lockuser",
                                   "password": "test-password-123",
                                   "role": "Read-only"}, COOKIES["admin"])
        for _ in range(5):
            status, _d, _c = login("lockuser", "wrong-password")
            self.assertEqual(status, 401)
        status, _d, _c = login("lockuser", "test-password-123")
        self.assertEqual(status, 429)

    def test_totp_flow_and_recovery(self):
        req("POST", "/api/users", {"username": "totpuser",
                                   "password": "test-password-123",
                                   "role": "Operator"}, COOKIES["admin"])
        status, _d, cookie = login("totpuser", "test-password-123")
        self.assertEqual(status, 200)
        status, data, _ = req("POST", "/api/me/totp/enrol", {}, cookie)
        self.assertEqual(status, 200)
        secret = data["secret"]
        self.assertIn("otpauth://", data["otpauth_uri"])
        status, _d, _ = req("POST", "/api/me/totp/confirm",
                            {"code": "000000"}, cookie)
        if app.totp_code(secret) != "000000":
            self.assertEqual(status, 401)
        status, data, _ = req("POST", "/api/me/totp/confirm",
                              {"code": app.totp_code(secret)}, cookie)
        self.assertEqual(status, 200)
        recovery = data["recovery_codes"]
        self.assertEqual(len(recovery), 8)
        req("POST", "/api/logout", {}, cookie)
        status, data, _c = login("totpuser", "test-password-123")
        self.assertEqual(status, 401)
        self.assertTrue(data["totp_required"])
        status, _d, cookie = login("totpuser", "test-password-123",
                                   totp=app.totp_code(secret))
        self.assertEqual(status, 200)
        req("POST", "/api/logout", {}, cookie)
        status, _d, cookie = login("totpuser", "test-password-123",
                                   totp=recovery[0])
        self.assertEqual(status, 200)
        req("POST", "/api/logout", {}, cookie)
        status, _d, _c = login("totpuser", "test-password-123",
                               totp=recovery[0])  # consumed
        self.assertEqual(status, 401)

    def test_folder_inheritance(self):
        cred_a = make_credential(name="folder-cred")
        cred_b = make_credential(name="own-cred")
        status, data, _ = req("POST", "/api/folders", {
            "name": "Parent", "credential_id": cred_a["id"],
            "policy": {"clipboard_copy": False, "session_minutes": 30}},
            COOKIES["admin"])
        self.assertEqual(status, 201)
        parent = data["folder"]
        status, data, _ = req("POST", "/api/folders", {
            "name": "Child", "parent_id": parent["id"],
            "policy": {"read_only": True}}, COOKIES["admin"])
        child = data["folder"]
        conn = make_connection(folder_id=child["id"])
        self.assertEqual(conn["effective_credential_id"], cred_a["id"])
        self.assertEqual(conn["credential_source"], "folder")
        policy = conn["effective_policy"]
        self.assertFalse(policy["clipboard_copy"])
        self.assertTrue(policy["clipboard_paste"])
        self.assertTrue(policy["read_only"])
        self.assertEqual(policy["session_minutes"], 30)
        own = make_connection(folder_id=child["id"],
                              credential_id=cred_b["id"],
                              options={"policy": {"clipboard_paste": False}})
        self.assertEqual(own["effective_credential_id"], cred_b["id"])
        self.assertEqual(own["credential_source"], "connection")
        self.assertFalse(own["effective_policy"]["clipboard_paste"])
        self.assertFalse(own["effective_policy"]["clipboard_copy"])
        # Cycle + delete guards
        status, _d, _ = req("PUT", f"/api/folders/{parent['id']}",
                            {"parent_id": child["id"]}, COOKIES["admin"])
        self.assertEqual(status, 400)
        # Default delete is safe: folder only, connections unfiled,
        # subfolder moves up. Cascade is the explicit destructive path.
        status, data, _ = req("DELETE", f"/api/folders/{parent['id']}",
                              {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertEqual(data["deleted_folders"], 1)
        self.assertEqual(data["deleted_connections"], 0)
        status, data, _ = req("GET", "/api/folders", cookie=COOKIES["admin"])
        remaining = {f["id"]: f for f in data["folders"]}
        self.assertIn(child["id"], remaining)
        self.assertIsNone(remaining[child["id"]]["parent_id"])
        status, data, _ = req("DELETE", f"/api/folders/{child['id']}",
                              {"confirm": True, "cascade": True},
                              COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertEqual(data["deleted_folders"], 1)
        self.assertEqual(data["deleted_connections"], 2)

    def test_vault_secret_never_returned_and_encrypted(self):
        cred = make_credential(secret="top-secret-value-99")
        self.assertNotIn("top-secret", json.dumps(cred))
        self.assertTrue(cred["has_secret"])
        status, data, _ = req("GET", "/api/credentials",
                              cookie=COOKIES["admin"])
        self.assertNotIn("top-secret", json.dumps(data))
        with app.connect() as c:
            row = c.execute("SELECT secret_enc FROM credentials WHERE id=?",
                            (cred["id"],)).fetchone()
        self.assertNotIn("top-secret", row[0])
        self.assertEqual(app.decrypt_secret(row[0]), "top-secret-value-99")
        # Blank secret on update keeps existing; new secret rotates.
        status, _d, _ = req("PUT", f"/api/credentials/{cred['id']}",
                            {"name": "renamed", "secret": ""},
                            COOKIES["admin"])
        self.assertEqual(status, 200)
        with app.connect() as c:
            kept = c.execute("SELECT secret_enc FROM credentials WHERE id=?",
                             (cred["id"],)).fetchone()[0]
        self.assertEqual(kept, row[0])
        req("PUT", f"/api/credentials/{cred['id']}",
            {"secret": "rotated-secret-1"}, COOKIES["admin"])
        with app.connect() as c:
            rotated = c.execute(
                "SELECT secret_enc FROM credentials WHERE id=?",
                (cred["id"],)).fetchone()[0]
        self.assertEqual(app.decrypt_secret(rotated), "rotated-secret-1")
        # In-use delete guard, then force.
        conn = make_connection(credential_id=cred["id"])
        status, _d, _ = req("DELETE", f"/api/credentials/{cred['id']}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("DELETE", f"/api/credentials/{cred['id']}",
                            {"confirm": True, "force": True},
                            COOKIES["admin"])
        self.assertEqual(status, 200)
        status, data, _ = req("GET", f"/api/connections/{conn['id']}",
                              cookie=COOKIES["admin"])
        self.assertIsNone(data["connection"]["credential_id"])

    def test_connection_crud_validation_and_defaults(self):
        for protocol, port in (("rdp", 3389), ("ssh", 22), ("vnc", 5900), ("telnet", 23)):
            conn = make_connection(protocol=protocol)
            self.assertEqual(conn["port"], port)
        for body in ({"name": "x", "protocol": "gopher", "hostname": "h"},
                     {"name": "x", "protocol": "ssh",
                      "hostname": "https://h"},
                     {"name": "x", "protocol": "ssh", "hostname": "h",
                      "port": 70000},
                     {"name": "", "protocol": "ssh", "hostname": "h"},
                     {"name": "x", "protocol": "rdp", "hostname": "h",
                      "options": {"security": "bogus"}},
                     {"name": "x", "protocol": "ssh", "hostname": "h",
                      "folder_id": 99999}):
            status, _d, _ = req("POST", "/api/connections", body,
                                COOKIES["admin"])
            self.assertEqual(status, 400, body)
        conn = make_connection(name="crud-box", tags="prod,ssh")
        self.assertEqual(conn["tags"], ["prod", "ssh"])
        status, data, _ = req("PUT", f"/api/connections/{conn['id']}",
                              {"favourite": True, "notes": "hello"},
                              COOKIES["admin"])
        self.assertTrue(data["connection"]["favourite"])
        status, data, _ = req("GET", "/api/connections?q=crud-box",
                              cookie=COOKIES["admin"])
        self.assertEqual(len(data["connections"]), 1)
        status, _d, _ = req("DELETE", f"/api/connections/{conn['id']}", {},
                            COOKIES["admin"])
        self.assertEqual(status, 400)
        status, _d, _ = req("DELETE", f"/api/connections/{conn['id']}",
                            {"confirm": True}, COOKIES["operator1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("DELETE", f"/api/connections/{conn['id']}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)

    def test_bulk_actions(self):
        a = make_connection(name="bulk-a")
        b = make_connection(name="bulk-b")
        status, data, _ = req("POST", "/api/connections/bulk",
                              {"ids": [a["id"], b["id"]], "action": "tag",
                               "tag": "bulk"}, COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertTrue(all(r["ok"] for r in data["results"]))
        status, data, _ = req("POST", "/api/connections/bulk",
                              {"ids": [a["id"]], "action": "favourite"},
                              COOKIES["admin"])
        self.assertEqual(status, 200)
        status, data, _ = req("GET", "/api/connections?tag=bulk",
                              cookie=COOKIES["admin"])
        self.assertEqual(len(data["connections"]), 2)
        # 1.1.2: Operator may bulk-tag only OWN hosts; a/b are
        # admin's, so the per-item result is a refusal, and
        # Read-only is denied outright.
        status, data, _ = req("POST", "/api/connections/bulk",
                              {"ids": [a["id"]], "action": "tag",
                               "tag": "nope"}, COOKIES["operator1"])
        self.assertEqual(status, 200)
        self.assertFalse(data["results"][0]["ok"])
        status, _d, _ = req("POST", "/api/connections/bulk",
                            {"ids": [a["id"]], "action": "tag",
                             "tag": "nope"}, COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("POST", "/api/connections/bulk",
                            {"ids": [], "action": "tag", "tag": "x"},
                            COOKIES["admin"])
        self.assertEqual(status, 400)

    def test_health_check_online_and_offline(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            conn = make_connection(hostname="127.0.0.1", port=port)
            status, data, _ = req("POST",
                                  f"/api/connections/{conn['id']}/health",
                                  {}, COOKIES["operator1"])
            self.assertEqual(status, 200)
            self.assertEqual(data["health_status"], "online")
            self.assertIsNotNone(data["health_ms"])
        finally:
            listener.close()
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        conn = make_connection(hostname="127.0.0.1", port=closed_port)
        status, data, _ = req("POST", f"/api/connections/{conn['id']}/health",
                              {}, COOKIES["admin"])
        self.assertEqual(data["health_status"], "offline")
        status, data, _ = req("GET", "/api/status", cookie=COOKIES["admin"])
        self.assertTrue(any(a["id"] == conn["id"]
                            for a in data["attention"]))

    def test_wol_endpoint(self):
        sent = []
        original = app.send_wol_packet
        app.send_wol_packet = lambda mac, **kw: sent.append(mac) or 102
        try:
            conn = make_connection(options={"mac": "aa:bb:cc:dd:ee:ff"})
            status, data, _ = req("POST",
                                  f"/api/connections/{conn['id']}/wol", {},
                                  COOKIES["operator1"])
            self.assertEqual(status, 200)
            self.assertEqual(sent, ["aa:bb:cc:dd:ee:ff"])
            bare = make_connection()
            status, _d, _ = req("POST", f"/api/connections/{bare['id']}/wol",
                                {}, COOKIES["admin"])
            self.assertEqual(status, 400)
        finally:
            app.send_wol_packet = original

    def test_audit_filters_and_csv(self):
        conn = make_connection(name="audit-box", protocol="vnc")
        req("DELETE", f"/api/connections/{conn['id']}", {"confirm": True},
            COOKIES["admin"])
        status, data, _ = req("GET", "/api/audit?action=connection.delete"
                              "&severity=critical&user=admin",
                              cookie=COOKIES["auditor1"])
        self.assertEqual(status, 200)
        self.assertTrue(any(r["object"] == "audit-box"
                            for r in data["audit"]))
        status, data, _ = req("GET", "/api/audit?protocol=vnc&q=audit-box",
                              cookie=COOKIES["admin"])
        self.assertTrue(data["total"] >= 2)
        status, data, _ = req("GET", "/api/audit?severity=bogus",
                              cookie=COOKIES["admin"])
        self.assertEqual(status, 400)
        status, raw, headers = req("GET", "/api/audit/export.csv"
                                   "?action=connection.delete",
                                   cookie=COOKIES["admin"], raw=True)
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers.get("Content-Type"))
        text = raw.decode()
        self.assertTrue(text.startswith("id,ts,username,action"))
        self.assertIn("audit-box", text)
        self.assertNotIn("s3cret", text)

    def test_settings_validation_and_status_disk(self):
        status, data, _ = req("GET", "/api/settings", cookie=COOKIES["admin"])
        self.assertEqual(data["settings"]["recording_cap_mb"], 512)
        self.assertEqual(data["settings"]["recording_retention_days"], 30)
        status, _d, _ = req("PUT", "/api/settings",
                            {"recording_cap_mb": 0}, COOKIES["admin"])
        self.assertEqual(status, 400)
        status, data, _ = req("PUT", "/api/settings",
                              {"session_max_minutes": 90},
                              COOKIES["admin"])
        self.assertEqual(data["settings"]["session_max_minutes"], 90)
        req("PUT", "/api/settings", {"session_max_minutes": 120},
            COOKIES["admin"])
        status, _d, _ = req("PUT", "/api/settings",
                            {"session_max_minutes": 90},
                            COOKIES["operator1"])
        self.assertEqual(status, 403)
        # 1.0.2 recording-efficiency settings.
        status, data, _ = req("GET", "/api/settings",
                              cookie=COOKIES["admin"])
        self.assertTrue(data["settings"]["recording_exclude_mouse"])
        self.assertEqual(data["settings"]["rdp_default_quality"],
                         "efficient")
        status, _d, _ = req("PUT", "/api/settings",
                            {"rdp_default_quality": "ultra"},
                            COOKIES["admin"])
        self.assertEqual(status, 400)
        status, data, _ = req("PUT", "/api/settings",
                              {"rdp_default_quality": "balanced",
                               "recording_exclude_mouse": False},
                              COOKIES["admin"])
        self.assertEqual(data["settings"]["rdp_default_quality"],
                         "balanced")
        self.assertFalse(data["settings"]["recording_exclude_mouse"])
        req("PUT", "/api/settings",
            {"rdp_default_quality": "efficient",
             "recording_exclude_mouse": True}, COOKIES["admin"])

    def test_telegram_api_masking(self):
        # Telegram is Super-Admin-only (Mo, 2026-12-17).
        for cookie in (COOKIES["operator1"], COOKIES["admin1"],
                       COOKIES["auditor1"], COOKIES["readonly1"]):
            status, _d, _ = req("GET", "/api/telegram", cookie=cookie)
            self.assertEqual(status, 403)
            status, _d, _ = req("GET", "/api/me/telegram", cookie=cookie)
            self.assertEqual(status, 403)
            status, _d, _ = req("POST", "/api/telegram/test", {},
                                cookie)
            self.assertEqual(status, 403)
        status, data, _ = req("GET", "/api/telegram",
                              cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        status, data, _ = req("PUT", "/api/telegram", {
            "enabled": True, "bot_token": "123456:AAEtesttokenvalue123456",
            "chat_id": "4242"}, COOKIES["admin"])
        self.assertEqual(status, 200)
        tg = data["telegram"]
        self.assertTrue(tg["has_token"])
        self.assertNotIn("AAEtesttoken", json.dumps(tg))
        self.assertTrue(tg["bot_token_masked"].startswith("••••"))
        # Blank token on update keeps the stored one.
        status, data, _ = req("PUT", "/api/telegram", {
            "enabled": False, "bot_token": "", "chat_id": "4242"},
            COOKIES["admin"])
        self.assertTrue(data["telegram"]["has_token"])
        # Rules: create + preview + validation.
        status, data, _ = req("POST", "/api/telegram/rules", {
            "name": "xyz logs in", "trigger_type": "login",
            "filters": {"username": "xyz"},
            "template": "{user} logged in from {ip}"}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        rule_id = data["rule"]["id"]
        status, data, _ = req("POST", "/api/telegram/preview",
                              {"template": "{user} logged in"},
                              COOKIES["admin"])
        self.assertIn("xyz logged in", data["preview"])
        status, _d, _ = req("POST", "/api/telegram/rules",
                            {"name": "bad", "trigger_type": "nope"},
                            COOKIES["admin"])
        self.assertEqual(status, 400)
        status, _d, _ = req("DELETE", f"/api/telegram/rules/{rule_id}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)

    def test_telegram_dispatch_cooldown_and_quiet(self):
        with app.connect() as c:
            c.execute("INSERT INTO telegram_config(id,enabled,bot_token_enc,"
                      "chat_id) VALUES(1,1,?,'99') ON CONFLICT(id) DO "
                      "UPDATE SET enabled=1,bot_token_enc=excluded."
                      "bot_token_enc,chat_id='99'",
                      (app.encrypt_secret("123456:AAEtesttokenvalue123456"),))
            c.execute("DELETE FROM telegram_alert_rules WHERE "
                      "name='test host down'")
            cur = c.execute(
                "INSERT INTO telegram_alert_rules(name,enabled,trigger_type,"
                "filters_json,template,cooldown_min) VALUES('test host "
                "down',1,'host_down','{}','down {host}',30)")
            rule_id = cur.lastrowid
            c.execute("DELETE FROM telegram_history WHERE rule_id=?",
                      (rule_id,))
            c.commit()
        calls = []

        class FakeResponse:
            def read(self, _n=-1):
                return b'{"ok": true}'
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def opener(request, timeout=None):
            calls.append(request.full_url)
            return FakeResponse()

        event = {"type": "host_down", "trigger": "host_down",
                 "action": "connection.health", "host": "h1",
                 "title": "Host down: x", "event_key": "host_down:999"}
        self.assertEqual(app.dispatch_telegram_event(event, opener=opener), 1)
        self.assertIn("bot123456:", calls[0])
        # Cooldown suppresses the same event key.
        self.assertEqual(app.dispatch_telegram_event(event, opener=opener), 0)
        # Other trigger never sends.
        self.assertEqual(app.dispatch_telegram_event(
            {"type": "host_up", "trigger": "host_up",
             "action": "connection.health", "event_key": "host_up:999"},
            opener=opener), 0)
        # Quiet hours suppress a fresh event.
        with app.connect() as c:
            c.execute("UPDATE telegram_alert_rules SET quiet_start='00:00',"
                      "quiet_end='23:59' WHERE id=?", (rule_id,))
            c.commit()
        self.assertEqual(app.dispatch_telegram_event(
            dict(event, event_key="host_down:1000"), opener=opener,
            now=datetime(2026, 1, 1, 12, 0)), 0)
        with app.connect() as c:
            c.execute("DELETE FROM telegram_alert_rules WHERE id=?",
                      (rule_id,))
            c.execute("UPDATE telegram_config SET enabled=0 WHERE id=1")
            c.commit()

    def test_views_and_snippets(self):
        status, data, _ = req("POST", "/api/me/views",
                              {"name": "prod ssh",
                               "filters": {"protocol": "ssh"}},
                              COOKIES["operator1"])
        self.assertEqual(status, 201)
        view_id = data["view"]["id"]
        status, data, _ = req("GET", "/api/me/views",
                              cookie=COOKIES["operator1"])
        self.assertTrue(any(v["id"] == view_id for v in data["views"]))
        status, data, _ = req("GET", "/api/me/views",
                              cookie=COOKIES["readonly1"])
        self.assertFalse(any(v["id"] == view_id for v in data["views"]))
        status, _d, _ = req("DELETE", f"/api/me/views/{view_id}",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 404)
        status, _d, _ = req("DELETE", f"/api/me/views/{view_id}",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 200)
        status, data, _ = req("POST", "/api/snippets",
                              {"name": "uptime", "command": "uptime"},
                              COOKIES["operator1"])
        self.assertEqual(status, 201)
        snippet_id = data["snippet"]["id"]
        status, _d, _ = req("POST", "/api/snippets",
                            {"name": "global", "command": "id",
                             "global": True}, COOKIES["operator1"])
        self.assertEqual(status, 403)
        status, data, _ = req("POST", "/api/snippets",
                              {"name": "global df", "command": "df -h",
                               "global": True}, COOKIES["admin"])
        self.assertEqual(status, 201)
        # Read-only has no snippets permission in 1.1.0.
        status, _d, _ = req("GET", "/api/snippets",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, data, _ = req("GET", "/api/snippets",
                              cookie=COOKIES["admin1"])
        names = [s["name"] for s in data["snippets"]]
        self.assertIn("global df", names)
        self.assertNotIn("uptime", names)  # personal to operator
        status, _d, _ = req("DELETE", f"/api/snippets/{snippet_id}",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)

    def test_session_limit_per_user(self):
        conn = make_connection(name="limit-box")
        session_ids = []
        for _ in range(app.MAX_SESSIONS_PER_USER):
            status, data, _ = req("POST", "/api/sessions",
                                  {"connection_id": conn["id"]},
                                  COOKIES["operator1"])
            self.assertEqual(status, 201, data)
            self.assertTrue(data["recording"])
            self.assertIn("token=", data["connect_data"])
            session_ids.append(data["session_id"])
        status, _d, _ = req("POST", "/api/sessions",
                            {"connection_id": conn["id"]},
                            COOKIES["operator1"])
        self.assertEqual(status, 429)
        for session_id in session_ids:
            status, _d, _ = req("POST", f"/api/sessions/{session_id}/end",
                                {"confirm": True}, COOKIES["operator1"])
            self.assertEqual(status, 200)

    def test_recordings_list_shape(self):
        status, data, _ = req("GET", "/api/recordings",
                              cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertIn("Play", data["playback"])
        self.assertIn("recording_disk", data)
        status, _d, _ = req("GET", "/api/recordings",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("GET", "/api/recordings/nope/download",
                            cookie=COOKIES["admin"])
        self.assertEqual(status, 404)

    def test_recording_download_via_list_identifier(self):
        """Regression (1.0.0 bug): UI built download links from
        r.session_id but the list only returned id -> /undefined/ 404.
        The list item must carry session_id == id, and downloading /
        streaming via that identifier must return the file bytes."""
        now = app.now_ts()
        payload = b"4.sync,13.1700000000000;3.end,2.OK;"
        rows = []
        try:
            with app.connect() as c:
                for sid, status in (("rec-dl-1", "ended"),
                                    ("rec-live-1", "active"),
                                    ("rec-gone-1", "ended")):
                    if sid != "rec-gone-1":
                        (app.RECORDINGS_DIR / sid).write_bytes(payload)
                    c.execute(
                        "INSERT INTO sessions(id,user_id,username,status,"
                        "connection_name,protocol,hostname,recording_name,"
                        "created_epoch) VALUES(?,1,'admin',?,"
                        "'rec-box','ssh','rec-host',?,?)",
                        (sid, status, sid, now))
                    rows.append(sid)
                c.commit()
            status, data, _ = req("GET", "/api/recordings?host=rec-host",
                                  cookie=COOKIES["admin"])
            self.assertEqual(status, 200)
            by_id = {item["id"]: item for item in data["items"]}
            item = by_id["rec-dl-1"]
            self.assertEqual(item["session_id"], item["id"])
            self.assertTrue(item["available"])
            self.assertEqual(item["state"], "available")
            self.assertEqual(item["recording_bytes"], len(payload))
            # Download exactly as the UI does: via list session_id.
            status, raw, headers = req(
                "GET",
                f"/api/recordings/{item['session_id']}/download",
                cookie=COOKIES["admin"], raw=True)
            self.assertEqual(status, 200)
            self.assertEqual(raw, payload)
            self.assertIn("attachment",
                          headers.get("Content-Disposition", ""))
            # Playback stream: same bytes, inline, audited as play.
            status, raw, headers = req(
                "GET", f"/api/recordings/{item['session_id']}/stream",
                cookie=COOKIES["admin"], raw=True)
            self.assertEqual(status, 200)
            self.assertEqual(raw, payload)
            self.assertIn("inline",
                          headers.get("Content-Disposition", ""))
            # Still-recording and missing files: honest state, no dead link.
            self.assertEqual(by_id["rec-live-1"]["state"], "recording")
            self.assertFalse(by_id["rec-live-1"]["available"])
            status, _d, _ = req(
                "GET", "/api/recordings/rec-live-1/download",
                cookie=COOKIES["admin"])
            self.assertEqual(status, 409)
            self.assertEqual(by_id["rec-gone-1"]["state"], "missing")
            self.assertFalse(by_id["rec-gone-1"]["available"])
        finally:
            with app.connect() as c:
                for sid in rows:
                    c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                    path = app.RECORDINGS_DIR / sid
                    if path.exists():
                        path.unlink()
                c.commit()

    def test_recording_opt_in_api_and_defaults(self):
        conn = make_connection(name="policy-box")
        # Super Admin default: not recorded.
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]},
                              COOKIES["admin"])
        self.assertEqual(status, 201)
        self.assertFalse(data["recording"])
        req("POST", f"/api/sessions/{data['session_id']}/end",
            {"confirm": True}, COOKIES["admin"])
        # Non-Super-Admins cannot change recording of their sessions.
        for who in ("operator1", "admin1", "auditor1"):
            status, _d, _ = req("PUT", "/api/me/recording",
                                {"record_own_sessions": False},
                                COOKIES[who])
            self.assertEqual(status, 403, who)
        # Operator session is always recorded.
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]},
                              COOKIES["operator1"])
        self.assertTrue(data["recording"])
        req("POST", f"/api/sessions/{data['session_id']}/end",
            {"confirm": True}, COOKIES["operator1"])
        # Super Admin opt-in, then back to default.
        try:
            status, data, _ = req("PUT", "/api/me/recording",
                                  {"record_own_sessions": True},
                                  COOKIES["admin"])
            self.assertEqual(status, 200)
            self.assertTrue(data["user"]["record_own_sessions"])
            status, data, _ = req("POST", "/api/sessions",
                                  {"connection_id": conn["id"]},
                                  COOKIES["admin"])
            self.assertTrue(data["recording"])
            req("POST", f"/api/sessions/{data['session_id']}/end",
                {"confirm": True}, COOKIES["admin"])
        finally:
            req("PUT", "/api/me/recording",
                {"record_own_sessions": False}, COOKIES["admin"])
        # Recording audit rows hidden from non-Super-Admin audit views.
        status, data, _ = req("GET", "/api/audit?per=100",
                              cookie=COOKIES["auditor1"])
        actions = [r["action"] for r in data["audit"]]
        self.assertFalse([a for a in actions
                          if a.startswith("recording.")], actions)
        status, data, _ = req("GET", "/api/audit?q=recording.opt_in",
                              cookie=COOKIES["admin"])
        self.assertIn("recording.opt_in",
                      [r["action"] for r in data["audit"]])

    def test_rdp_quality_inheritance(self):
        status, data, _ = req("POST", "/api/folders", {
            "name": "QualityFolder",
            "policy": {"rdp_quality": "balanced"}}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        folder = data["folder"]
        in_folder = make_connection(
            name="rdp-in-folder", protocol="rdp", port=3389,
            folder_id=folder["id"])
        self.assertEqual(in_folder["effective_rdp_quality"], "balanced")
        self.assertEqual(in_folder["rdp_quality_source"], "folder")
        own = make_connection(
            name="rdp-own-quality", protocol="rdp", port=3389,
            folder_id=folder["id"], options={"rdp_quality": "quality"})
        self.assertEqual(own["effective_rdp_quality"], "quality")
        self.assertEqual(own["rdp_quality_source"], "connection")
        plain = make_connection(name="rdp-plain", protocol="rdp",
                                port=3389)
        # Existing/new RDP connections with nothing set: Efficient.
        self.assertEqual(plain["effective_rdp_quality"], "efficient")
        self.assertEqual(plain["rdp_quality_source"], "default")
        status, _d, _ = req("POST", "/api/connections", {
            "name": "rdp-bad", "protocol": "rdp", "hostname": "h",
            "options": {"rdp_quality": "ultra"}}, COOKIES["admin"])
        self.assertEqual(status, 400)

    def test_compression_migration_roundtrip_and_idempotent(self):
        now = app.now_ts()
        payload = (b"4.sync,13.1700000000000;5.mouse,1.1,1.2,1.0;"
                   b"3.key,5.65293,1.1;") * 200
        sid = "rec-gzip-1"
        try:
            (app.RECORDINGS_DIR / sid).write_bytes(payload)
            with app.connect() as c:
                c.execute(
                    "INSERT INTO sessions(id,user_id,username,status,"
                    "connection_name,protocol,hostname,recording_name,"
                    "created_epoch) VALUES(?,1,'admin','ended',"
                    "'gzip-box','ssh','gzip-host',?,?)", (sid, sid, now))
                stats = app.migrate_recordings(c)
                c.commit()
            self.assertGreaterEqual(stats["compressed"], 1)
            self.assertFalse((app.RECORDINGS_DIR / sid).exists())
            gz = app.RECORDINGS_DIR / (sid + ".gz")
            self.assertTrue(gz.exists())
            self.assertLess(gz.stat().st_size, len(payload))
            self.assertEqual(hashlib.sha256(
                gzip.decompress(gz.read_bytes())).hexdigest(),
                hashlib.sha256(payload).hexdigest())
            # List shows stored vs original + saving; download/stream
            # decompress transparently, byte-identical.
            status, data, _ = req("GET", "/api/recordings?host=gzip-host",
                                  cookie=COOKIES["admin"])
            item = [r for r in data["items"] if r["id"] == sid][0]
            self.assertTrue(item["recording_compressed"])
            self.assertEqual(item["recording_original_bytes"],
                             len(payload))
            self.assertEqual(item["recording_stored_bytes"],
                             gz.stat().st_size)
            self.assertGreater(item["recording_saving_pct"], 50)
            for suffix in ("download", "stream"):
                status, raw, headers = req(
                    "GET", f"/api/recordings/{sid}/{suffix}",
                    cookie=COOKIES["admin"], raw=True)
                self.assertEqual(status, 200)
                self.assertEqual(raw, payload)
                self.assertIn(f"{sid}.guac",
                              headers.get("Content-Disposition", ""))
            # Idempotent: second migration changes nothing.
            before = gz.read_bytes()
            with app.connect() as c:
                stats = app.migrate_recordings(c)
                c.commit()
            self.assertEqual(stats["compressed"], 0)
            self.assertGreaterEqual(stats["already"], 1)
            self.assertEqual(gz.read_bytes(), before)
        finally:
            with app.connect() as c:
                c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                c.commit()
            for suffix in ("", ".gz"):
                path = app.RECORDINGS_DIR / (sid + suffix)
                if path.exists():
                    path.unlink()

    def test_compression_verification_failure_and_active(self):
        now = app.now_ts()
        rows = ["rec-badgz-1", "rec-active-gz"]
        try:
            (app.RECORDINGS_DIR / "rec-badgz-1").write_bytes(b"original")
            (app.RECORDINGS_DIR / "rec-badgz-1.gz").write_bytes(
                gzip.compress(b"different"))
            (app.RECORDINGS_DIR / "rec-active-gz").write_bytes(b"live")
            with app.connect() as c:
                for sid, status in (("rec-badgz-1", "ended"),
                                    ("rec-active-gz", "active")):
                    c.execute(
                        "INSERT INTO sessions(id,user_id,username,status,"
                        "recording_name,created_epoch) "
                        "VALUES(?,1,'admin',?,?,?)",
                        (sid, status, sid, now))
                stats = app.migrate_recordings(c)
                c.commit()
            self.assertGreaterEqual(stats["failed"], 1)
            # Verification failure: both copies untouched.
            self.assertEqual(
                (app.RECORDINGS_DIR / "rec-badgz-1").read_bytes(),
                b"original")
            self.assertEqual(gzip.decompress(
                (app.RECORDINGS_DIR / "rec-badgz-1.gz").read_bytes()),
                b"different")
            # Active session never compressed.
            self.assertTrue((app.RECORDINGS_DIR / "rec-active-gz").exists())
            self.assertFalse(
                (app.RECORDINGS_DIR / "rec-active-gz.gz").exists())
        finally:
            with app.connect() as c:
                for sid in rows:
                    c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                c.commit()
            for name in rows:
                for suffix in ("", ".gz"):
                    path = app.RECORDINGS_DIR / (name + suffix)
                    if path.exists():
                        path.unlink()

    def test_retention_counts_compressed_bytes(self):
        now = app.now_ts()
        sid = "rec-cap-gzip"
        payload = b"a" * 2_000_000  # 2MB original, tiny compressed
        try:
            (app.RECORDINGS_DIR / sid).write_bytes(payload)
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 1)
                app.set_setting(c, "recording_retention_days", 3650)
                c.execute(
                    "INSERT INTO sessions(id,user_id,username,status,"
                    "recording_name,created_epoch) "
                    "VALUES(?,1,'admin','ended',?,?)", (sid, sid, now))
                app.migrate_recordings(c)
                deleted = app.enforce_retention(c, now_epoch=now)
                c.commit()
            self.assertNotIn(sid, deleted)
            self.assertTrue((app.RECORDINGS_DIR / (sid + ".gz")).exists())
        finally:
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 512)
                app.set_setting(c, "recording_retention_days", 30)
                c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                c.commit()
            for suffix in ("", ".gz"):
                path = app.RECORDINGS_DIR / (sid + suffix)
                if path.exists():
                    path.unlink()

    def test_reap_stale_sessions_then_compress(self):
        now = app.now_ts()
        sid = "rec-stale-1"
        try:
            (app.RECORDINGS_DIR / sid).write_bytes(b"stale-recording" * 50)
            with app.connect() as c:
                c.execute(
                    "INSERT INTO sessions(id,user_id,username,status,"
                    "connection_name,protocol,hostname,recording_name,"
                    "created_epoch) VALUES(?,1,'admin','active',"
                    "'stale-box','rdp','stale-host',?,?)",
                    (sid, sid, now))
                self.assertEqual(app.reap_stale_sessions(c), 1)
                stats = app.migrate_recordings(c)
                c.commit()
                row = c.execute("SELECT status FROM sessions WHERE id=?",
                                (sid,)).fetchone()
            self.assertEqual(row[0], "ended")
            self.assertGreaterEqual(stats["compressed"], 1)
            self.assertTrue((app.RECORDINGS_DIR / (sid + ".gz")).exists())
            self.assertFalse((app.RECORDINGS_DIR / sid).exists())
        finally:
            with app.connect() as c:
                c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                c.commit()
            for suffix in ("", ".gz"):
                path = app.RECORDINGS_DIR / (sid + suffix)
                if path.exists():
                    path.unlink()

    def test_retention_age_and_cap(self):
        now = app.now_ts()
        rows = []
        try:
            with app.connect() as c:
                app.set_setting(c, "recording_retention_days", 30)
                app.set_setting(c, "recording_cap_mb", 512)
                for name, age_days, status in (
                        ("ret-old", 40, "ended"), ("ret-new", 1, "ended"),
                        ("ret-active", 40, "active")):
                    (app.RECORDINGS_DIR / name).write_bytes(b"x" * 1000)
                    c.execute("INSERT INTO sessions(id,user_id,username,"
                              "status,recording_name,created_epoch) "
                              "VALUES(?,1,'admin',?,?,?)",
                              (name, status, name, now - age_days * 86400))
                    rows.append(name)
                deleted = app.enforce_retention(c, now_epoch=now)
                c.commit()
            self.assertEqual(deleted, ["ret-old"])
            self.assertFalse((app.RECORDINGS_DIR / "ret-old").exists())
            self.assertTrue((app.RECORDINGS_DIR / "ret-new").exists())
            self.assertTrue((app.RECORDINGS_DIR / "ret-active").exists())
            # Cap: 1MB cap, three 600KB ended/active files, oldest first,
            # active never deleted.
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 1)
                for name, offset, status in (
                        ("cap-active", 10000, "active"),
                        ("cap-old", 9000, "ended"),
                        ("cap-new", 8000, "ended")):
                    (app.RECORDINGS_DIR / name).write_bytes(b"y" * 600_000)
                    c.execute("INSERT INTO sessions(id,user_id,username,"
                              "status,recording_name,created_epoch) "
                              "VALUES(?,1,'admin',?,?,?)",
                              (name, status, name, now - offset))
                    rows.append(name)
                deleted = app.enforce_retention(c, now_epoch=now)
                c.commit()
            self.assertIn("cap-old", deleted)
            self.assertTrue((app.RECORDINGS_DIR / "cap-active").exists())
            usage = app.recording_disk_usage()
            self.assertGreater(usage["bytes"], 0)
        finally:
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 512)
                app.set_setting(c, "recording_retention_days", 30)
                for name in rows:
                    c.execute("DELETE FROM sessions WHERE id=?", (name,))
                    path = app.RECORDINGS_DIR / name
                    if path.exists():
                        path.unlink()
                c.commit()

    def test_static_and_traversal(self):
        status, raw, _ = req("GET", "/", raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"MosGate", raw)
        status, raw, _ = req("GET", "/console/1", raw=True)
        self.assertEqual(status, 200)
        status, raw, _ = req("GET", "/guacamole-common.min.js", raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"WebSocketTunnel", raw)
        status, raw, _ = req("GET", "/icon.png", raw=True)
        self.assertEqual(status, 200)
        self.assertTrue(raw.startswith(b"\x89PNG"))
        conn = http.client.HTTPConnection(
            BASE.split("://")[1], timeout=5)
        conn.request("GET", "/%2e%2e/app.py")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 404)
        resp.read()
        conn.request("GET", "/api/nope", headers={"Cookie": COOKIES["admin"]})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 404)
        resp.read()
        conn.close()

    def test_reports_summary(self):
        status, data, _ = req("GET", "/api/reports/summary?days=30",
                              cookie=COOKIES["auditor1"])
        self.assertEqual(status, 200)
        report = data["report"]
        for key in ("sessions_total", "by_user", "by_host", "by_protocol",
                    "recording_bytes", "credentials", "health"):
            self.assertIn(key, report)
        self.assertNotIn("secret_enc", json.dumps(report))


class FakeGuacd:
    """Minimal guacd: select->args, connect->ready (+sync), echoes
    instructions, writes the recording file like guacd would."""

    ARGS = ["VERSION_1_5_0", "hostname", "port", "username", "password",
            "private-key", "passphrase", "recording-path",
            "recording-name", "create-recording-path",
            "recording-include-keys", "recording-exclude-output",
            "recording-exclude-mouse", "disable-copy", "disable-paste",
            "read-only", "font-name", "font-size", "unknown-param"]

    def __init__(self, fail=False):
        self.fail = fail
        self.instructions = []
        self.connect_params = {}
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _addr = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        parser = app.GuacParser()
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                for opcode, args, raw in parser.feed(data.decode()):
                    self.instructions.append((opcode, args))
                    if opcode == "select":
                        conn.sendall(app.guac_instruction(
                            "args", *self.ARGS).encode())
                    elif opcode == "connect":
                        values = args[1:]  # strip echoed VERSION_
                        self.connect_params = dict(
                            zip(self.ARGS[1:], values))
                        if self.fail:
                            conn.sendall(app.guac_instruction(
                                "error", "Connection refused",
                                "519").encode())
                            return
                        name = self.connect_params.get("recording-name")
                        if name:
                            (app.RECORDINGS_DIR / name).write_bytes(
                                b"fake-recording-bytes")
                        conn.sendall(
                            (app.guac_instruction("ready", "ready-uuid") +
                             app.guac_instruction("sync", "1000")).encode())
                    elif opcode == "disconnect":
                        return
                    else:
                        conn.sendall(raw.encode())  # echo key/mouse/etc
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.listener.close()


class WSClient:
    """Raw-socket WebSocket client (masked frames, like a browser)."""

    def __init__(self, path, cookie):
        hostport = BASE.split("://")[1]
        host, port = hostport.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {hostport}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: guacamole\r\n"
            f"Cookie: {cookie}\r\n\r\n")
        self.sock.sendall(request.encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            self.buf += chunk
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        self.status_line = head.split(b"\r\n")[0].decode()
        self.headers = head.decode("utf-8", "replace")

    def send_text(self, text):
        payload = text.encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
        if len(payload) < 126:
            header.append(0x80 | len(payload))
        else:
            header.append(0x80 | 126)
            header += struct.pack(">H", len(payload))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def recv_frame(self):
        while len(self.buf) < 2:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("socket closed")
            self.buf += chunk
        opcode = self.buf[0] & 0x0F
        length = self.buf[1] & 0x7F
        offset = 2
        if length == 126:
            while len(self.buf) < offset + 2:
                self.buf += self.sock.recv(65536)
            length = struct.unpack(">H", self.buf[offset:offset + 2])[0]
            offset += 2
        elif length == 127:
            while len(self.buf) < offset + 8:
                self.buf += self.sock.recv(65536)
            length = struct.unpack(">Q", self.buf[offset:offset + 8])[0]
            offset += 8
        while len(self.buf) < offset + length:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("socket closed mid-frame")
            self.buf += chunk
        payload = self.buf[offset:offset + length]
        self.buf = self.buf[offset + length:]
        return opcode, payload

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class C_TunnelTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGuacd()
        self.old_host, self.old_port = app.GUACD_HOST, app.GUACD_PORT
        app.GUACD_HOST, app.GUACD_PORT = "127.0.0.1", self.fake.port

    def tearDown(self):
        app.GUACD_HOST, app.GUACD_PORT = self.old_host, self.old_port
        self.fake.close()

    def _wait_session(self, session_id, statuses=("ended", "failed")):
        deadline = time.time() + 10
        while time.time() < deadline:
            with app.connect() as c:
                row = c.execute("SELECT * FROM sessions WHERE id=?",
                                (session_id,)).fetchone()
            if row and row["status"] in statuses:
                return dict(row)
            time.sleep(0.1)
        self.fail(f"session {session_id} never reached {statuses}")

    def test_full_tunnel_through_http_upgrade(self):
        # Super Admin sessions are unrecorded by default; opt in so
        # this recorded-session proof runs (restored in finally below
        # via test_recording_policy_tunnel ordering independence:
        # opt-out at end of this test).
        status, data, _ = req("PUT", "/api/me/recording",
                              {"record_own_sessions": True},
                              COOKIES["admin"])
        self.assertEqual(status, 200, data)
        cred = make_credential(username="alice", secret="vault-pw-456")
        status, data, _ = req("POST", "/api/folders", {
            "name": "TunnelFolder",
            "policy": {"clipboard_copy": False}}, COOKIES["admin"])
        folder = data["folder"]
        conn = make_connection(name="tunnel-box", hostname="target.local",
                               folder_id=folder["id"],
                               credential_id=cred["id"])
        status, data, _ = req("POST", "/api/sessions", {
            "connection_id": conn["id"], "width": 1024, "height": 768,
            "timezone": "Europe/London"}, COOKIES["admin"])
        self.assertEqual(status, 201)
        self.assertTrue(data["recording"])  # opted-in Super Admin
        self.assertNotIn("vault-pw", json.dumps(data))
        session_id, token = data["session_id"], data["tunnel_token"]
        client = WSClient(f"{data['ws_url']}?token={token}",
                          COOKIES["admin"])
        try:
            self.assertIn("101", client.status_line)
            self.assertIn("Sec-WebSocket-Protocol: guacamole",
                          client.headers)
            # First message: tunnel UUID internal instruction.
            opcode, payload = client.recv_frame()
            self.assertEqual(opcode, 1)
            self.assertEqual(payload.decode(),
                             app.guac_instruction("", session_id))
            # Queued sync from guacd follows.
            opcode, payload = client.recv_frame()
            self.assertIn("4.sync", payload.decode())
            # Internal ping is echoed, not forwarded to guacd.
            ping = app.guac_instruction("", "ping", "1234567890")
            client.send_text(ping)
            opcode, payload = client.recv_frame()
            self.assertEqual(payload.decode(), ping)
            self.assertNotIn("", [i[0] for i in self.fake.instructions])
            # Key instruction reaches guacd and its echo returns.
            key = app.guac_instruction("key", "65293", "1")
            client.send_text(key)
            opcode, payload = client.recv_frame()
            self.assertEqual(payload.decode(), key)
            client.send_text(app.guac_instruction("disconnect"))
            opcode, payload = client.recv_frame()
            self.assertEqual(opcode, 8)  # close frame
            self.assertEqual(payload[2:], b"0")  # numeric success reason
        finally:
            client.close()
        # Handshake assertions: select/size/timezone/connect params.
        opcodes = [i[0] for i in self.fake.instructions]
        self.assertEqual(opcodes[:7], ["select", "size", "audio", "video",
                                       "image", "timezone", "connect"])
        self.assertEqual(self.fake.instructions[0][1], ["ssh"])
        self.assertEqual(self.fake.instructions[1][1], ["1024", "768", "96"])
        self.assertEqual(self.fake.instructions[5][1], ["Europe/London"])
        params = self.fake.connect_params
        self.assertEqual(params["hostname"], "target.local")
        self.assertEqual(params["username"], "alice")
        self.assertEqual(params["password"], "vault-pw-456")
        self.assertEqual(params["recording-path"], "/recordings")
        self.assertEqual(params["recording-name"], session_id)
        self.assertEqual(params["create-recording-path"], "true")
        self.assertEqual(params["recording-include-keys"], "true")
        self.assertEqual(params["recording-exclude-output"], "false")
        self.assertEqual(params["recording-exclude-mouse"], "true")
        self.assertEqual(params["disable-copy"], "true")  # folder policy
        self.assertEqual(params["unknown-param"], "")
        # Session ended, recording statted, audit written.
        row = self._wait_session(session_id)
        self.assertEqual(row["status"], "ended")
        # Compressed at rest: original vs stored tracked separately.
        self.assertEqual(row["recording_original_bytes"],
                         len(b"fake-recording-bytes"))
        self.assertEqual(row["recording_compressed"], 1)
        gz_path = app.RECORDINGS_DIR / (session_id + ".gz")
        self.assertTrue(gz_path.exists())
        self.assertFalse((app.RECORDINGS_DIR / session_id).exists())
        self.assertEqual(row["recording_stored_bytes"],
                         gz_path.stat().st_size)
        self.assertEqual(row["recording_bytes"], row["recording_stored_bytes"])
        self.assertEqual(gzip.decompress(gz_path.read_bytes()),
                         b"fake-recording-bytes")
        status, data, _ = req("GET", "/api/audit?q=tunnel-box",
                              cookie=COOKIES["admin"])
        actions = [r["action"] for r in data["audit"]]
        self.assertIn("session.start", actions)
        self.assertIn("session.end", actions)
        self.assertNotIn("vault-pw", json.dumps(data))
        # Recording download serves the .guac file and audits it.
        status, raw, headers = req(
            "GET", f"/api/recordings/{session_id}/download",
            cookie=COOKIES["admin"], raw=True)
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"fake-recording-bytes")
        self.assertIn(f"{session_id}.guac",
                      headers.get("Content-Disposition"))
        # Restore Super Admin default (unrecorded) for other tests.
        req("PUT", "/api/me/recording", {"record_own_sessions": False},
            COOKIES["admin"])
        # One-time token cannot be reused.
        reuse = WSClient(f"/ws/session/{session_id}?token={token}",
                         COOKIES["admin"])
        self.assertIn("403", reuse.status_line)
        reuse.close()

    def _run_tunnel_session(self, conn, cookie):
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]}, cookie)
        self.assertEqual(status, 201, data)
        session_id = data["session_id"]
        client = WSClient(
            f"{data['ws_url']}?token={data['tunnel_token']}", cookie)
        try:
            self.assertIn("101", client.status_line)
            client.recv_frame()  # tunnel UUID
            client.recv_frame()  # sync
            client.send_text(app.guac_instruction("disconnect"))
            opcode, _payload = client.recv_frame()
            self.assertEqual(opcode, 8)
        finally:
            client.close()
        return data, self._wait_session(session_id)

    def test_recording_policy_tunnel(self):
        conn = make_connection(name="policy-tunnel-box")
        # Super Admin default: unrecorded, no file, audit still logged.
        data, row = self._run_tunnel_session(conn, COOKIES["admin"])
        self.assertFalse(data["recording"])
        self.assertEqual(row["recording_enabled"], 0)
        self.assertEqual(row["recording_name"], "")
        self.assertEqual(self.fake.connect_params["recording-name"], "")
        self.assertFalse(
            (app.RECORDINGS_DIR / data["session_id"]).exists())
        self.assertFalse(
            (app.RECORDINGS_DIR / (data["session_id"] + ".gz")).exists())
        status, audit_data, _ = req(
            "GET", "/api/audit?q=policy-tunnel-box&per=20",
            cookie=COOKIES["admin"])
        end_rows = [r for r in audit_data["audit"]
                    if r["action"] == "session.end"]
        self.assertTrue(any("not recorded" in r["detail"]
                            for r in end_rows), end_rows)
        # Operator: always recorded + compressed; only Super Admin
        # can download it.
        data, row = self._run_tunnel_session(conn, COOKIES["operator1"])
        self.assertTrue(data["recording"])
        self.assertEqual(row["recording_enabled"], 1)
        self.assertEqual(self.fake.connect_params["recording-name"],
                         data["session_id"])
        self.assertEqual(self.fake.connect_params["recording-exclude-mouse"],
                         "true")
        self.assertTrue(
            (app.RECORDINGS_DIR / (data["session_id"] + ".gz")).exists())
        status, _raw, _ = req(
            "GET", f"/api/recordings/{data['session_id']}/download",
            cookie=COOKIES["operator1"], raw=True)
        self.assertEqual(status, 403)
        status, raw, _ = req(
            "GET", f"/api/recordings/{data['session_id']}/download",
            cookie=COOKIES["admin"], raw=True)
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"fake-recording-bytes")

    def test_tunnel_requires_auth_and_token(self):
        conn = make_connection(name="auth-box")
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]},
                              COOKIES["admin"])
        session_id = data["session_id"]
        no_cookie = WSClient(f"/ws/session/{session_id}"
                             f"?token={data['tunnel_token']}", "")
        self.assertIn("401", no_cookie.status_line)
        no_cookie.close()
        bad_token = WSClient(f"/ws/session/{session_id}?token=wrong",
                             COOKIES["admin"])
        self.assertIn("403", bad_token.status_line)
        bad_token.close()
        other_user = WSClient(f"/ws/session/{session_id}"
                              f"?token={data['tunnel_token']}",
                              COOKIES["operator1"])
        self.assertIn("404", other_user.status_line)
        other_user.close()
        req("POST", f"/api/sessions/{session_id}/end", {"confirm": True},
            COOKIES["admin"])

    def test_tunnel_gateway_failure_error_instruction(self):
        self.fake.close()
        self.fake = FakeGuacd(fail=True)
        app.GUACD_PORT = self.fake.port
        conn = make_connection(name="fail-box")
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]},
                              COOKIES["admin"])
        session_id = data["session_id"]
        client = WSClient(f"{data['ws_url']}?token={data['tunnel_token']}",
                          COOKIES["admin"])
        try:
            self.assertIn("101", client.status_line)
            _opcode, payload = client.recv_frame()  # UUID
            self.assertEqual(payload.decode(),
                             app.guac_instruction("", session_id))
            _opcode, payload = client.recv_frame()  # error instruction
            parsed = app.GuacParser().feed(payload.decode())
            self.assertEqual(parsed[0][0], "error")
            self.assertEqual(parsed[0][1][1], "519")
            opcode, payload = client.recv_frame()  # close, numeric reason
            self.assertEqual(opcode, 8)
            self.assertEqual(payload[2:], b"519")
        finally:
            client.close()
        row = self._wait_session(session_id)
        self.assertEqual(row["status"], "failed")

    def test_tunnel_pipe_unit_socketpair(self):
        client_app, client_test = socket.socketpair()
        guacd_app, guacd_test = socket.socketpair()
        result = {}

        def run_pipe():
            result["value"] = app.tunnel_pipe(
                client_app, guacd_app, app.GuacParser(),
                [("sync", ["1"], "4.sync,1.1;")], deadline_epoch=None)
        thread = threading.Thread(target=run_pipe, daemon=True)
        thread.start()
        # Queued instruction forwarded first as a text frame.
        frame = client_test.recv(65536)
        self.assertEqual(frame, app.ws_encode_frame("4.sync,1.1;"))
        # guacd -> browser
        guacd_test.sendall(app.guac_instruction("nop").encode())
        frame = client_test.recv(65536)
        self.assertIn(b"3.nop;", frame)
        # browser -> guacd (masked frame via WSClient helper logic)
        payload = app.guac_instruction("mouse", "10", "20", "0").encode()
        mask = b"\x05\x06\x07\x08"
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        client_test.sendall(bytes([0x81, 0x80 | len(payload)]) + mask +
                            masked)
        self.assertEqual(guacd_test.recv(65536), payload)
        # disconnect ends the pipe cleanly
        payload = app.guac_instruction("disconnect").encode()
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        client_test.sendall(bytes([0x81, 0x80 | len(payload)]) + mask +
                            masked)
        thread.join(timeout=5)
        self.assertEqual(result["value"][1], 0)
        for sock in (client_app, client_test, guacd_app, guacd_test):
            sock.close()

    def test_tunnel_pipe_session_deadline(self):
        client_app, client_test = socket.socketpair()
        guacd_app, guacd_test = socket.socketpair()
        reason, code, _closed = app.tunnel_pipe(
            client_app, guacd_app, app.GuacParser(), [],
            deadline_epoch=time.time() - 1)  # already expired
        self.assertEqual(code, 522)
        self.assertIn("time limit", reason)
        frame = client_test.recv(65536)
        self.assertIn(b"5.error", frame)
        for sock in (client_app, client_test, guacd_app, guacd_test):
            sock.close()


if __name__ == "__main__":
    unittest.main()


class D_MoreApiTests(unittest.TestCase):
    """Additional coverage; runs after the tunnel tests."""

    def test_change_password_flow(self):
        req("POST", "/api/users", {"username": "pwuser",
                                   "password": "test-password-123",
                                   "role": "Read-only"}, COOKIES["admin"])
        _s, _d, cookie = login("pwuser", "test-password-123")
        status, _d, _ = req("POST", "/api/me/password",
                            {"current_password": "wrong-password",
                             "new_password": "new-password-456"}, cookie)
        self.assertEqual(status, 401)
        status, _d, _ = req("POST", "/api/me/password",
                            {"current_password": "test-password-123",
                             "new_password": "short"}, cookie)
        self.assertEqual(status, 400)
        status, _d, _ = req("POST", "/api/me/password",
                            {"current_password": "test-password-123",
                             "new_password": "new-password-456"}, cookie)
        self.assertEqual(status, 200)
        status, _d, _c = login("pwuser", "new-password-456")
        self.assertEqual(status, 200)

    def test_disable_user_kills_sessions(self):
        status, data, _ = req("POST", "/api/users", {
            "username": "disableuser", "password": "test-password-123",
            "role": "Operator"}, COOKIES["admin"])
        user_id = data["user"]["id"]
        _s, _d, cookie = login("disableuser", "test-password-123")
        status, _d, _ = req("PUT", f"/api/users/{user_id}",
                            {"active": False}, COOKIES["admin"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 401)
        status, _d, _c = login("disableuser", "test-password-123")
        self.assertEqual(status, 401)
        req("PUT", f"/api/users/{user_id}", {"active": True},
            COOKIES["admin"])
        status, _d, _c = login("disableuser", "test-password-123")
        self.assertEqual(status, 200)

    def test_totp_disable(self):
        req("POST", "/api/users", {"username": "totpoff",
                                   "password": "test-password-123",
                                   "role": "Read-only"}, COOKIES["admin"])
        _s, _d, cookie = login("totpoff", "test-password-123")
        _s, data, _ = req("POST", "/api/me/totp/enrol", {}, cookie)
        secret = data["secret"]
        req("POST", "/api/me/totp/confirm",
            {"code": app.totp_code(secret)}, cookie)
        status, _d, _ = req("POST", "/api/me/totp/disable",
                            {"password": "wrong-password"}, cookie)
        self.assertEqual(status, 401)
        status, data, _ = req("POST", "/api/me/totp/disable",
                              {"password": "test-password-123"}, cookie)
        self.assertEqual(status, 200)
        self.assertFalse(data["totp_enabled"])
        req("POST", "/api/logout", {}, cookie)
        status, _d, _c = login("totpoff", "test-password-123")
        self.assertEqual(status, 200)  # no TOTP needed any more

    def test_folder_update_and_permissions(self):
        # 1.1.2: Operator creates own folders; Read-only cannot.
        status, _d, _ = req("POST", "/api/folders", {"name": "Nope"},
                            COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, data, _ = req("POST", "/api/folders",
                              {"name": "operator-own-folder"},
                              COOKIES["operator1"])
        self.assertEqual(status, 201, data)
        self.assertTrue(data["folder"]["mine"])
        status, data, _ = req("POST", "/api/folders", {"name": "Upd"},
                              COOKIES["admin1"])  # Admin has folders.manage
        self.assertEqual(status, 201)
        folder_id = data["folder"]["id"]
        status, data, _ = req("PUT", f"/api/folders/{folder_id}",
                              {"name": "Updated",
                               "policy": {"session_minutes": 45}},
                              COOKIES["admin"])
        self.assertEqual(data["folder"]["name"], "Updated")
        self.assertEqual(
            data["folder"]["effective_policy"]["session_minutes"], 45)
        status, data, _ = req("GET", "/api/folders",
                              cookie=COOKIES["readonly1"])
        self.assertEqual(status, 200)
        status, _d, _ = req("DELETE", f"/api/folders/{folder_id}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)

    def test_connection_filters_and_history(self):
        conn = make_connection(name="filter-rdp", protocol="rdp",
                               favourite=True)
        status, data, _ = req("GET", "/api/connections?protocol=rdp"
                              "&favourite=1", cookie=COOKIES["admin"])
        self.assertTrue(any(c["id"] == conn["id"]
                            for c in data["connections"]))
        self.assertTrue(all(c["protocol"] == "rdp"
                            for c in data["connections"]))
        status, data, _ = req("GET", f"/api/connections/{conn['id']}",
                              cookie=COOKIES["admin"])
        self.assertIn("history", data)
        status, _d, _ = req("GET", "/api/connections/99999",
                            cookie=COOKIES["admin"])
        self.assertEqual(status, 404)

    def test_ssh_key_credential(self):
        cred = make_credential(kind="ssh_key", username="root",
                               secret="-----BEGIN OPENSSH PRIVATE KEY-----"
                                      "\nfake\n-----END OPENSSH PRIVATE "
                                      "KEY-----",
                               passphrase="keyphrase")
        self.assertTrue(cred["has_passphrase"])
        self.assertNotIn("PRIVATE KEY", json.dumps(cred))
        status, _d, _ = req("POST", "/api/credentials",
                            {"name": "bad", "kind": "certificate",
                             "secret": "x"}, COOKIES["admin"])
        self.assertEqual(status, 400)
        status, _d, _ = req("POST", "/api/credentials",
                            {"name": "empty", "kind": "password"},
                            COOKIES["admin"])
        self.assertEqual(status, 400)

    def test_sessions_list_visibility(self):
        conn = make_connection(name="vis-box")
        status, data, _ = req("POST", "/api/sessions",
                              {"connection_id": conn["id"]},
                              COOKIES["operator1"])
        session_id = data["session_id"]
        status, data, _ = req("GET", "/api/sessions?status=pending",
                              cookie=COOKIES["operator1"])
        self.assertTrue(any(s["id"] == session_id
                            for s in data["sessions"]))
        self.assertTrue(all(s["username"] == "operator1"
                            for s in data["sessions"]))
        status, data, _ = req("GET", "/api/sessions",
                              cookie=COOKIES["auditor1"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/sessions",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        req("POST", f"/api/sessions/{session_id}/end", {"confirm": True},
            COOKIES["operator1"])

    def test_session_create_validation(self):
        conn = make_connection(name="valid-box")
        for body in ({"connection_id": 99999},
                     {"connection_id": conn["id"], "width": 10},
                     {"connection_id": conn["id"], "height": 99999},
                     {"connection_id": conn["id"],
                      "timezone": "Not A Zone!"}):
            status, _d, _ = req("POST", "/api/sessions", body,
                                COOKIES["admin"])
            self.assertIn(status, (400, 404), body)

    def test_audit_pagination(self):
        status, page1, _ = req("GET", "/api/audit?page=1&per=5",
                               cookie=COOKIES["admin"])
        status, page2, _ = req("GET", "/api/audit?page=2&per=5",
                               cookie=COOKIES["admin"])
        self.assertEqual(len(page1["audit"]), 5)
        self.assertEqual(len(page2["audit"]), 5)
        ids1 = {r["id"] for r in page1["audit"]}
        ids2 = {r["id"] for r in page2["audit"]}
        self.assertFalse(ids1 & ids2)
        self.assertGreater(page1["total"], 10)

    def test_recording_deleted_download_410(self):
        with app.connect() as c:
            c.execute("INSERT INTO sessions(id,user_id,username,status,"
                      "recording_name,recording_deleted,created_epoch) "
                      "VALUES('deleted-rec',1,'admin','ended',"
                      "'deleted-rec',1,?)", (app.now_ts(),))
            c.commit()
        try:
            status, _d, _ = req("GET", "/api/recordings/deleted-rec/download",
                                cookie=COOKIES["admin"])
            self.assertEqual(status, 410)
            status, data, _ = req("GET", "/api/recordings?user=admin",
                                  cookie=COOKIES["admin"])
            item = [r for r in data["recordings"]
                    if r["id"] == "deleted-rec"][0]
            self.assertFalse(item["available"])
        finally:
            with app.connect() as c:
                c.execute("DELETE FROM sessions WHERE id='deleted-rec'")
                c.commit()

    def test_recording_disk_warning_flag(self):
        path = app.RECORDINGS_DIR / "warn-probe"
        path.write_bytes(b"z" * 900_000)
        try:
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 1)
                c.commit()
                usage = app.recording_disk_usage(c)
            self.assertGreaterEqual(usage["pct"], 80)
            self.assertTrue(usage["warning"])
        finally:
            path.unlink()
            with app.connect() as c:
                app.set_setting(c, "recording_cap_mb", 512)
                c.commit()

    def test_gateway_probe_unreachable(self):
        old = (app.GUACD_HOST, app.GUACD_PORT)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        app.GUACD_HOST, app.GUACD_PORT = "127.0.0.1", closed_port
        try:
            probe = app.probe_gateway(force=True)
            self.assertFalse(probe["reachable"])
            status = app.gateway_status()
            self.assertEqual(status["port"], closed_port)
        finally:
            app.GUACD_HOST, app.GUACD_PORT = old
            app.probe_gateway(force=True)

    def test_bulk_health_action(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        try:
            conn = make_connection(hostname="127.0.0.1",
                                   port=listener.getsockname()[1])
            status, data, _ = req("POST", "/api/connections/bulk",
                                  {"ids": [conn["id"]], "action": "health"},
                                  COOKIES["operator1"])
            self.assertEqual(status, 200)
            self.assertEqual(data["results"][0]["health_status"], "online")
        finally:
            listener.close()

    def test_snippet_and_view_update(self):
        status, data, _ = req("POST", "/api/snippets",
                              {"name": "mine", "command": "ls"},
                              COOKIES["operator1"])
        snippet_id = data["snippet"]["id"]
        status, data, _ = req("PUT", f"/api/snippets/{snippet_id}",
                              {"command": "ls -la"}, COOKIES["operator1"])
        self.assertEqual(data["snippet"]["command"], "ls -la")
        status, _d, _ = req("DELETE", f"/api/snippets/{snippet_id}",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 200)
        status, data, _ = req("POST", "/api/me/views",
                              {"name": "v1", "filters": {}},
                              COOKIES["admin"])
        view_id = data["view"]["id"]
        status, data, _ = req("PUT", f"/api/me/views/{view_id}",
                              {"name": "v2", "filters": {"tag": "prod"}},
                              COOKIES["admin"])
        self.assertEqual(data["view"]["name"], "v2")
        req("DELETE", f"/api/me/views/{view_id}", cookie=COOKIES["admin"])

    def test_ws_origin_mismatch_rejected(self):
        hostport = BASE.split("://")[1]
        conn = http.client.HTTPConnection(hostport, timeout=5)
        conn.request("GET", "/ws/session/abc?token=x", headers={
            "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
            "Origin": "http://evil.example",
            "Cookie": COOKIES["admin"]})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        resp.read()
        conn.close()

    def test_certificate_helper_honest(self):
        cert, key = app.ensure_certificate()
        # With cryptography: real files. Without: (None, None) and
        # HTTPS is disabled honestly rather than faked.
        if cert is None:
            self.assertIsNone(key)
        else:
            self.assertTrue(Path(cert).is_file())
            self.assertTrue(Path(key).is_file())

    def test_help_endpoint(self):
        status, data, _ = req("GET", "/api/help", cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertIn("Sessions & recording", data)
        status, _d, _ = req("GET", "/api/help")
        self.assertEqual(status, 401)


class E_FrontendCompatTests(unittest.TestCase):
    """Shapes the A1 frontend actually sends/expects."""

    def test_telegram_super_admin_only_frontend(self):
        status, _d, _ = req("PUT", "/api/me/telegram",
                            {"enabled": True, "chat_id": "4242"},
                            COOKIES["operator1"])
        self.assertEqual(status, 403)
        status, data, _ = req("GET", "/api/telegram",
                              cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertIn("rules", data)
        self.assertIn("history", data)
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        self.assertNotIn("My Telegram", html)
        self.assertIn("Telegram alerts — Super Admin only", html)
        self.assertIn("headerStats", html)  # compact header stats
        self.assertNotIn('id="kpis"', html)
        # Snippets menu must escape the scrolling tab strip (the bug
        # Mo reported: menu clipped to a sliver, button did nothing).
        self.assertIn("snippetsMenuFixed", html)
        # Clean unified chrome (Mo, 2026-12-17): no design-option
        # labels or straplines in header/login.
        self.assertNotIn("A1 · Enterprise", html)
        self.assertNotIn("RDP / SSH / VNC in the browser", html)
        self.assertNotIn("sessions recorded by policy", html)
        self.assertIn("position:fixed", html)

    def test_settings_unwrapped_null_and_zero_limit(self):
        status, data, _ = req("GET", "/api/settings", cookie=COOKIES["admin"])
        self.assertIn("recording_cap_mb", data)  # top level for frontend
        status, data, _ = req("PUT", "/api/settings",
                              {"session_max_minutes": 0,
                               "recording_cap_mb": None}, COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertEqual(data["session_max_minutes"], 0)  # no limit
        req("PUT", "/api/settings", {"session_max_minutes": 120},
            COOKIES["admin"])

    def test_role_aliases_and_user_password_update(self):
        status, data, _ = req("POST", "/api/users", {
            "username": "aliasuser", "password": "test-password-123",
            "role": "viewer"}, COOKIES["admin"])
        self.assertEqual(status, 201)
        self.assertEqual(data["user"]["role"], "Read-only")
        user_id = data["user"]["id"]
        status, data, _ = req("PUT", f"/api/users/{user_id}", {
            "username": "aliasuser", "display_name": "Alias",
            "role": "operator", "password": "changed-password-1"},
            COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertEqual(data["user"]["role"], "Operator")
        status, _d, _c = login("aliasuser", "changed-password-1")
        self.assertEqual(status, 200)

    def test_connection_top_level_policy_and_null_options(self):
        status, data, _ = req("POST", "/api/connections", {
            "name": "compat-box", "protocol": "ssh", "hostname": "h1",
            "port": None, "folder_id": None, "credential_id": None,
            "tags": ["prod"], "options": {"security": "any",
                                          "font_size": None, "mac": ""},
            "policy": {"disable_copy": True, "disable_paste": None,
                       "read_only": None, "session_minutes": None}},
            COOKIES["admin"])
        self.assertEqual(status, 201, data)
        conn = data["connection"]
        self.assertEqual(conn["port"], 22)
        self.assertFalse(conn["effective_policy"]["clipboard_copy"])
        self.assertTrue(conn["effective_policy"]["clipboard_paste"])
        self.assertTrue(conn["policy"]["disable_copy"])

    def test_status_frontend_aliases(self):
        status, data, _ = req("GET", "/api/status", cookie=COOKIES["admin"])
        self.assertIn("recordings_disk", data)
        self.assertIn("used_mb", data["recordings_disk"])
        self.assertIn("ok", data["gateway"])
        self.assertIn("detail", data["gateway"])

    def test_list_items_alias(self):
        status, data, _ = req("GET", "/api/audit?per=3",
                              cookie=COOKIES["admin"])
        self.assertEqual(data["items"], data["audit"])
        status, data, _ = req("GET", "/api/recordings",
                              cookie=COOKIES["admin"])
        self.assertEqual(data["items"], data["recordings"])


class F_TokenSuffixTests(unittest.TestCase):
    def test_ws_token_with_undefined_suffix(self):
        """Frontend: token in URL + client.connect() with no data makes
        guacamole-js request /ws/session/<id>?token=<t>?undefined."""
        fake = FakeGuacd()
        old = (app.GUACD_HOST, app.GUACD_PORT)
        app.GUACD_HOST, app.GUACD_PORT = "127.0.0.1", fake.port
        try:
            conn = make_connection(name="suffix-box")
            status, data, _ = req("POST", "/api/sessions",
                                  {"connection_id": conn["id"]},
                                  COOKIES["admin"])
            self.assertEqual(status, 201)
            client = WSClient(
                f"/ws/session/{data['session_id']}"
                f"?token={data['tunnel_token']}?undefined",
                COOKIES["admin"])
            try:
                self.assertIn("101", client.status_line)
                _opcode, payload = client.recv_frame()
                self.assertEqual(
                    payload.decode(),
                    app.guac_instruction("", data["session_id"]))
                client.send_text(app.guac_instruction("disconnect"))
                opcode, _payload = client.recv_frame()
                # sync may arrive before close; drain until close
                while opcode != 8:
                    opcode, _payload = client.recv_frame()
            finally:
                client.close()
        finally:
            app.GUACD_HOST, app.GUACD_PORT = old
            fake.close()


class C_KeepAliveTests(unittest.TestCase):
    """Regression: _body_cache must not leak across keep-alive requests."""

    def test_two_posts_same_connection(self):
        import http.client
        # Server fixture from B_ApiTests is module-level; reuse its port.
        port = int(BASE.rsplit(":", 1)[1])
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Content-Type": "application/json",
                   "Cookie": COOKIES["admin"]}
        conn.request("POST", "/api/folders",
                     json.dumps({"name": "KeepAlive A"}), headers)
        resp = conn.getresponse(); body1 = json.loads(resp.read())
        self.assertEqual(resp.status, 201, body1)
        conn.request("POST", "/api/folders",
                     json.dumps({"name": "KeepAlive B"}), headers)
        resp = conn.getresponse(); body2 = json.loads(resp.read())
        self.assertEqual(resp.status, 201, body2)
        self.assertNotEqual(body1["folder"]["id"], body2["folder"]["id"])
        self.assertEqual(body2["folder"]["name"], "KeepAlive B")
        conn.request("GET", "/api/folders", headers=headers)
        resp = conn.getresponse(); data = json.loads(resp.read())
        self.assertEqual(resp.status, 200)
        names = [f["name"] for f in data["folders"]]
        self.assertIn("KeepAlive A", names)
        self.assertIn("KeepAlive B", names)
        conn.close()


class F_Release110Tests(unittest.TestCase):
    """1.1.0: custom profiles, assignments, Telegram rules, syslog,
    enterprise reports, snippets/header markers."""

    def _profile_id(self, name):
        status, data, _ = req("GET", "/api/profiles",
                              cookie=COOKIES["admin"])
        assert status == 200, data
        return next(p["id"] for p in data["profiles"]
                    if p["name"] == name)

    def _user_id(self, username):
        status, data, _ = req("GET", "/api/users",
                              cookie=COOKIES["admin"])
        return next(u["id"] for u in data["users"]
                    if u["username"] == username)

    def test_custom_profile_crud_and_super_only_guard(self):
        # Super-only permissions cannot be granted to a custom profile.
        for perm in app.SUPER_ONLY_PERMISSIONS:
            status, _d, _ = req("POST", "/api/profiles", {
                "name": "evil-" + perm, "permissions": [perm]},
                COOKIES["admin"])
            self.assertEqual(status, 400, perm)
        status, data, _ = req("POST", "/api/profiles", {
            "name": "Helpdesk", "description": "connect + snippets",
            "permissions": ["dashboard.view", "connections.view",
                            "sessions.connect", "sessions.view",
                            "snippets.use"]}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        pid = data["profile"]["id"]
        # Clone via clone_from_id.
        status, data, _ = req("POST", "/api/profiles", {
            "name": "Helpdesk copy", "clone_from_id": pid},
            COOKIES["admin"])
        self.assertEqual(status, 201, data)
        clone_id = data["profile"]["id"]
        self.assertIn("sessions.connect", data["profile"]["permissions"])
        # Assign user, permission change applies immediately.
        status, data, _ = req("POST", "/api/users", {
            "username": "helpdesk1", "password": "test-password-123",
            "profile_id": pid}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        self.assertEqual(data["user"]["profile_name"], "Helpdesk")
        _s, _d, cookie = login("helpdesk1", "test-password-123")
        status, _d, _ = req("GET", "/api/audit", cookie=cookie)
        self.assertEqual(status, 403)
        status, _d, _ = req("PUT", f"/api/profiles/{pid}", {
            "name": "Helpdesk",
            "permissions": ["dashboard.view", "connections.view",
                            "sessions.connect", "sessions.view",
                            "snippets.use", "audit.view"]},
            COOKIES["admin"])
        self.assertEqual(status, 200)
        status, _d, _ = req("GET", "/api/audit", cookie=cookie)
        self.assertEqual(status, 200)  # immediate, no re-login
        # Delete guards: in use, and Super Admin locked.
        status, _d, _ = req("DELETE", f"/api/profiles/{pid}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 409)
        super_id = self._profile_id("Super Admin")
        status, _d, _ = req("DELETE", f"/api/profiles/{super_id}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("PUT", f"/api/profiles/{super_id}",
                            {"name": "Super Admin", "permissions": []},
                            COOKIES["admin"])
        self.assertEqual(status, 409)
        status, _d, _ = req("DELETE", f"/api/profiles/{clone_id}",
                            {"confirm": True}, COOKIES["admin"])
        self.assertEqual(status, 200)
        # Non-super cannot create profiles / assign Super Admin.
        status, _d, _ = req("POST", "/api/profiles",
                            {"name": "nope", "permissions": []},
                            COOKIES["admin1"])
        self.assertEqual(status, 403)

    def test_assignments_hide_hosts_everywhere(self):
        op_id = self._user_id("operator1")
        secret = make_connection(name="assigned-secret-box", visible_to_all=False)
        open_conn = make_connection(name="open-box-110")
        status, _d, _ = req("PUT", "/api/assignments", {
            "object_type": "connection", "object_id": secret["id"],
            "assignments": [{"subject_type": "user",
                             "subject_id": op_id}]}, COOKIES["admin"])
        self.assertEqual(status, 200)
        # Operator (assignee) sees it; auditor/read-only do not.
        for cookie, visible in ((COOKIES["operator1"], True),
                                (COOKIES["auditor1"], False),
                                (COOKIES["readonly1"], False),
                                (COOKIES["admin"], True)):
            status, data, _ = req("GET", "/api/connections?q=assigned-secret",
                                  cookie=cookie)
            names = [c["name"] for c in data["connections"]]
            self.assertEqual("assigned-secret-box" in names, visible)
            status, _d, _ = req(
                "GET", f"/api/connections/{secret['id']}", cookie=cookie)
            self.assertEqual(status, 200 if visible else 404)
        # Connect + health blocked for unassigned (auditor lacks
        # connect anyway; use a second operator-profile user).
        status, data, _ = req("POST", "/api/users", {
            "username": "operator2", "password": "test-password-123",
            "role": "Operator"}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        _s, _d, cookie2 = login("operator2", "test-password-123")
        status, _d, _ = req("POST", "/api/sessions",
                            {"connection_id": secret["id"]}, cookie2)
        self.assertEqual(status, 404)
        status, _d, _ = req(
            "POST", f"/api/connections/{secret['id']}/health", {}, cookie2)
        self.assertEqual(status, 404)
        # Bulk does not leak/act on it.
        status, data, _ = req("POST", "/api/connections/bulk", {
            "ids": [secret["id"]], "action": "favourite", "value": True},
            COOKIES["admin1"])
        # admin1 has connections.manage but is not assigned: bulk
        # reports not found for that id.
        self.assertFalse(data["results"][0]["ok"])
        # Folder assignment inherits to hosts inside.
        status, data, _ = req("POST", "/api/folders",
                              {"name": "assigned-folder-110"},
                              COOKIES["admin"])
        folder_id = data["folder"]["id"]
        inside = make_connection(name="inside-assigned-folder",
                                 folder_id=folder_id,
                                 visible_to_all=False)
        req("PUT", "/api/assignments", {
            "object_type": "folder", "object_id": folder_id,
            "assignments": [{"subject_type": "profile",
                             "subject_id": self._profile_id("Operator")}]},
            COOKIES["admin"])
        status, data, _ = req("GET", "/api/connections?q=inside-assigned",
                              cookie=COOKIES["readonly1"])
        self.assertEqual(data["connections"], [])
        status, data, _ = req("GET", "/api/connections?q=inside-assigned",
                              cookie=cookie2)
        self.assertEqual(len(data["connections"]), 1)
        # Reports exclude unassigned hosts for non-super.
        status, data, _ = req("POST", "/api/reports/preview",
                              {"days": 30}, COOKIES["auditor1"])
        self.assertEqual(status, 200, data)
        self.assertNotIn("recordings", data["charts"])
        # Vault assignment scopes the vault list.
        cred = make_credential(name="assigned-cred-110",
                               visible_to_all=False)
        req("PUT", "/api/assignments", {
            "object_type": "credential", "object_id": cred["id"],
            "assignments": [{"subject_type": "user",
                             "subject_id": op_id}]}, COOKIES["admin"])
        status, data, _ = req("GET", "/api/vault",
                              cookie=COOKIES["admin1"])
        self.assertNotIn("assigned-cred-110",
                         [c["name"] for c in data["credentials"]])

    def test_telegram_login_and_command_rules(self):
        # Command tracker reconstruction (SSH typed lines).
        tracker = app.CommandTracker({"username": "xyz", "host": "h",
                                      "connection": "c",
                                      "protocol": "ssh"})
        line = None
        for ch in "sudo reboot now":
            line = tracker.feed_key(ord(ch), True)
        self.assertIsNone(line)
        self.assertEqual(tracker.feed_key(65293, True)[0],
                         "sudo reboot now")
        # Backspace + Ctrl-C.
        for ch in "reboox":
            tracker.feed_key(ord(ch), True)
        tracker.feed_key(65288, True)
        tracker.feed_key(ord("t"), True)
        self.assertEqual(tracker.feed_key(65293, True)[0], "reboot")
        tracker.feed_key(ord("x"), True)
        tracker.feed_key(65507, True)
        tracker.feed_key(ord("c"), True)
        tracker.feed_key(65507, False)
        self.assertEqual(tracker.feed_key(65293, True), None)
        # Rule matching: login for xyz only, command pattern.
        rule = {"enabled": 1, "trigger_type": "login",
                "filters": {"username": "xyz"}, "quiet_start": "",
                "quiet_end": ""}
        self.assertTrue(app.telegram_rule_matches(rule, {
            "trigger": "login", "action": "auth.login",
            "username": "xyz"}))
        self.assertFalse(app.telegram_rule_matches(rule, {
            "trigger": "login", "action": "auth.login",
            "username": "someone"}))
        cmd_rule = {"enabled": 1, "trigger_type": "command",
                    "filters": {"pattern": "reboot"}, "quiet_start": "",
                    "quiet_end": ""}
        self.assertTrue(app.telegram_rule_matches(cmd_rule, {
            "trigger": "command", "action": "session.command",
            "username": "xyz", "command": "sudo reboot"}))
        # Command text never lands in audit/history/message.
        with app.connect() as c:
            c.execute("INSERT INTO telegram_config(id,enabled,bot_token_enc,"
                      "chat_id) VALUES(1,1,?,'99') ON CONFLICT(id) DO "
                      "UPDATE SET enabled=1,bot_token_enc=excluded."
                      "bot_token_enc,chat_id='99'",
                      (app.encrypt_secret("123456:AAEtesttokenvalue123456"),))
            c.execute("DELETE FROM telegram_alert_rules WHERE "
                      "name='cmd reboot test'")
            c.execute("INSERT INTO telegram_alert_rules(name,enabled,"
                      "trigger_type,filters_json,template) VALUES("
                      "'cmd reboot test',1,'command',"
                      "'{\"pattern\": \"reboot\"}',"
                      "'{user} ran a reboot command on {host}')")
            c.commit()
        sent = []
        orig = app.telegram_send
        app.telegram_send = lambda t, ch, text, opener=None: \
            sent.append(text) or True
        try:
            n = app.handle_command_line(
                {"username": "xyz", "host": "srv1", "connection": "Srv1",
                 "protocol": "ssh", "mask_next": 0},
                "reboot --password=hunter2secret")
        finally:
            app.telegram_send = orig
        self.assertEqual(n, 1)
        self.assertNotIn("hunter2secret", sent[0])
        with app.connect() as c:
            rows = c.execute("SELECT detail FROM audit WHERE "
                             "detail LIKE '%hunter2secret%'").fetchall()
            self.assertEqual(rows, [])
            hist = c.execute("SELECT message FROM telegram_history "
                             "WHERE message LIKE '%hunter2secret%'") \
                .fetchall()
            self.assertEqual(hist, [])
            c.execute("DELETE FROM telegram_alert_rules WHERE "
                      "name='cmd reboot test'")
            c.execute("UPDATE telegram_config SET enabled=0 WHERE id=1")
            c.commit()

    def test_syslog_formats_queue_and_delivery(self):
        dest = {"facility": 16, "format": "rfc5424"}
        event = {"action": "auth.login", "username": "xyz",
                 "host": "srv1", "connection": "Srv1", "protocol": "ssh",
                 "severity": "warn", "ip": "10.0.0.1",
                 "detail": "signed in", "ts": app.now_iso(),
                 "source": "auth", "title": "login"}
        line = app.syslog_format(dest, event)
        self.assertTrue(line.startswith("<132>1 "))  # 16*8+4
        self.assertIn("auth.login", line)
        cef = app.syslog_format(dict(dest, format="cef"), event)
        self.assertIn("CEF:0|MosSuite|MosGate|", cef)
        # API: super only, UDP delivery to a local receiver.
        status, _d, _ = req("GET", "/api/syslog",
                            cookie=COOKIES["admin1"])
        self.assertEqual(status, 403)
        # TCP receiver (this sandbox blocks UDP sendto; UDP delivery
        # is proven against a receiver in the .17 proof stack).
        receiver = socket.socket()
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        receiver.bind(("127.0.0.1", 0))
        receiver.listen(5)
        receiver.settimeout(5)
        port = receiver.getsockname()[1]
        status, data, _ = req("POST", "/api/syslog", {
            "name": "test-tcp", "protocol": "tcp", "host": "127.0.0.1",
            "port": port, "format": "rfc5424", "sources": ["auth"]},
            COOKIES["admin"])
        self.assertEqual(status, 201, data)
        dest_id = data["destination"]["id"]
        status, data, _ = req("POST", f"/api/syslog/{dest_id}/test", {},
                              COOKIES["admin"])
        self.assertEqual(status, 200, data)
        conn, _addr = receiver.accept()
        payload = conn.recv(4096)
        conn.close()
        self.assertIn(b"syslog.test", payload)
        # Queue: audit event -> enqueue -> process -> TCP received.
        # Advance watermark first so the test doesn't replay the
        # whole suite's audit backlog at the receiver.
        with app.connect() as c:
            top = c.execute("SELECT COALESCE(MAX(id),0) FROM audit") \
                .fetchone()[0]
            app.set_setting(c, "event_audit_watermark", top)
            app.audit(c, "xyz", "auth.login", "xyz", "signed in")
            c.commit()
        app.process_audit_events()
        conn, _addr = receiver.accept()
        payload = conn.recv(4096)
        conn.close()
        self.assertIn(b"auth.login", payload)
        receiver.close()
        # UDP destination validates + formats (send proven on .17).
        status, data, _ = req("POST", "/api/syslog", {
            "name": "test-udp", "protocol": "udp", "host": "127.0.0.1",
            "port": 5514, "format": "cef"}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        req("DELETE", f"/api/syslog/{data['destination']['id']}",
            {"confirm": True}, COOKIES["admin"])
        # Dead TCP receiver retries, never raises.
        status, data, _ = req("POST", "/api/syslog", {
            "name": "dead-tcp", "protocol": "tcp", "host": "127.0.0.1",
            "port": 1, "format": "cef"}, COOKIES["admin"])
        dead_id = data["destination"]["id"]
        with app.connect() as c:
            app.enqueue_syslog(c, dict(event, action="auth.logout"))
            c.commit()
        result = app.process_syslog_queue()
        self.assertGreaterEqual(result["retried"] + result["failed"], 1)
        for did in (dest_id, dead_id):
            req("DELETE", f"/api/syslog/{did}", {"confirm": True},
                COOKIES["admin"])

    def test_reports_preview_pdf_csv_templates(self):
        status, data, _ = req("POST", "/api/reports/preview", {
            "title": "Test Report", "days": 30, "chart_type": "bar"},
            COOKIES["admin"])
        self.assertEqual(status, 200, data)
        self.assertIn("sessions_protocol", data["charts"])
        self.assertIn("<svg", data["charts"]["sessions_protocol"])
        self.assertTrue(data["kpis"])
        status, raw, headers = req("POST", "/api/reports/pdf",
                                   {"title": "Test Report", "days": 30},
                                   COOKIES["admin"], raw=True)
        self.assertEqual(status, 200)
        self.assertTrue(raw.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Type /Page", raw)
        self.assertGreater(len(raw), 3000)
        status, raw, _h = req("POST", "/api/reports/csv", {"days": 30},
                              COOKIES["auditor1"], raw=True)
        self.assertEqual(status, 200)
        self.assertNotIn(b"Recording volume", raw)
        # Templates: personal + super-shared only.
        status, data, _ = req("POST", "/api/reports/templates", {
            "name": "mine", "config": {"days": 7}}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        status, _d, _ = req("POST", "/api/reports/templates", {
            "name": "shared-by-auditor", "config": {"days": 7},
            "shared": True}, COOKIES["auditor1"])
        self.assertEqual(status, 403)
        # PDF builder pure: wide table landscape + wrapping.
        with app.connect() as c:
            user = dict(c.execute("SELECT * FROM users WHERE "
                                  "username='admin'").fetchone())
            cfg = app._report_config({"sections": ["sessions_table"],
                                      "orientation": "auto"})
            data2 = app.report_data(c, user, cfg)
            pdf = app.report_pdf(data2)
        self.assertIn(b"842 595", pdf)  # A4 landscape MediaBox

    def test_migration_seeds_profiles(self):
        with app.connect() as c:
            names = [r[0] for r in c.execute(
                "SELECT name FROM profiles ORDER BY name")]
            for expected in ("Admin", "Auditor", "Operator",
                             "Read-only", "Super Admin"):
                self.assertIn(expected, names)
            unlinked = c.execute("SELECT COUNT(*) FROM users WHERE "
                                 "profile_id IS NULL").fetchone()[0]
            self.assertEqual(unlinked, 0)
            # Non-super telegram config wiped by migration.
            leaked = c.execute(
                "SELECT COUNT(*) FROM telegram_rules t JOIN users u "
                "ON u.id=t.user_id WHERE u.role<>'Super Admin' AND "
                "t.bot_token_enc<>''").fetchone()[0]
            self.assertEqual(leaked, 0)


class G_Release111Tests(unittest.TestCase):
    """1.1.1: strict visibility + Settings loop fix (Mo 2026-12-17)."""

    def _user_id(self, username):
        status, data, _ = req("GET", "/api/users", cookie=COOKIES["admin"])
        return next(u["id"] for u in data["users"]
                    if u["username"] == username)

    def _folder(self, name, parent_id=None):
        body = {"name": name}
        if parent_id:
            body["parent_id"] = parent_id
        status, data, _ = req("POST", "/api/folders", body,
                              COOKIES["admin"])
        assert status == 201, data
        return data["folder"]["id"]

    def test_strict_visibility_folders_recent_favourites(self):
        op_id = self._user_id("operator1")
        parent = self._folder("parent-111")
        folder_a = self._folder("folder-a-111", parent)
        folder_b = self._folder("folder-b-111")
        self._folder("empty-111")
        linked = make_connection(name="linked-111", folder_id=folder_a,
                                 visible_to_all=False)
        hidden_same = make_connection(name="hidden-same-111",
                                      folder_id=folder_a,
                                      visible_to_all=False)
        hidden = make_connection(name="hidden-111", folder_id=folder_b,
                                 visible_to_all=False,
                                 health_status="offline")
        open_host = make_connection(name="open-111",
                                    visible_to_all=True)
        req("PUT", "/api/assignments", {
            "object_type": "connection", "object_id": linked["id"],
            "assignments": [{"subject_type": "user",
                             "subject_id": op_id}]}, COOKIES["admin"])
        # Past sessions: admin on linked+hidden, operator on both
        # (operator's hidden session predates unlinking).
        with app.connect() as c:
            for sid, uid, uname, conn, started in (
                    ("s111a", 1, "admin", linked, "2026-12-17T10:00:00+00:00"),
                    ("s111b", 1, "admin", hidden, "2026-12-17T11:00:00+00:00"),
                    ("s111c", op_id, "operator1", linked,
                     "2026-12-17T09:00:00+00:00"),
                    ("s111d", op_id, "operator1", hidden,
                     "2026-12-17T12:00:00+00:00")):
                c.execute(
                    "INSERT OR REPLACE INTO sessions(id,user_id,username,"
                    "connection_id,connection_name,hostname,protocol,"
                    "started_at,status,created_epoch) "
                    "VALUES(?,?,?,?,?,'127.0.0.1','ssh',?,'ended',?)",
                    (sid, uid, uname, conn["id"], conn["name"], started,
                     1766000000))
            app.audit(c, "admin", "session.start", "hidden-111",
                      "ssh session started", host="127.0.0.1")
            app.audit(c, "operator1", "session.start", "hidden-111",
                      "ssh session started", host="127.0.0.1")
            c.commit()
        # Favourites are per-user.
        status, _d, _ = req(
            "PUT", f"/api/me/favourites/{linked['id']}",
            {"favourite": True}, COOKIES["operator1"])
        self.assertEqual(status, 200)
        req("PUT", f"/api/me/favourites/{open_host['id']}",
            {"favourite": True}, COOKIES["admin"])
        status, _d, _ = req(
            "PUT", f"/api/me/favourites/{hidden['id']}",
            {"favourite": True}, COOKIES["operator1"])
        self.assertEqual(status, 404)

        status, data, _ = req("GET", "/api/connections",
                              cookie=COOKIES["operator1"])
        names = [c["name"] for c in data["connections"]]
        self.assertIn("linked-111", names)
        self.assertIn("open-111", names)  # explicit visible_to_all
        self.assertNotIn("hidden-111", names)
        self.assertNotIn("hidden-same-111", names)
        self.assertNotIn("hidden-111", json.dumps(data))
        folder_names = [f["name"] for f in data["folders"]]
        self.assertIn("parent-111", folder_names)   # path only
        self.assertIn("folder-a-111", folder_names)
        self.assertNotIn("folder-b-111", folder_names)
        self.assertNotIn("empty-111", folder_names)
        fa = next(f for f in data["folders"]
                  if f["name"] == "folder-a-111")
        self.assertEqual(fa["connection_count"], 1)  # no count leak
        self.assertEqual(fa["assignments"], [])
        by_name = {c["name"]: c for c in data["connections"]}
        # Recent: operator's own time, not admin's later session.
        self.assertEqual(by_name["linked-111"]["last_session_at"],
                         "2026-12-17T09:00:00+00:00")
        self.assertTrue(by_name["linked-111"]["favourite"])
        self.assertFalse(by_name["open-111"]["favourite"])
        # Folders endpoint + status + audit do not leak hidden names.
        status, data, _ = req("GET", "/api/folders",
                              cookie=COOKIES["operator1"])
        self.assertNotIn("folder-b-111",
                         [f["name"] for f in data["folders"]])
        status, data, _ = req("GET", "/api/status",
                              cookie=COOKIES["operator1"])
        self.assertNotIn("hidden-111", json.dumps(data["attention"]))
        status, data, _ = req("GET", "/api/audit?q=hidden-111",
                              cookie=COOKIES["operator1"])
        self.assertNotIn("hidden-111", json.dumps(data["items"]))
        # Sessions list: own hidden session excluded too.
        status, data, _ = req("GET", "/api/sessions?per=100",
                              cookie=COOKIES["operator1"])
        self.assertNotIn("hidden-111",
                         [x["connection_name"] for x in data["items"]])
        # Super Admin unaffected.
        status, data, _ = req("GET", "/api/connections?q=hidden-111",
                              cookie=COOKIES["admin"])
        self.assertEqual(len(data["connections"]), 1)
        # Unlinking removes it; visible_to_all brings it back.
        req("PUT", "/api/assignments", {
            "object_type": "connection", "object_id": linked["id"],
            "assignments": []}, COOKIES["admin"])
        status, data, _ = req("GET", "/api/connections?q=linked-111",
                              cookie=COOKIES["operator1"])
        self.assertEqual(data["connections"], [])
        status, data, _ = req("PUT", "/api/assignments", {
            "object_type": "connection", "object_id": hidden["id"],
            "visible_to_all": True}, COOKIES["admin"])
        self.assertEqual(status, 200, data)
        self.assertTrue(data["visible_to_all"])
        status, data, _ = req("GET", "/api/connections?q=hidden-111",
                              cookie=COOKIES["operator1"])
        self.assertEqual(len(data["connections"]), 1)
        req("PUT", "/api/assignments", {
            "object_type": "connection", "object_id": hidden["id"],
            "visible_to_all": False}, COOKIES["admin"])
        status, data, _ = req("GET", "/api/connections?q=hidden-111",
                              cookie=COOKIES["operator1"])
        self.assertEqual(data["connections"], [])

    def test_creator_keeps_access(self):
        conn = make_connection(name="creator-111", visible_to_all=False,
                               cookie=COOKIES["admin1"])
        status, data, _ = req("GET", "/api/connections?q=creator-111",
                              cookie=COOKIES["admin1"])
        self.assertEqual(len(data["connections"]), 1)
        status, data, _ = req("GET", "/api/connections?q=creator-111",
                              cookie=COOKIES["operator1"])
        self.assertEqual(data["connections"], [])

    def test_settings_every_role_no_loop(self):
        for who, can_manage in (("operator1", False),
                                ("auditor1", False),
                                ("readonly1", False),
                                ("admin1", True), ("admin", True)):
            status, data, _ = req("GET", "/api/settings",
                                  cookie=COOKIES[who])
            self.assertEqual(status, 200, who)
            self.assertEqual(data["settings"]["can_manage_settings"],
                             can_manage, who)
            if who == "operator1":
                self.assertIn("always recorded",
                              data["settings"]["recording_status"])
                self.assertIsNone(
                    data["settings"]["recording_cap_mb"])
        status, _d, _ = req("PUT", "/api/settings",
                            {"session_max_minutes": 60},
                            COOKIES["operator1"])
        self.assertEqual(status, 403)
        # Profiles list is not for operators.
        status, _d, _ = req("GET", "/api/profiles",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 403)
        # Frontend regression markers: renderers awaited (the
        # spinner-loop root cause), settings endpoint gated,
        # visible-to-all toggle present.
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        self.assertIn("await renderSettings(el)", html)
        self.assertNotIn("return renderSettings(el)", html)
        self.assertIn("canManage?await api('/api/settings')", html)
        self.assertIn("Visible to all users", html)
        self.assertIn("My settings", html)
        self.assertNotIn("Empty = visible to everyone", html)


class H_Release112Tests(unittest.TestCase):
    """1.1.2: self-service own folders/hosts/credentials (Mo
    2026-12-17: other users add their own without relying on
    other users)."""

    def _operator2(self):
        if "operator2" not in COOKIES:
            status, data, _ = req(
                "POST", "/api/users",
                {"username": "operator2",
                 "password": "test-password-123", "role": "Operator"},
                COOKIES["admin"])
            assert status in (201, 400, 409), data
            status, _d, cookie = login("operator2",
                                       "test-password-123")
            assert status == 200
            COOKIES["operator2"] = cookie
        return COOKIES["operator2"]

    def test_operator_self_service_crud_private(self):
        op = COOKIES["operator1"]
        op2 = self._operator2()
        # Own folder + nested folder, no admin help.
        status, data, _ = req("POST", "/api/folders",
                              {"name": "op1-folder-112"}, op)
        self.assertEqual(status, 201, data)
        folder = data["folder"]
        self.assertTrue(folder["mine"])
        self.assertTrue(folder["can_edit"])
        self.assertFalse(folder["visible_to_all"])
        status, data, _ = req(
            "POST", "/api/folders",
            {"name": "op1-nested-112", "parent_id": folder["id"]}, op)
        self.assertEqual(status, 201, data)
        nested = data["folder"]
        # Own vault credential.
        status, data, _ = req(
            "POST", "/api/vault",
            {"name": "op1-cred-112", "kind": "password",
             "username": "op1svc", "secret": "op1-secret-112",
             "created_by": "admin"}, op)  # owner spoof ignored
        self.assertEqual(status, 201, data)
        cred = data["credential"]
        self.assertEqual(cred["created_by"], "operator1")
        self.assertTrue(cred["mine"])
        # Own SSH + RDP hosts inside own folder, own credential.
        status, data, _ = req(
            "POST", "/api/connections",
            {"name": "op1-ssh-112", "protocol": "ssh",
             "hostname": "127.0.0.1", "port": 2222,
             "folder_id": nested["id"],
             "credential_id": cred["id"],
             "created_by": "admin", "owner": "admin"}, op)
        self.assertEqual(status, 201, data)
        host = data["connection"]
        self.assertEqual(host["created_by"], "operator1")
        self.assertTrue(host["mine"])
        self.assertTrue(host["can_edit"])
        self.assertFalse(host["visible_to_all"])
        status, data, _ = req(
            "POST", "/api/connections",
            {"name": "op1-rdp-112", "protocol": "rdp",
             "hostname": "127.0.0.1", "folder_id": folder["id"],
             "options": {"rdp_quality": "balanced"}}, op)
        self.assertEqual(status, 201, data)
        self.assertEqual(data["connection"]["rdp_quality"],
                         "balanced")
        # Edit + move own host; duplicate own host (UI copy flow).
        status, data, _ = req(
            "PUT", f"/api/connections/{host['id']}",
            {"name": "op1-ssh-112-renamed",
             "folder_id": folder["id"]}, op)
        self.assertEqual(status, 200, data)
        copy = {k: data["connection"][k] for k in
                ("protocol", "hostname", "port", "folder_id",
                 "credential_id", "username", "domain", "tags",
                 "notes", "options")}
        copy["name"] = "op1-ssh-112-copy"
        status, data, _ = req("POST", "/api/connections", copy, op)
        self.assertEqual(status, 201, data)
        dup_id = data["connection"]["id"]
        # Rotate own credential, edit own folder.
        status, data, _ = req(
            "PUT", f"/api/vault/{cred['id']}",
            {"name": "op1-cred-112", "secret": "rotated-112"}, op)
        self.assertEqual(status, 200, data)
        status, data, _ = req(
            "PUT", f"/api/folders/{nested['id']}",
            {"name": "op1-nested-112b"}, op)
        self.assertEqual(status, 200, data)
        # Private: second operator sees none of it anywhere.
        for path in ("/api/connections", "/api/folders",
                     "/api/vault"):
            status, data, _ = req("GET", path, cookie=op2)
            self.assertEqual(status, 200, path)
            self.assertNotIn("op1-ssh-112", json.dumps(data), path)
            self.assertNotIn("op1-folder-112", json.dumps(data),
                             path)
            self.assertNotIn("op1-cred-112", json.dumps(data), path)
        status, _d, _ = req("GET", f"/api/connections/{host['id']}",
                            cookie=op2)
        self.assertEqual(status, 404)
        # Super Admin sees operator's items (oversight).
        status, data, _ = req(
            "GET", "/api/connections?q=op1-ssh-112-renamed",
            cookie=COOKIES["admin"])
        self.assertEqual(len(data["connections"]), 1)
        self.assertFalse(data["connections"][0]["mine"])
        self.assertTrue(data["connections"][0]["can_edit"])
        # Delete own duplicate + own nested folder.
        status, _d, _ = req("DELETE", f"/api/connections/{dup_id}",
                            {"confirm": True}, op)
        self.assertEqual(status, 200)
        status, _d, _ = req("DELETE", f"/api/folders/{nested['id']}",
                            {"confirm": True}, op)
        self.assertEqual(status, 200)

    def test_self_service_ownership_guards(self):
        op = COOKIES["operator1"]
        # Admin host visible to all + admin folder shared + hidden.
        shared_host = make_connection(name="shared-112",
                                      visible_to_all=True)
        status, data, _ = req(
            "POST", "/api/folders",
            {"name": "shared-folder-112", "visible_to_all": True},
            COOKIES["admin"])
        shared_folder = data["folder"]["id"]
        status, data, _ = req("POST", "/api/folders",
                              {"name": "hidden-folder-112"},
                              COOKIES["admin"])
        hidden_folder = data["folder"]["id"]
        hidden_cred = make_credential(name="hidden-cred-112",
                                      visible_to_all=False)
        shared_cred = make_credential(name="shared-cred-112",
                                      visible_to_all=True)
        # Cannot edit/delete/move/reassign others' visible host.
        for method, path, body in (
                ("PUT", f"/api/connections/{shared_host['id']}",
                 {"name": "hijacked-112"}),
                ("DELETE", f"/api/connections/{shared_host['id']}",
                 {"confirm": True}),
                ("PUT", f"/api/folders/{shared_folder}",
                 {"name": "hijacked-folder-112"}),
                ("DELETE", f"/api/folders/{shared_folder}",
                 {"confirm": True}),
                ("PUT", f"/api/vault/{shared_cred['id']}",
                 {"name": "hijacked-cred-112",
                  "secret": "x-112-x"}),
                ("DELETE", f"/api/vault/{shared_cred['id']}",
                 {"confirm": True})):
            status, _d, _ = req(method, path, body, op)
            self.assertEqual(status, 403, (method, path))
        # Cannot create inside hidden (404) or shared (403 publish)
        # folders; cannot attach a credential they cannot see.
        status, _d, _ = req(
            "POST", "/api/connections",
            {"name": "sneak-112", "protocol": "ssh",
             "hostname": "127.0.0.1", "folder_id": hidden_folder}, op)
        self.assertEqual(status, 404)
        status, _d, _ = req(
            "POST", "/api/connections",
            {"name": "publish-112", "protocol": "ssh",
             "hostname": "127.0.0.1", "folder_id": shared_folder}, op)
        self.assertEqual(status, 403)
        status, _d, _ = req(
            "POST", "/api/folders",
            {"name": "publish-folder-112",
             "parent_id": shared_folder}, op)
        self.assertEqual(status, 403)
        status, _d, _ = req(
            "POST", "/api/connections",
            {"name": "sneak-cred-112", "protocol": "ssh",
             "hostname": "127.0.0.1",
             "credential_id": hidden_cred["id"]}, op)
        self.assertEqual(status, 404)
        # Cannot publish/share own items without assignments.manage.
        for body in ({"name": "pub1-112", "protocol": "ssh",
                      "hostname": "127.0.0.1",
                      "visible_to_all": True},
                     {"name": "pub2-112", "protocol": "ssh",
                      "hostname": "127.0.0.1",
                      "assignments": [{"subject_type": "user",
                                       "subject_id": 1}]}):
            status, _d, _ = req("POST", "/api/connections", body, op)
            self.assertEqual(status, 403, body)
        status, data, _ = req(
            "GET", "/api/connections?q=pub1-112", cookie=op)
        self.assertEqual(data["connections"], [])  # rolled back
        # Auditor / Read-only get no self-service creation.
        for who in ("auditor1", "readonly1"):
            for path, body in (
                    ("/api/folders", {"name": "nope-112"}),
                    ("/api/connections",
                     {"name": "nope-112", "protocol": "ssh",
                      "hostname": "127.0.0.1"}),
                    ("/api/vault",
                     {"name": "nope-112", "kind": "password",
                      "secret": "nope-secret-112"})):
                status, _d, _ = req("POST", path, body, COOKIES[who])
                self.assertEqual(status, 403, (who, path))

    def test_profile_revoke_and_migration_marker(self):
        # Custom profile without create-own: creation denied,
        # custom profiles are not auto-granted by migration.
        status, data, _ = req(
            "POST", "/api/profiles",
            {"name": "NoCreate112",
             "permissions": ["dashboard.view", "connections.view",
                             "sessions.connect", "vault.view"]},
            COOKIES["admin"])
        self.assertEqual(status, 201, data)
        profile_id = data["profile"]["id"]
        status, data, _ = req(
            "POST", "/api/users",
            {"username": "nocreate112",
             "password": "test-password-123",
             "profile_id": profile_id}, COOKIES["admin"])
        self.assertEqual(status, 201, data)
        _s, _d, cookie = login("nocreate112", "test-password-123")
        status, _d, _ = req(
            "POST", "/api/connections",
            {"name": "denied-112", "protocol": "ssh",
             "hostname": "127.0.0.1"}, cookie)
        self.assertEqual(status, 403)
        # Migration marker: revoking from built-in Operator sticks
        # across seed_profiles (restart); clearing the marker
        # re-applies the one-time grant (upgrade path).
        with app.connect() as c:
            row = c.execute(
                "SELECT id, permissions_json FROM profiles "
                "WHERE name='Operator' AND builtin=1").fetchone()
            perms = [p for p in json.loads(row[1])
                     if p not in app.OWN_PERMISSIONS]
            c.execute("UPDATE profiles SET permissions_json=? "
                      "WHERE id=?", (json.dumps(perms), row[0]))
            app.seed_profiles(c)
            after = json.loads(c.execute(
                "SELECT permissions_json FROM profiles WHERE id=?",
                (row[0],)).fetchone()[0])
            self.assertNotIn("connections.create.own", after)
            c.execute("DELETE FROM settings WHERE "
                      "k='self_service_112_migrated'")
            app.seed_profiles(c)
            after = json.loads(c.execute(
                "SELECT permissions_json FROM profiles WHERE id=?",
                (row[0],)).fetchone()[0])
            for perm in app.OWN_PERMISSIONS:
                self.assertIn(perm, after)
            self.assertIn("vault.view", after)
            custom = json.loads(c.execute(
                "SELECT permissions_json FROM profiles WHERE id=?",
                (profile_id,)).fetchone()[0])
            self.assertNotIn("connections.create.own", custom)
            c.commit()
        # Frontend markers: operator create buttons, Mine, private
        # note, no Visible-to-all checkbox without assignments.
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        self.assertIn("canCreateConn()", html)
        self.assertIn("canCreateFolder()", html)
        self.assertIn("canCreateCred()", html)
        self.assertIn("minePill", html)
        self.assertIn("Private to you by default", html)
        self.assertIn("c.can_edit", html)


class I_Import112Tests(unittest.TestCase):
    """1.1.2 import: mRemoteNG XML / CSV / .rdp as Operator."""

    def _fixture(self, name):
        return (Path(__file__).resolve().parent / "fixtures" /
                name).read_text()

    def test_import_preview_and_confirm_operator_private(self):
        op = COOKIES["operator1"]
        xml = self._fixture("import-mremote.xml")
        status, data, _ = req(
            "POST", "/api/import/preview",
            {"files": [{"filename": "confCons.xml",
                        "content": xml}]}, op)
        self.assertEqual(status, 200, data)
        by_name = {i["name"]: i for i in data["items"]}
        self.assertEqual(by_name["imp-ssh-112"]["status"], "new")
        self.assertEqual(by_name["imp-ssh-112"]["folder_path"],
                         ["Imported Servers", "Linux"])
        # 1.2.1: Telnet is supported and imports.
        self.assertEqual(by_name["imp-telnet-112"]["status"], "new")
        self.assertEqual(by_name["imp-telnet-112"]["protocol"],
                         "telnet")
        self.assertNotIn("ENCRYPTED-PLACEHOLDER", json.dumps(data))
        # Destination: operator's own folder.
        status, data, _ = req("POST", "/api/folders",
                              {"name": "op1-import-dest-112"}, op)
        dest = data["folder"]["id"]
        body = {"files": [{"filename": "confCons.xml",
                           "content": xml}],
                "destination_folder_id": dest, "dedupe": "skip"}
        status, data, _ = req("POST", "/api/import/confirm", body,
                              op)
        self.assertEqual(status, 201, data)
        self.assertEqual(data["created"], 4)  # incl. Telnet (1.2.1)
        self.assertEqual(len(data["skipped"]), 0)
        # Private to operator1; second operator + readonly see none.
        op2 = H_Release112Tests()._operator2()
        status, data, _ = req("GET", "/api/connections?q=imp-",
                              cookie=op2)
        self.assertEqual(data["connections"], [])
        status, data, _ = req("GET", "/api/connections?q=imp-ssh",
                              cookie=op)
        self.assertEqual(len(data["connections"]), 1)
        conn = data["connections"][0]
        self.assertTrue(conn["mine"])
        self.assertEqual(conn["port"], 2222)
        self.assertIsNone(conn["credential_id"])  # no password
        # Idempotent re-import with skip: no duplicates created.
        status, data, _ = req("POST", "/api/import/confirm", body,
                              op)
        self.assertEqual(status, 201, data)
        self.assertEqual(data["created"], 0)
        self.assertEqual(
            len([x for x in data["skipped"]
                 if x["status"] == "duplicate"]), 4)
        # Update-existing only own: change port via edited XML.
        xml2 = xml.replace('Port="2222"', 'Port="2200"')
        status, data, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "confCons.xml",
                        "content": xml2}],
             "destination_folder_id": dest, "dedupe": "update"},
            op)
        self.assertEqual(data["updated"], 4, data)
        status, data, _ = req("GET", "/api/connections?q=imp-ssh",
                              cookie=op)
        self.assertEqual(data["connections"][0]["port"], 2200)

    def test_import_csv_rdp_export_roundtrip_and_guards(self):
        op = COOKIES["operator1"]
        csv_text = self._fixture("import.csv")
        status, data, _ = req(
            "POST", "/api/import/preview",
            {"files": [{"filename": "import.csv",
                        "content": csv_text}]}, op)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["has_passwords"])
        self.assertNotIn("csv-secret-112", json.dumps(data))
        by_name = {i["name"]: i for i in data["items"]}
        self.assertEqual(by_name["imp-csv-bad-112"]["status"],
                         "invalid")
        # Confirm with CSV password into vault.
        status, data, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "import.csv",
                        "content": csv_text}],
             "import_passwords": True}, op)
        self.assertEqual(status, 201, data)
        self.assertEqual(data["created"], 1)
        status, data, _ = req("GET", "/api/connections?q=imp-csv",
                              cookie=op)
        self.assertIsNotNone(
            data["connections"][0]["credential_id"])
        status, data, _ = req("GET", "/api/vault", cookie=op)
        self.assertNotIn("csv-secret-112", json.dumps(data))
        # .rdp multiple files.
        rdp = self._fixture("import-host.rdp")
        status, data, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "imp-rdp-file-112.rdp",
                        "content": rdp},
                       {"filename": "imp-rdp-file2-112.rdp",
                        "content": rdp.replace("192.0.2.60",
                                               "192.0.2.61")}]},
            op)
        self.assertEqual(status, 201, data)
        self.assertEqual(data["created"], 2)
        status, data, _ = req(
            "GET", "/api/connections?q=imp-rdp-file-112", cookie=op)
        self.assertEqual(data["connections"][0]["port"], 3390)
        self.assertEqual(data["connections"][0]["username"],
                         "rdpuser")
        # MosGate Export CSV round-trip (export columns accepted).
        export_csv = ("name,protocol,hostname,port,username,"
                      "domain,folder,tags,favourite,health_status,"
                      "health_ms,owner,last_session_at\n"
                      "imp-export-112,ssh,192.0.2.70,22,exp,,"
                      "Exported,prod,no,online,5,operator1,\n")
        status, data, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "mosgate-connections.csv",
                        "content": export_csv}]}, op)
        self.assertEqual(data["created"], 1, data)
        # Template download.
        status, raw, headers = req(
            "GET", "/api/import/template.csv", cookie=op, raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"name,protocol,hostname", raw)
        # Guards: readonly cannot import; XXE rejected; oversize;
        # visible-to-all needs assignments.manage; hidden dest.
        status, _d, _ = req(
            "POST", "/api/import/preview",
            {"files": [{"filename": "x.csv",
                        "content": csv_text}]},
            COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, _d, _ = req(
            "POST", "/api/import/preview",
            {"files": [{"filename": "x.xml",
                        "content": '<?xml version="1.0"?>'
                                   '<!DOCTYPE x [<!ENTITY e '
                                   'SYSTEM "file:///etc/passwd">]>'
                                   "<Connections>&e;</Connections>"}]},
            op)
        self.assertEqual(status, 400)
        status, _d, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "import.csv",
                        "content": csv_text}],
             "visible_to_all": True}, op)
        self.assertEqual(status, 403)
        status, data, _ = req("POST", "/api/folders",
                              {"name": "hidden-dest-112"},
                              COOKIES["admin"])
        status, _d, _ = req(
            "POST", "/api/import/confirm",
            {"files": [{"filename": "import.csv",
                        "content": csv_text}],
             "destination_folder_id": data["folder"]["id"]}, op)
        self.assertEqual(status, 404)
        # Frontend markers: Import in Manage -> Data (1.2.2; the
        # filter toolbar it used to sit in is gone).
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        self.assertIn("Import / Export", html)
        self.assertIn('data-act="import">Import…</button>', html)
        self.assertNotIn("Import (mRemoteNG", html)
        self.assertIn("importModal", html)
        self.assertIn("Download template CSV", html)


class J_InputFix113Tests(unittest.TestCase):
    """1.1.3: main-page input focus/queue, broadcast/snippets,
    collapsible grouped Manage (Mo 2026-12-17 17:05-17:08)."""

    def test_frontend_input_markers(self):
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        # Capture-phase pane mousedown focuses viewport (Guacamole
        # Mouse stopPropagation defeats bubble listeners).
        self.assertIn("pane.addEventListener('mousedown'", html)
        self.assertIn("sess.viewport.focus();},true)", html)
        # Keys/text queued while connecting, flushed on connected.
        self.assertIn("keyQueue", html)
        self.assertIn("textQueue", html)
        self.assertIn("sess.keyQueue.splice(0)", html)
        # Connected event never steals focus from modal/form field.
        self.assertIn("if(!S.modalOpen&&!(ae&&/INPUT|TEXTAREA|SELECT/",
                      html)
        # Modal focuses a text field, not the first checkbox.
        self.assertIn("input:not([type=checkbox])", html)
        # Broadcast focuses command box, Enter sends, connecting
        # tabs included and queued.
        self.assertIn("back.querySelector('#bcCmd')?.focus()", html)
        self.assertIn("['connected','connecting'].includes(s.state)",
                      html)
        # Snippets run with Enter; tab re-render must not remove menu.
        self.assertIn("sendText(s,sn.command,true)", html)
        self.assertNotIn(
            "document.getElementById('snippetsMenuFixed')?.remove();\n"
            " const tabs=", html)
        # Grouped collapsible Manage, every group labelled.
        for label in ("Sessions & recordings", "Access", "Monitoring",
                      "Integrations", "System"):
            self.assertIn(label, html)
        self.assertIn("manage-group-head", html)
        self.assertIn("aria-expanded", html)
        self.assertIn("'manage-'+gid", html)


class K_Bundle120Tests(unittest.TestCase):
    """1.2.1: shadowing, files, MP4, macros, anomalies, session
    log + Telnet — all profile-gated (Mo 2026-12-17)."""

    def test_permission_defaults_and_super_only(self):
        op = app.role_permissions("Operator")
        admin = app.role_permissions("Admin")
        for perm in ("files.transfer", "macros.manage.own"):
            self.assertIn(perm, op)
            self.assertIn(perm, admin)
        self.assertIn("macros.schedule", admin)
        self.assertNotIn("macros.schedule", op)
        for perm in ("sessions.shadow", "sessions.shadow.control"):
            self.assertNotIn(perm, op)
            self.assertNotIn(perm, admin)  # SA default, grantable
            self.assertIn(perm, app.role_permissions("Super Admin"))
        for perm in ("recordings.export.mp4", "anomalies.view",
                     "anomalies.manage", "sessionlog.view"):
            self.assertIn(perm, app.SUPER_ONLY_PERMISSIONS)
            for role in ("Admin", "Operator", "Auditor", "Read-only"):
                self.assertNotIn(perm, app.role_permissions(role))
            with self.assertRaises(app.ApiError):
                app.sanitise_permissions([perm], "Operator")
        # Shadow is grantable to a custom profile.
        self.assertEqual(
            app.sanitise_permissions(["sessions.shadow"], "Custom"),
            ["sessions.shadow"])

    def test_mask_command_line(self):
        stored, masked = app.mask_command_line("whoami")
        self.assertEqual((stored, masked), ("whoami", False))
        stored, masked = app.mask_command_line(
            "FakePass123!", prev_line="sudo whoami")
        self.assertTrue(masked)
        self.assertNotIn("FakePass123", stored)
        stored, masked = app.mask_command_line(
            "mysql --password=hunter2 -e x")
        self.assertTrue(masked)
        self.assertNotIn("hunter2", stored)
        stored, masked = app.mask_command_line("export TOKEN=abc123")
        self.assertNotIn("abc123", stored)

    def test_session_log_storage_and_masking(self):
        ctx = {"username": "operator1", "host": "h1",
               "connection": "box", "protocol": "ssh",
               "session_id": "sess-test-120", "log_enabled": True,
               "prev_line": "", "mask_next": 0}
        app.log_session_command(ctx, "sudo id")
        ctx["prev_line"] = "sudo id"
        app.log_session_command(ctx, "FakePass123!")
        ctx["log_enabled"] = False
        app.log_session_command(ctx, "whoami")
        status, data, _ = req(
            "GET", "/api/sessionlog?session_id=sess-test-120",
            cookie=COOKIES["admin"])
        self.assertEqual(status, 200, data)
        commands = [i["command"] for i in data["items"]]
        self.assertIn("sudo id", commands)
        self.assertNotIn("whoami", commands)  # log disabled
        self.assertNotIn("FakePass123", json.dumps(data))
        self.assertTrue(any(i["masked"] for i in data["items"]))
        # Operator: 403, no data.
        status, _d, _ = req("GET", "/api/sessionlog",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 403)
        status, _d, _ = req("GET", "/api/sessionlog/export.csv",
                            cookie=COOKIES["operator1"], raw=True)
        self.assertEqual(status, 403)

    def test_anomalies_super_only_and_raise(self):
        status, _d, _ = req("GET", "/api/anomalies",
                            cookie=COOKIES["operator1"])
        self.assertEqual(status, 403)
        aid = app.raise_anomaly("first_time_host", "info", "operator1",
                                "192.0.2.1", "test alert 120",
                                dedupe="test-120-" + os.urandom(3).hex())
        self.assertTrue(aid)
        status, data, _ = req("GET", "/api/anomalies",
                            cookie=COOKIES["admin"])
        self.assertEqual(status, 200)
        self.assertTrue(any(a["id"] == aid for a in data["items"]))
        status, data, _ = req("PUT", f"/api/anomalies/{aid}",
                              {"status": "acknowledged"},
                              COOKIES["admin"])
        self.assertEqual(status, 200, data)
        # Operator status carries no anomaly count.
        status, data, _ = req("GET", "/api/status",
                            cookie=COOKIES["operator1"])
        self.assertIsNone(data["counts"]["anomalies_open"])

    def test_macro_validation_warnings_schedule(self):
        self.assertTrue(app.macro_warnings("rm -rf /tmp/x"))
        self.assertTrue(app.macro_warnings("echo password=hunter2"))
        self.assertEqual(app.macro_variables("echo {{host}} {{x}}"),
                         ["host", "x"])
        nxt = app.macro_next_run("interval", {"minutes": 5},
                                 after_epoch=1000000)
        self.assertEqual(nxt, 1000300)
        nxt = app.macro_next_run("daily", {"hour": 2, "minute": 0,
                                           "timezone": "Europe/London"})
        self.assertGreater(nxt, app.now_ts())
        conn = make_connection(name="macro-host-120")
        op = COOKIES["operator1"]
        # Destructive needs confirmation.
        status, data, _ = req("POST", "/api/macros", {
            "name": "danger-120", "command": "rm -rf /tmp/x",
            "connection_ids": [conn["id"]]}, op)
        self.assertEqual(status, 409, data)
        # Operator cannot schedule (no macros.schedule).
        status, data, _ = req("POST", "/api/macros", {
            "name": "sched-120", "command": "uptime",
            "connection_ids": [conn["id"]],
            "schedule_type": "interval", "enabled": True,
            "schedule": {"minutes": 5}}, op)
        self.assertEqual(status, 403, data)
        # Own macro create + list; other user cannot see it.
        status, data, _ = req("POST", "/api/macros", {
            "name": "mine-120", "command": "echo {{word}}",
            "connection_ids": [conn["id"]]}, op)
        self.assertEqual(status, 201, data)
        macro_id = data["macro"]["id"]
        status, data, _ = req("GET", "/api/macros",
                            cookie=COOKIES["readonly1"])
        self.assertEqual(status, 403)
        status, data, _ = req("DELETE", f"/api/macros/{macro_id}",
                              {"confirm": True}, COOKIES["admin1"])
        self.assertEqual(status, 404)  # not visible to admin1
        status, _d, _ = req("DELETE", f"/api/macros/{macro_id}",
                            {"confirm": True}, op)
        self.assertEqual(status, 200)

    def test_files_and_shadow_and_mp4_guards(self):
        op = COOKIES["operator1"]
        hidden = make_connection(name="hidden-120",
                                 visible_to_all=False)
        status, _d, _ = req(
            "GET", f"/api/files/list?connection_id={hidden['id']}",
            cookie=op)
        self.assertEqual(status, 404)
        rdp = make_connection(name="rdp-120", protocol="rdp")
        status, data, _ = req(
            "GET", f"/api/files/list?connection_id={rdp['id']}",
            cookie=op)
        self.assertEqual(status, 400)
        self.assertIn("SFTP", data["error"])
        # Shadow list: operator has no sessions.shadow by default.
        status, _d, _ = req("GET", "/api/sessions/live", cookie=op)
        self.assertEqual(status, 403)
        status, data, _ = req("GET", "/api/sessions/live",
                            cookie=COOKIES["admin"])
        self.assertEqual(status, 200, data)
        # MP4: operator 403 everywhere.
        for method, path in (("GET", "/api/recordings/mp4"),
                             ("POST", "/api/recordings/abc/mp4")):
            status, _d, _ = req(method, path, {}, op)
            self.assertEqual(status, 403, path)
        # SFTP path normalisation cannot escape upward.
        self.assertEqual(app.sftp_normalise_path("/a/b/../c"), "/a/c")
        self.assertEqual(app.sftp_normalise_path("../../etc"), "etc")

    def test_telnet_params(self):
        conn = {"protocol": "telnet", "hostname": "h", "port": 23,
                "username": "", "domain": "", "options_json": "{}"}
        eff = {"policy": dict(app.POLICY_DEFAULTS),
               "rdp_quality": "efficient"}
        params = app.build_connection_params(
            conn, eff, {"kind": "password", "username": "u",
                        "secret": "s"}, "sess1")
        self.assertEqual(params["username"], "u")
        self.assertEqual(params["password"], "s")
        self.assertIn("recording-path", params)

    def test_mp4_renderer(self):
        import shutil
        if not shutil.which("ffmpeg"):
            self.skipTest("ffmpeg not available")
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow not available")
        fixture = (Path(__file__).resolve().parent.parent /
                   "screenshots" / "live101" /
                   "downloaded-recording.guac")
        if not fixture.exists():
            self.skipTest("recording fixture missing")
        out = Path(tempfile.mkdtemp()) / "out.mp4"
        duration, frames = app.render_recording_mp4(
            fixture.read_bytes(), out, "efficient")
        self.assertGreater(frames, 0)
        self.assertTrue(out.exists() and out.stat().st_size > 1000)
        self.assertIn(b"ftyp", out.read_bytes()[:16])

    def test_frontend_markers_120(self):
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        for marker in ("Live sessions", "Session log",
                       "Anomaly alerts", "renderMacros", "filesModal",
                       "Export MP4", "Watched by", "telnet"):
            self.assertIn(marker, html)


class L_SplitFlicker122Tests(unittest.TestCase):
    """1.2.2: split/fullscreen flicker (Mo 2026-12-17 22:40)."""

    def test_frontend_stable_sizing_markers(self):
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        # Viewport must not scroll: scrollbar toggling changed
        # clientWidth and fed the ResizeObserver->sendSize loop.
        self.assertIn(".viewport{flex:1 1 auto;min-height:0;"
                      "overflow:hidden", html)
        self.assertNotIn(".viewport{flex:1 1 auto;min-height:0;"
                         "overflow:auto", html)
        # Winbar fixed height, never wraps (wrap changed pane height).
        self.assertIn("flex-wrap:nowrap;overflow:hidden;"
                      "white-space:nowrap", html)
        self.assertIn("height:37px", html)
        # Fullscreen winbar overlays; edge reveal is class-only.
        self.assertIn(".sesspane:fullscreen .winbar{position:absolute",
                      html)
        self.assertIn("fs-showbar", html)
        self.assertIn("e.clientY<56", html)
        self.assertIn("fullscreenchange", html)
        # Coalesced/hysteresis resize; identical sizes never resend;
        # remote display resize re-fits scale only, never sendSize.
        self.assertIn("function scheduleResize", html)
        self.assertIn("function scheduleAllResizes", html)
        self.assertIn("Math.abs(w-sess.lastW)<20", html)
        self.assertIn("display.onresize=()=>fitDisplay(sess)", html)
        self.assertIn("scheduleAllResizes(300)", html)
        # Clicking the split pane swaps partner, never one pane.
        self.assertIn("if(S.split&&S.splitSess===sess.key)"
                      "S.splitSess=S.activeSess;", html)
        self.assertIn("S.splitSess=S.activeSess;", html)
        # 1.1.3 input fixes intact.
        self.assertIn("pane.addEventListener('mousedown'", html)
        self.assertIn("keyQueue", html)


class M_Release122Tests(unittest.TestCase):
    """1.2.2: filter toolbar removed, Import/Export per user in
    Manage -> Data, session-log passwords asterisked (Mo 22:45)."""

    def test_toolbar_removed_data_in_manage(self):
        html = (Path(__file__).resolve().parent.parent /
                "index.html").read_text()
        for gone in ('id="filterbar"', "renderFilterBar", "Save view",
                     "toggle-list", "bulk-menu", "showList"):
            self.assertNotIn(gone, html, gone)
        self.assertIn("Import / Export", html)
        self.assertIn("renderData", html)
        self.assertIn("/api/connections/export.csv?scope=", html)
        self.assertIn('id="globalSearch"', html)  # header search stays

    def test_export_scoped_per_user(self):
        for cookie, name in ((COOKIES["operator1"], "export-mine-122"),
                             (COOKIES["admin"],
                              "export-admin-private-122")):
            status, data, _ = req("POST", "/api/connections", {
                "name": name, "protocol": "ssh",
                "hostname": "127.0.0.1"}, cookie)
            self.assertEqual(status, 201, data)
        shared = make_connection(COOKIES["admin"],
                                 name="export-shared-122",
                                 visible_to_all=True)
        status, data, _ = req(
            "GET", "/api/connections/export.csv?scope=visible",
            cookie=COOKIES["operator1"], raw=True)
        self.assertEqual(status, 200)
        text = data.decode()
        self.assertIn("export-mine-122", text)
        self.assertIn("export-shared-122", text)
        self.assertNotIn("export-admin-private-122", text)
        self.assertNotIn("password", text.splitlines()[0])
        status, data, _ = req(
            "GET", "/api/connections/export.csv?scope=mine",
            cookie=COOKIES["operator1"], raw=True)
        text = data.decode()
        self.assertIn("export-mine-122", text)
        self.assertNotIn("export-shared-122", text)
        status, _d, _ = req(
            "GET", "/api/connections/export.csv?scope=all",
            cookie=COOKIES["operator1"], raw=True)
        self.assertEqual(status, 403)
        status, data, _ = req(
            "GET", "/api/connections/export.csv?scope=all",
            cookie=COOKIES["admin"], raw=True)
        self.assertEqual(status, 200)
        self.assertIn("export-admin-private-122", data.decode())

    def test_password_masking_patterns(self):
        cases = [
            ("FakePass123!", "sudo id"),
            ("FakePass123!", "enable"),
            ("mysql --password=hunter2x", ""),
            ("export PWD=hunter2x", ""),
            ("curl https://user:hunter2x@host/x", ""),
            ("curl -u user:hunter2x http://h", ""),
            ("sshpass -p hunter2x ssh h", ""),
            ("mysql -phunter2x", ""),
            ("echo user:hunter2x | chpasswd", ""),
            ("net user bob hunter2x /add", ""),
            ("export AWS_SECRET_ACCESS_KEY="
             "AKIAIOSFODNN7EXAMPLE", ""),
            ("git clone https://oauth2:ghp_1234567890abcdefghij"
             "@github.com/x/y", ""),
        ]
        for line, prev in cases:
            stored, masked = app.mask_command_line(line, prev)
            self.assertTrue(masked, line)
            self.assertNotIn("hunter2x", stored, line)
            self.assertNotIn("FakePass123", stored, line)
            self.assertIn("********", stored, line)
        # Fixed mask: length never revealed; ports are not secrets.
        stored, _ = app.mask_command_line("ssh -p2222 host")
        self.assertEqual(stored, "ssh -p2222 host")
        stored, masked = app.mask_command_line("whoami")
        self.assertEqual((stored, masked), ("whoami", False))
        # Two-line prompt: passwd new + retype both asterisked.
        ctx = {"username": "operator1", "host": "h",
               "connection": "box", "protocol": "ssh",
               "session_id": "sess-test-122", "log_enabled": True,
               "prev_line": "", "mask_next": 0}
        for line in ("passwd", "NewPass123!", "NewPass123!"):
            app.log_session_command(ctx, line)
            ctx["prev_line"] = line
        status, data, _ = req(
            "GET", "/api/sessionlog?session_id=sess-test-122",
            cookie=COOKIES["admin"])
        self.assertEqual(status, 200, data)
        commands = [i["command"] for i in data["items"]]
        self.assertNotIn("NewPass123", json.dumps(data))
        self.assertEqual(commands.count("********"), 2, commands)
        # Retroactive re-mask of a legacy unmasked row.
        with app.connect() as c:
            c.execute(
                "INSERT INTO session_commands(session_id,username,"
                "connection_name,host,protocol,command,masked,ts,"
                "epoch) VALUES('legacy','op','box','h','ssh',"
                "'mysql --password=legacysecret',0,'',0)")
            changed = app.remask_session_commands(c)
            row = c.execute(
                "SELECT command FROM session_commands "
                "WHERE session_id='legacy'").fetchone()
            c.commit()
        self.assertGreaterEqual(changed, 1)
        self.assertNotIn("legacysecret", row[0])
        self.assertIn("********", row[0])


def _sig(echoed=True, pre_bytes=200, pre_ops=5, keys=6):
    """Simulated guacd output signals for one typed line."""
    return {"keys": keys,
            "echo_ops": 24 if echoed else 0,
            "echo_bytes": 2400 if echoed else 0,
            "pre_ops": pre_ops, "pre_bytes": pre_bytes,
            "pre_frames": 1, "post_ops": 0, "post_bytes": 0,
            "post_draw_ops": 0, "post_frames": 0,
            "entered_at": 0, "type_seconds": 0.5}


class N_SessionLogMask123Tests(unittest.TestCase):
    """1.2.3 security cases, re-expressed with 1.2.4 signals:
    passwords masked, commands visible."""

    def _run(self, session_id, lines, established=True,
             auth_mode="manual"):
        ctx = {"username": "operator1", "host": "h", "connection": "box",
               "protocol": "ssh", "session_id": session_id,
               "log_enabled": True, "prev_line": "",
               "phase": "shell" if established else "initial",
               "auth_answers": 0, "auth_cap": 4,
               "auth_mode": auth_mode}
        for item in lines:
            if isinstance(item, tuple):
                line, sig = item
            else:
                line, sig = item, _sig()
            app.handle_command_line(ctx, line, sig)
        with app.connect() as c:
            return [r[0] for r in c.execute(
                "SELECT command FROM session_commands "
                "WHERE session_id=? ORDER BY id", (session_id,))]

    def test_initial_login_password_masked(self):
        rows = self._run("sess-123-initial",
                         [("testuser", _sig()),
                          ("FakePass123!", _sig(echoed=False)),
                          ("whoami", _sig())], established=False)
        self.assertNotIn("FakePass123", json.dumps(rows))
        self.assertEqual(rows, ["********", "********", "whoami"])

    def test_ssh_hostkey_retry_and_2fa_masked(self):
        rows = self._run("sess-123-ssh",
                         [("ssh user@host", _sig()),
                          ("yes", _sig()),
                          ("WrongPass1", _sig(echoed=False)),
                          ("FakePass123!", _sig(echoed=False)),
                          ("123456", _sig()),
                          ("whoami", _sig())])
        self.assertEqual(rows[0], "ssh user@host")
        self.assertNotIn("FakePass123", json.dumps(rows))
        self.assertNotIn("WrongPass1", json.dumps(rows))
        self.assertEqual(rows[1:5], ["********"] * 4)
        self.assertEqual(rows[5], "whoami")

    def test_compound_and_sudo_ssh_masked(self):
        for sid, first in (("sess-123-compound", "cd /tmp; ssh user@host"),
                           ("sess-123-sudossh", "sudo ssh user@host"),
                           ("sess-123-port", "ssh -p 2222 user@host"),
                           ("sess-123-scp", "scp file user@host:/tmp/")):
            rows = self._run(sid, [(first, _sig()),
                                   ("FakePass123!", _sig(echoed=False))])
            self.assertNotIn("FakePass123", json.dumps(rows), first)
            self.assertEqual(rows[1], "********", first)

    def test_nested_ssh_extends_mask(self):
        rows = self._run("sess-123-nested",
                         [("ssh a@h1", _sig()),
                          ("FakePass123!", _sig(echoed=False)),
                          ("ssh b@h2", _sig()),
                          ("FakePass123!", _sig(echoed=False)),
                          ("whoami", _sig())])
        self.assertNotIn("FakePass123", json.dumps(rows))
        self.assertEqual(rows, ["ssh a@h1", "********", "ssh b@h2",
                                "********", "whoami"])

    def test_key_auth_first_command_visible(self):
        # 1.2.4: echoed command after key-auth ssh is visible —
        # no blanket mask window.
        rows = self._run("sess-123-keyauth",
                         [("ssh user@host", _sig()),
                          ("whoami", _sig())])
        self.assertEqual(rows, ["ssh user@host", "whoami"])

    def test_sudo_su_enable_telnet_masked(self):
        for sid, first in (("sess-123-sudo", "sudo id"),
                           ("sess-123-su", "su -"),
                           ("sess-123-enable", "enable"),
                           ("sess-123-telnet", "telnet host")):
            rows = self._run(sid, [(first, _sig()),
                                   ("FakePass123!", _sig(echoed=False)),
                                   ("echo hi", _sig())])
            self.assertEqual(rows[1], "********", first)
            self.assertEqual(rows[2], "echo hi", first)

    def test_retro_remask_auth_rows(self):
        with app.connect() as c:
            for i, cmd in enumerate(
                    ["ssh user@host", "yes", "LegacyPass9", "whoami"]):
                c.execute(
                    "INSERT INTO session_commands(session_id,username,"
                    "connection_name,host,protocol,command,masked,ts,"
                    "epoch) VALUES('legacy-123','op','box','h','ssh',"
                    "?,0,'',?)", (cmd, 2000 + i))
            app.remask_session_commands(c)
            c.commit()
            rows = [r[0] for r in c.execute(
                "SELECT command FROM session_commands "
                "WHERE session_id='legacy-123' ORDER BY id")]
        self.assertNotIn("LegacyPass9", json.dumps(rows))
        self.assertIn("********", rows)
        self.assertEqual(rows[-1], "whoami")  # command stays visible


class P_SessionLogMask124Tests(unittest.TestCase):
    """1.2.4 (Mo: 'even commands are now masked?!'): passwords
    masked AND commands visible, via echo + output-burst phases."""

    def _run(self, session_id, lines, established=False,
             auth_mode="manual"):
        return N_SessionLogMask123Tests._run(
            self, session_id, lines, established=established,
            auth_mode=auth_mode)

    def test_acceptance_sequence(self):
        # login (masked), whoami, ssh host, password (masked),
        # ls -la, sudo id, password (masked), echo hi.
        rows = self._run("sess-124-accept", [
            ("testuser", _sig()),
            ("FakePass123!", _sig(echoed=False)),
            ("whoami", _sig(pre_bytes=9000, pre_ops=60)),
            ("ssh testuser@target", _sig()),
            ("FakePass123!", _sig(echoed=False)),
            ("ls -la", _sig(pre_bytes=9000, pre_ops=60)),
            ("sudo id", _sig()),
            ("FakePass123!", _sig(echoed=False)),
            ("echo hi", _sig()),
        ])
        self.assertEqual(rows, [
            "********", "********", "whoami",
            "ssh testuser@target", "********", "ls -la",
            "sudo id", "********", "echo hi"])
        self.assertNotIn("FakePass123", json.dumps(rows))

    def test_auto_login_first_command_visible(self):
        # Vault/key auto-login: first typed line is a command.
        rows = self._run("sess-124-auto", [
            ("whoami", _sig(pre_bytes=12000, pre_ops=80)),
            ("ls -la", _sig())], auth_mode="auto")
        self.assertEqual(rows, ["whoami", "ls -la"])

    def test_initial_asterisk_echoed_password_masked(self):
        # guacd echoes the initial-login password as asterisks, so
        # echo alone cannot distinguish it — even a command-shaped
        # password must mask until username+password are consumed.
        rows = self._run("sess-124-asterisk", [
            ("testuser", _sig(pre_bytes=2606, pre_ops=50)),
            ("echo hi", _sig(pre_bytes=2077, pre_ops=18)),
            ("whoami", _sig(pre_bytes=5900, pre_ops=18))])
        self.assertEqual(rows, ["********", "********", "whoami"])

    def test_password_with_spaces_masked(self):
        rows = self._run("sess-124-spaces", [
            ("ssh user@host", _sig()),
            ("correct horse battery", _sig(echoed=False)),
            ("ls -la", _sig())], established=True)
        self.assertEqual(rows[1], "********")
        self.assertEqual(rows[2], "ls -la")
        self.assertNotIn("correct horse", json.dumps(rows))

    def test_sudo_cached_no_password(self):
        rows = self._run("sess-124-sudocache", [
            ("sudo id", _sig()), ("echo hi", _sig())],
            established=True)
        self.assertEqual(rows, ["sudo id", "echo hi"])

    def test_custom_command_shell_ready_visible(self):
        rows = self._run("sess-124-custom", [
            ("ssh user@host", _sig()),
            ("FakePass123!", _sig(echoed=False)),
            ("deploy", _sig(pre_bytes=15000, pre_ops=90))],
            established=True)
        self.assertEqual(rows[2], "deploy")

    def test_tracker_echo_signals(self):
        ctx = {"username": "op", "host": "h", "connection": "box",
               "protocol": "ssh", "session_id": "sess-124-trk",
               "log_enabled": True, "phase": "shell"}
        trk = app.CommandTracker(ctx)
        # Echoed command: draw output while typing.
        for ch in "whoami":
            trk.feed_key(ord(ch), True)
            for _ in range(4):
                trk.feed_output("img", 300)
        line, sig = trk.feed_key(65293, True)
        self.assertEqual(line, "whoami")
        self.assertTrue(app._echoed(sig))
        # Password: no draw output while typing.
        for ch in "FakePass123!":
            trk.feed_key(ord(ch), True)
            trk.feed_output("cursor", 12)
            trk.feed_output("sync", 20)
        line, sig = trk.feed_key(65293, True)
        self.assertFalse(app._echoed(sig))


class O_Inspect123Tests(unittest.TestCase):
    """1.2.3: Inspect expands a collapsed inspector (Mo 2026-12-18)."""

    def test_inspect_expands_inspector_markers(self):
        html = (app.APP_DIR / "index.html").read_text()
        self.assertIn("function expandInspector()", html)
        self.assertIn("function inspectConnection(id)", html)
        self.assertIn("inspectConnection(id);break;", html)
        self.assertIn("inspectConnection(s.connectionId)", html)
        self.assertIn("inspectConnection(c.id)", html)
        # Explicit inspect clears the persisted collapsed state.
        self.assertIn("lsSet('mosgate-inspector',false)", html)
