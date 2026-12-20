use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_notification::NotificationExt;

#[derive(Clone, Serialize, Deserialize, Default)]
struct Config {
    server_url: Option<String>,
    trusted_cert_sha256: Option<String>,
}

#[derive(Serialize)]
struct TestResult {
    ok: bool,
    version: Option<String>,
    tls_warning: bool,
    cert_sha256: Option<String>,
    error: Option<String>,
}

static WINDOW_SEQ: AtomicUsize = AtomicUsize::new(1);

fn config_path(app: &AppHandle) -> std::path::PathBuf {
    let dir = app.path().app_config_dir().expect("config dir");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("config.json")
}
fn load_config(app: &AppHandle) -> Config {
    std::fs::read_to_string(config_path(app))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}
fn store_config(app: &AppHandle, cfg: &Config) -> Result<(), String> {
    std::fs::write(
        config_path(app),
        serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

pub fn normalize_url(raw: &str) -> Result<url::Url, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Enter a server address".into());
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let u = url::Url::parse(&with_scheme).map_err(|e| format!("Invalid address: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("Only http:// or https:// addresses are supported".into());
    }
    if u.host_str().is_none() {
        return Err("Address has no host".into());
    }
    Ok(u)
}

fn http_get_healthz(stream: &mut (impl Read + Write), host_header: &str) -> Result<String, String> {
    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: MosGate-Desktop\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| e.to_string())?;
    let body = buf
        .split("\r\n\r\n")
        .nth(1)
        .ok_or("Empty response from server")?;
    if !buf.starts_with("HTTP/1.1 200") && !buf.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "Server replied: {}",
            buf.lines().next().unwrap_or("unknown")
        ));
    }
    Ok(body.to_string())
}

fn version_from(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            if v.get("status").and_then(|s| s.as_str()) == Some("ok") {
                v.get("version")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
}

// --- TLS with certificate capture (for explicit trust/pin) ---
#[derive(Debug)]
struct CaptureVerifier {
    strict: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    cert: Arc<Mutex<Option<Vec<u8>>>>,
}
impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.cert.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        match &self.strict {
            Some(v) => v.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            None => Ok(rustls::client::danger::ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_healthz(
    host: &str,
    port: u16,
    strict: bool,
) -> Result<(String, Option<String>), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = Arc::new(Mutex::new(None));
    let verifier = CaptureVerifier {
        strict: if strict {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Some(
                rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
                    .build()
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        },
        cert: cert.clone(),
    };
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((host, port)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut stream = rustls::StreamOwned::new(conn, sock);
    // Force handshake so certificate errors surface here.
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| e.to_string())?;
    let body = http_get_healthz(&mut stream, &format!("{host}:{port}"))?;
    let fp = cert.lock().unwrap().as_ref().map(|der| {
        let mut h = Sha256::new();
        h.update(der);
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    });
    Ok((body, fp))
}

fn test_server(raw: &str) -> TestResult {
    let fail = |e: String| TestResult {
        ok: false,
        version: None,
        tls_warning: false,
        cert_sha256: None,
        error: Some(e),
    };
    let u = match normalize_url(raw) {
        Ok(u) => u,
        Err(e) => return fail(e),
    };
    let host = u.host_str().unwrap().to_string();
    let port = u.port_or_known_default().unwrap_or(80);
    if u.scheme() == "https" {
        match tls_healthz(&host, port, true) {
            Ok((body, fp)) => TestResult {
                ok: version_from(&body).is_some(),
                version: version_from(&body),
                tls_warning: false,
                cert_sha256: fp,
                error: None,
            },
            Err(_) => match tls_healthz(&host, port, false) {
                Ok((body, fp)) => TestResult {
                    ok: version_from(&body).is_some(),
                    version: version_from(&body),
                    tls_warning: true,
                    cert_sha256: fp,
                    error: None,
                },
                Err(e) => fail(e),
            },
        }
    } else {
        let sock = TcpStream::connect((host.as_str(), port));
        match sock {
            Ok(mut s) => {
                s.set_read_timeout(Some(Duration::from_secs(8))).ok();
                match http_get_healthz(&mut s, &format!("{host}:{port}")) {
                    Ok(body) => TestResult {
                        ok: version_from(&body).is_some(),
                        version: version_from(&body),
                        tls_warning: false,
                        cert_sha256: None,
                        error: if version_from(&body).is_some() {
                            None
                        } else {
                            Some("That server did not identify as MosGate (/healthz)".into())
                        },
                    },
                    Err(e) => fail(e),
                }
            }
            Err(e) => fail(e.to_string()),
        }
    }
}

#[tauri::command]
fn get_config(app: AppHandle) -> Config {
    load_config(&app)
}
#[tauri::command]
fn test_connection(url: String) -> TestResult {
    test_server(&url)
}
#[tauri::command]
fn save_and_open(
    app: AppHandle,
    window: tauri::WebviewWindow,
    url: String,
    trusted_cert_sha256: Option<String>,
) -> Result<(), String> {
    let u = normalize_url(&url)?;
    store_config(
        &app,
        &Config {
            server_url: Some(u.to_string().trim_end_matches('/').to_string()),
            trusted_cert_sha256,
        },
    )?;
    window.navigate(u).map_err(|e| e.to_string())
}

fn open_window(app: &AppHandle) {
    let cfg = load_config(app);
    let label = format!("popout-{}", WINDOW_SEQ.fetch_add(1, Ordering::SeqCst));
    let url = match cfg.server_url.as_deref().and_then(|s| normalize_url(s).ok()) {
        Some(u) => WebviewUrl::External(u),
        None => WebviewUrl::App("index.html".into()),
    };
    let _ = WebviewWindowBuilder::new(app, label, url)
        .title("MosGate")
        .inner_size(1280.0, 860.0)
        .build();
}

fn build_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let new_win = MenuItem::with_id(app, "new_window", "New Window", true, Some("CmdOrCtrl+N"))?;
    let popout = MenuItem::with_id(app, "popout", "Pop Out Session Window", true, Some("CmdOrCtrl+Shift+O"))?;
    let change = MenuItem::with_id(app, "change_server", "Change Server…", true, None::<&str>)?;
    let autostart = MenuItem::with_id(app, "autostart", "Start at Login (toggle)", true, None::<&str>)?;
    let reload = MenuItem::with_id(app, "reload", "Reload", true, Some("CmdOrCtrl+R"))?;
    let fullscreen = MenuItem::with_id(app, "fullscreen", "Toggle Full Screen", true, Some("F11"))?;
    let zoom_in = MenuItem::with_id(app, "zoom_in", "Zoom In", true, Some("CmdOrCtrl+="))?;
    let zoom_out = MenuItem::with_id(app, "zoom_out", "Zoom Out", true, Some("CmdOrCtrl+-"))?;
    let zoom_reset = MenuItem::with_id(app, "zoom_reset", "Actual Size", true, Some("CmdOrCtrl+0"))?;
    let about = MenuItem::with_id(app, "about", "About MosGate Desktop", true, None::<&str>)?;
    let file = Submenu::with_items(
        app,
        "File",
        true,
        &[
            &new_win,
            &change,
            &autostart,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::quit(app, None)?,
        ],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let view = Submenu::with_items(
        app,
        "View",
        true,
        &[&reload, &fullscreen, &zoom_in, &zoom_out, &zoom_reset],
    )?;
    let session = Submenu::with_items(app, "Session", true, &[&popout])?;
    let help = Submenu::with_items(app, "Help", true, &[&about])?;
    Menu::with_items(app, &[&file, &edit, &view, &session, &help])
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            get_config,
            test_connection,
            save_and_open
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            app.set_menu(build_menu(&handle)?)?;
            // Tray
            let show = MenuItem::with_id(app, "tray_show", "Show / Hide MosGate", true, None::<&str>)?;
            let change = MenuItem::with_id(app, "change_server", "Change Server…", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "tray_quit", "Quit", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&show, &change, &quit])?;
            let icon = app.default_window_icon().cloned();
            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&tray_menu)
                .tooltip("MosGate — not connected")
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            if w.is_visible().unwrap_or(false) {
                                let _ = w.hide();
                            } else {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    }
                });
            if let Some(icon) = icon {
                tray = tray.icon(icon);
            }
            tray.build(app)?;
            // Server health poll -> tray tooltip + notification on state change.
            let poll_handle = handle.clone();
            std::thread::spawn(move || {
                let mut last: Option<bool> = None;
                loop {
                    let cfg = load_config(&poll_handle);
                    if let Some(url) = cfg.server_url.clone() {
                        let r = test_server(&url);
                        if let Some(tray) = poll_handle.tray_by_id("main-tray") {
                            let _ = tray.set_tooltip(Some(if r.ok {
                                format!("MosGate — connected ({})", r.version.unwrap_or_default())
                            } else {
                                "MosGate — server unreachable".to_string()
                            }));
                        }
                        if last.is_some() && last != Some(r.ok) {
                            let _ = poll_handle
                                .notification()
                                .builder()
                                .title("MosGate")
                                .body(if r.ok {
                                    "Server is reachable again."
                                } else {
                                    "MosGate server is unreachable."
                                })
                                .show();
                        }
                        last = Some(r.ok);
                    }
                    std::thread::sleep(Duration::from_secs(60));
                }
            });
            Ok(())
        })
        .on_menu_event(|app, event| {
            let main = app.get_webview_window("main");
            match event.id().as_ref() {
                "new_window" | "popout" => open_window(app),
                "change_server" => {
                    if let Some(w) = main {
                        let _ = w.show();
                        let _ = w.navigate("tauri://localhost/index.html".parse().unwrap());
                    }
                }
                "tray_show" => {
                    if let Some(w) = main {
                        if w.is_visible().unwrap_or(false) {
                            let _ = w.hide();
                        } else {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                }
                "tray_quit" => app.exit(0),
                "reload" => {
                    if let Some(w) = main {
                        let _ = w.eval("location.reload()");
                    }
                }
                "fullscreen" => {
                    if let Some(w) = main {
                        let fs = w.is_fullscreen().unwrap_or(false);
                        let _ = w.set_fullscreen(!fs);
                    }
                }
                "zoom_in" => {
                    if let Some(w) = main {
                        let _ = w.eval("document.body.style.zoom=((parseFloat(document.body.style.zoom)||1)+0.1)");
                    }
                }
                "zoom_out" => {
                    if let Some(w) = main {
                        let _ = w.eval("document.body.style.zoom=Math.max(0.5,(parseFloat(document.body.style.zoom)||1)-0.1)");
                    }
                }
                "zoom_reset" => {
                    if let Some(w) = main {
                        let _ = w.eval("document.body.style.zoom=1");
                    }
                }
                "autostart" => {
                    use tauri_plugin_autostart::ManagerExt;
                    let mgr = app.autolaunch();
                    if mgr.is_enabled().unwrap_or(false) {
                        let _ = mgr.disable();
                    } else {
                        let _ = mgr.enable();
                    }
                }
                "about" => {
                    let _ = app
                        .notification()
                        .builder()
                        .title("MosGate Desktop 1.3.0")
                        .body("Native Linux client. Server: recordings, RBAC, vault and audit stay server-side. Updates: GitHub releases (github.com/moislamm/MosGate).")
                        .show();
                }
                _ => {}
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running MosGate desktop");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize_adds_scheme_and_strips_slash() {
        assert_eq!(
            normalize_url("example.local:8081/").unwrap().as_str(),
            "http://example.local:8081/"
        );
        assert_eq!(
            normalize_url(" https://example.local:8444 ").unwrap().scheme(),
            "https"
        );
    }
    #[test]
    fn normalize_rejects_bad() {
        assert!(normalize_url("").is_err());
        assert!(normalize_url("ftp://example.local").is_err());
        assert!(normalize_url("http://").is_err());
    }
    #[test]
    fn version_parsing() {
        assert_eq!(
            version_from(r#"{"status":"ok","version":"1.3.0"}"#).as_deref(),
            Some("1.3.0")
        );
        assert_eq!(version_from(r#"{"status":"no"}"#), None);
    }
}
