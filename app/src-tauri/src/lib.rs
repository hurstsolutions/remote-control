//! Tauri side of RemoteControl. The contract with the web UI is `app/src/ipc.ts`.

mod discover;
mod flow;
mod logging;
mod private_fs;
mod secrets;
mod store;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rc_types::{
    session_channels, CursorShape, ErrorKind, IdentityMismatch, SessionError, SessionEvent, SessionHandle,
    SessionInput, SessionIo, MAX_CLIPBOARD_BYTES,
};
use serde::{Deserialize, Serialize};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{Manager as _, State};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::flow::{FrameFlow, Wait};
use crate::store::{Connection, Protocol, Store};

/// Stop adding frames to one window message beyond this many bytes.
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// After a session is told to close, how long the pump keeps draining its events for the final
/// `Closed` before dropping the session itself. Longer than the RDP log-off grace (3 s).
const CLOSE_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

struct AppState {
    store: Mutex<Store>,
    sessions: Mutex<HashMap<String, LiveSession>>,
    subnets: Mutex<discover::SubnetStore>,
    scan: Mutex<Option<discover::RunningScan>>,
    log_path: PathBuf,
}

struct LiveSession {
    input: mpsc::UnboundedSender<SessionInput>,
    /// The connection's clipboard setting when the session started.
    share_clipboard: bool,
    /// Keeps "local clipboard not sent" from filling the log.
    clipboard_log: LogLimiter,
    /// Frame bytes in flight to the window; shared with the session's pump.
    flow: Arc<FrameFlow>,
}

/// Logs the first of a repeated message, then at most once per [`LogLimiter::INTERVAL`] with the
/// number skipped in between.
#[derive(Debug, Default)]
struct LogLimiter {
    last: Option<std::time::Instant>,
    skipped: u64,
}

impl LogLimiter {
    const INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

    /// `Some(skipped since the last logged one)` when this occurrence should be logged.
    fn check(&mut self, now: std::time::Instant) -> Option<u64> {
        match self.last {
            Some(last) if now.saturating_duration_since(last) < Self::INTERVAL => {
                self.skipped += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.skipped))
            }
        }
    }
}

/// Error shape the UI expects: `{ kind, detail }`, plus `identity` for kind `identity_changed`.
#[derive(Debug, Clone, Serialize)]
struct UiError {
    kind: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<IdentityMismatch>,
}

impl UiError {
    fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            identity: None,
        }
    }

    fn other(detail: impl Into<String>) -> Self {
        Self::new("other", detail)
    }
}

fn kind_name(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Unreachable => "unreachable",
        ErrorKind::TunnelUnavailable => "tunnel_unavailable",
        ErrorKind::AuthFailed => "auth_failed",
        ErrorKind::Unsupported => "unsupported",
        ErrorKind::Security => "security",
        ErrorKind::IdentityChanged => "identity_changed",
        ErrorKind::Protocol => "protocol",
        ErrorKind::Disconnected => "disconnected",
        ErrorKind::NotTailscale => "not_tailscale",
        ErrorKind::Other => "other",
    }
}

/// UI-only kind: a direct Mac connection refused because the Mac did not offer Apple's verified
/// (SRP) sign-in (`rc_vnc::is_srp_not_offered`). Someone may be interfering, or it is an older Mac.
const NO_VERIFIED_SIGN_IN: &str = "no_verified_sign_in";

impl From<&SessionError> for UiError {
    fn from(error: &SessionError) -> Self {
        Self {
            kind: if rc_vnc::is_srp_not_offered(error) { NO_VERIFIED_SIGN_IN } else { kind_name(error.kind) },
            detail: error.detail.clone(),
            identity: error.identity.clone(),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ── Connections ──────────────────────────────────────────────────────────────

#[tauri::command]
fn list_connections(state: State<'_, AppState>) -> Result<Vec<Connection>, UiError> {
    let store = lock(&state.store);
    // A file that could not be read is reported rather than shown as "no connections".
    match store.unreadable_message() {
        Some(message) => Err(UiError::other(message)),
        None => Ok(store.list()),
    }
}

/// What `save_connection` hands back.
#[derive(Debug, Serialize)]
struct SavedConnection {
    connection: Connection,
    /// The saved password was removed because the address or the account changed.
    password_cleared: bool,
}

/// How saving `incoming` over `existing` (the stored connection with the same id, if any) treats
/// what belongs to the old target.
#[derive(Debug, PartialEq, Eq)]
struct SaveDecision {
    pinned_identity: Option<String>,
    /// What the backend learned about this machine's own sign-in: kept while the connection points
    /// at the same service (protocol, host, port), whether or not it goes through the SSH tunnel.
    srp_seen: bool,
    /// The "allow older Mac sign-in" opt-in, as saved: it was given for one machine, so pointing the
    /// connection at another turns it off until the user opts in again.
    allow_older_mac_sign_in: bool,
    /// Delete any keychain entry under this id before saving.
    clear_password: bool,
}

fn decide_save(existing: Option<&Connection>, incoming: &Connection) -> SaveDecision {
    match existing {
        // The pin belongs to a machine, the password to an account on it: neither follows the
        // connection somewhere else. The pin is never taken from the caller.
        Some(existing) => {
            let same_target = existing.same_target(incoming);
            // Switching the tunnel on or off reaches the same Mac: forgetting that it did SRP
            // would re-open the older, unverified sign-in for it.
            let same_service = existing.same_service(incoming);
            SaveDecision {
                pinned_identity: if same_target { existing.pinned_identity.clone() } else { None },
                srp_seen: same_service && existing.srp_seen,
                allow_older_mac_sign_in: same_service && incoming.allow_older_mac_sign_in,
                clear_password: !same_target || !existing.same_account(incoming),
            }
        }
        // A new id, or one we do not know: start clean, and make sure no stale password from an
        // earlier connection with that id is picked up.
        None => SaveDecision {
            pinned_identity: None,
            srp_seen: false,
            // An id we don't know (deleted while its editor was open): the opt-in was given for
            // whatever it pointed at then, so it starts off.
            allow_older_mac_sign_in: incoming.id.is_empty() && incoming.allow_older_mac_sign_in,
            clear_password: !incoming.id.is_empty(),
        },
    }
}

/// Remove the saved password before the connection is pointed elsewhere, and make sure it is
/// really gone: only "no entry" afterwards counts, a keychain error does not. Returns whether a
/// password was removed.
fn clear_saved_password(
    delete: impl FnOnce() -> Result<bool, String>,
    still_there: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, UiError> {
    let refuse = |why: String| {
        UiError::other(format!(
            "The address or username changed, but the saved password could not be removed from the keychain ({why}). \
             Remove it with \"Forget saved password\" and try again."
        ))
    };
    let deleted = delete().map_err(refuse)?;
    match still_there() {
        Ok(false) => Ok(deleted),
        Ok(true) => Err(refuse("it is still there".into())),
        Err(e) => Err(refuse(e)),
    }
}

/// A connection name from the UI: no control characters, nothing invisible or text-reordering
/// (bidi overrides, zero-width characters).
fn clean_name(text: &str) -> String {
    text.chars().filter(|c| !rc_discover::is_unsafe_char(*c)).collect::<String>().trim().to_owned()
}

/// Longest host accepted: a DNS name is at most 253 bytes.
const MAX_HOST_BYTES: usize = 253;

/// Tidy and check a connection from the UI. The host is kept as typed apart from surrounding space: an IP
/// address, a local name or a DNS name such as a Tailscale MagicDNS name all work.
fn normalize_connection(connection: &mut Connection) -> Result<(), UiError> {
    connection.name = clean_name(&connection.name);
    connection.host = connection.host.trim().to_owned();
    connection.username = connection.username.trim().to_owned();
    connection.domain = connection.domain.trim().to_owned();
    if connection.host.is_empty() {
        return Err(UiError::other("A host name or IP address is required."));
    }
    if connection.host.len() > MAX_HOST_BYTES {
        return Err(UiError::other("The host name is too long."));
    }
    if connection.host.chars().any(|c| c.is_whitespace() || c == '/' || rc_discover::is_unsafe_char(c)) {
        return Err(UiError::other(
            "The host can't contain spaces, slashes or hidden characters. Enter just a host name or IP address.",
        ));
    }
    if connection.port == 0 {
        return Err(UiError::other("The port must be between 1 and 65535."));
    }
    if connection.ssh_tunnel && connection.ssh_port == 0 {
        return Err(UiError::other("The SSH port must be between 1 and 65535."));
    }
    if connection.name.is_empty() {
        connection.name = connection.host.clone();
    }
    Ok(())
}

// Keychain and file syncs: off the main thread.
#[tauri::command(async)]
fn save_connection(state: State<'_, AppState>, mut connection: Connection) -> Result<SavedConnection, UiError> {
    normalize_connection(&mut connection)?;
    let mut store = lock(&state.store);
    // Refuse before touching the keychain: nothing is saved, so nothing may be removed.
    if let Some(message) = store.unreadable_message() {
        return Err(UiError::other(message));
    }
    let existing = store.get(&connection.id).filter(|_| !connection.id.is_empty());
    let decision = decide_save(existing.as_ref(), &connection);
    if connection.id.is_empty() {
        connection.id = uuid::Uuid::new_v4().to_string();
    }
    connection.pinned_identity = decision.pinned_identity;
    connection.srp_seen = decision.srp_seen;
    connection.allow_older_mac_sign_in = decision.allow_older_mac_sign_in;
    // Delete before saving, and refuse to save the new target while the old password is still
    // there. (`connect` also refuses a password bound to another target.)
    let deleted = decision.clear_password
        && clear_saved_password(|| secrets::delete(&connection.id), || secrets::exists(&connection.id))?;
    let password_cleared = deleted && existing.is_some();
    if password_cleared {
        info!(id = %connection.id, "saved password removed: the connection now points at another address or account");
    }
    store.upsert(connection.clone()).map_err(UiError::other)?;
    Ok(SavedConnection {
        connection,
        password_cleared,
    })
}

// Keychain and file syncs: off the main thread.
#[tauri::command(async)]
fn delete_connection(state: State<'_, AppState>, id: String) -> Result<(), UiError> {
    if let Some(message) = lock(&state.store).unreadable_message() {
        return Err(UiError::other(message));
    }
    // A password left behind is harmless: it is bound to this connection's target, and a new
    // connection never reuses the id without clearing it first.
    if let Err(error) = secrets::delete(&id) {
        warn!(%id, %error, "saved password not removed with its connection");
    }
    lock(&state.store).remove(&id).map_err(UiError::other)
}

// Keychain and file syncs: off the main thread.
#[tauri::command(async)]
fn has_saved_password(id: String) -> Result<bool, UiError> {
    secrets::exists(&id).map_err(UiError::other)
}

// Keychain and file syncs: off the main thread.
#[tauri::command(async)]
fn forget_password(id: String) -> Result<(), UiError> {
    secrets::delete(&id).map(|_| ()).map_err(UiError::other)
}

// ── Sessions ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ConnectArgs {
    id: String,
    #[serde(default, deserialize_with = "secret_string")]
    password: Option<Zeroizing<String>>,
    save_password: bool,
    width: u16,
    height: u16,
    scale_factor: u32,
    trust_new_identity: bool,
    /// With `trust_new_identity`: the fingerprint the user reviewed (required). Only that
    /// identity is accepted.
    #[serde(default)]
    new_identity: Option<String>,
}

/// A password from the UI, held so it is wiped when dropped.
fn secret_string<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(|p| p.map(Zeroizing::new))
}

/// The pin to check this connect against: the reviewed new identity when trusting one (which
/// must be given: there is no "accept whatever is presented"), else the saved pin.
fn pin_for_connect(args: &ConnectArgs, saved: Option<&str>) -> Result<Option<String>, UiError> {
    if !args.trust_new_identity {
        return Ok(saved.map(str::to_owned));
    }
    match args.new_identity.as_deref() {
        Some(f) if f.len() == 64 && f.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(Some(f.to_ascii_lowercase())),
        _ => Err(UiError::other("Trusting a new identity needs the fingerprint that was reviewed.")),
    }
}

impl std::fmt::Debug for ConnectArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectArgs")
            .field("id", &self.id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("save_password", &self.save_password)
            .field("size", &(self.width, self.height))
            .field("scale_factor", &self.scale_factor)
            .field("trust_new_identity", &self.trust_new_identity)
            .field("new_identity", &self.new_identity)
            .finish()
    }
}

/// The password to sign in with. Trusting a new identity always needs a typed password: the saved
/// one is never sent to a machine whose identity has just changed.
fn choose_password(
    typed: Option<Zeroizing<String>>,
    trust_new_identity: bool,
    saved: impl FnOnce() -> Result<Option<Zeroizing<String>>, UiError>,
) -> Result<Zeroizing<String>, UiError> {
    if let Some(password) = typed.filter(|p| !p.is_empty()) {
        return Ok(password);
    }
    if trust_new_identity {
        return Err(UiError::new(
            "password_required",
            "Enter the password to connect to a computer with a new identity. The saved password is not used.",
        ));
    }
    saved()?.ok_or_else(|| UiError::new("password_required", "No password is saved for this connection."))
}

/// The saved password for `connection`, only if it was saved for this very machine and account.
/// Anything else asks for the password: a keychain error, or a password bound to another target
/// (removed on the spot).
fn saved_password(connection: &Connection) -> Result<Option<Zeroizing<String>>, UiError> {
    match secrets::get(&connection.id, &secrets::Binding::of(connection)) {
        Ok(secrets::Saved::Found(password)) => Ok(Some(password)),
        Ok(secrets::Saved::Missing) => Ok(None),
        Ok(secrets::Saved::Unrecognized) => Err(UiError::new(
            "password_required",
            "The saved password is in a form this version of the app doesn't recognize, so it was not used. Enter the password.",
        )),
        Ok(secrets::Saved::WrongTarget) => {
            warn!(id = %connection.id, "saved password belongs to another address or account; removing it");
            if let Err(error) = secrets::delete(&connection.id) {
                warn!(%error, "cannot remove the mismatched saved password");
            }
            Err(UiError::new(
                "password_required",
                "The saved password was for a different address or account, so it was removed and not sent. Enter the password.",
            ))
        }
        Err(error) => {
            warn!(%error, "cannot read the saved password");
            Err(UiError::new(
                "password_required",
                format!("The saved password could not be read from the keychain ({error}). Enter the password."),
            ))
        }
    }
}

// Keychain and file syncs: off the main thread.
#[tauri::command(async)]
fn connect(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    mut args: ConnectArgs,
    events: Channel<InvokeResponseBody>,
) -> Result<String, UiError> {
    let connection = lock(&state.store)
        .get(&args.id)
        .ok_or_else(|| UiError::other("This connection no longer exists."))?;

    let pinned = pin_for_connect(&args, connection.pinned_identity.as_deref())?;
    let typed_password = args.password.take().filter(|p| !p.is_empty());
    // Only a password the user just typed needs saving, and only once it has worked.
    let password_to_save = typed_password.as_ref().filter(|_| args.save_password).cloned();
    let password = choose_password(typed_password, args.trust_new_identity, || saved_password(&connection))?;

    let session_id = uuid::Uuid::new_v4().to_string();
    info!(
        session = %session_id,
        name = %connection.name,
        protocol = ?connection.protocol,
        host = %connection.host,
        port = connection.port,
        tunnel = connection.ssh_tunnel,
        pinned = pinned.is_some(),
        trust_new_identity = args.trust_new_identity,
        clipboard = connection.share_clipboard,
        "connect requested"
    );

    let (io, handle) = session_channels();
    let flow = Arc::new(FrameFlow::default());
    lock(&state.sessions).insert(
        session_id.clone(),
        LiveSession {
            input: handle.input.clone(),
            share_clipboard: connection.share_clipboard,
            clipboard_log: LogLimiter::default(),
            flow: flow.clone(),
        },
    );

    match connection.protocol {
        Protocol::Rdp => {
            let config = rc_rdp::RdpConfig {
                host: connection.host.clone(),
                port: connection.port,
                resolved: None,
                username: connection.username.clone(),
                password,
                domain: Some(connection.domain.clone()).filter(|d| !d.is_empty()),
                width: args.width.clamp(640, 8192),
                height: args.height.clamp(480, 8192),
                scale_factor: args.scale_factor.clamp(100, 500),
                pinned_cert_sha256: pinned,
                nla: connection.nla,
                clipboard: connection.share_clipboard,
            };
            tauri::async_runtime::spawn(run_rdp(config, io));
        }
        Protocol::Vnc => {
            tauri::async_runtime::spawn(run_vnc(connection.clone(), password, pinned, io));
        }
    }

    let pump = Pump {
        app,
        session_id: session_id.clone(),
        share_clipboard: connection.share_clipboard,
        trust_new_identity: args.trust_new_identity,
        target: connection,
        seen_identity: None,
        srp_verified: false,
        password_to_save,
        channel: events,
        clipboard_log: LogLimiter::default(),
        flow,
        behind_log: LogLimiter::default(),
        close_error: None,
        close_deadline: None,
    };
    tauri::async_runtime::spawn(pump.run(handle));

    Ok(session_id)
}

/// RDP on its own thread, to the checked addresses when the host is reached through Tailscale.
async fn run_rdp(mut config: rc_rdp::RdpConfig, io: SessionIo) {
    let events = io.events.clone();
    match tailscale_route(&config.host, config.port).await {
        Ok(route) => config.resolved = route,
        Err(error) => {
            warn!(kind = ?error.kind, detail = %error.detail, "connection stopped before it started");
            let _ = events.send(SessionEvent::Closed { error: Some(error) }).await;
            return;
        }
    }
    if let Err(e) = rc_rdp::spawn(config, io) {
        error!(error = %e, "cannot start the RDP session thread");
        let error = SessionError::new(ErrorKind::Other, format!("cannot start the session thread: {e}"));
        let _ = events.send(SessionEvent::Closed { error: Some(error) }).await;
    }
}

/// VNC-level encryption for a Mac connection. Direct connections must be encrypted by Apple
/// Screen Sharing or not happen at all. Inside the SSH tunnel VNC adds nothing: SSH already
/// encrypts and authenticates the session, and Apple's encryption on top would only risk
/// incompatibilities.
///
/// Direct connections also require Apple's verified (SRP) sign-in, unless `allow_unverified` lets
/// a Mac without it sign in the older way (encrypted, Mac not verified).
fn vnc_options(ssh_tunnel: bool, srp: bool, allow_unverified: bool) -> rc_vnc::VncOptions {
    let encryption = if ssh_tunnel {
        rc_vnc::EncryptionPolicy::Off
    } else {
        rc_vnc::EncryptionPolicy::Required
    };
    rc_vnc::VncOptions::default()
        .with_encryption(encryption)
        .with_srp(srp)
        .with_allow_unverified_sign_in(allow_unverified)
}

/// Whether a direct Mac connection may fall back to Apple's older, unverified sign-in. Only when
/// the user allowed it for this connection and this Mac has never signed in with SRP: a Mac that
/// did SRP before and suddenly does not is treated as someone interfering. The `RC_VNC_SRP=off`
/// troubleshooting knob asks for the older sign-in outright.
fn allow_unverified_sign_in(connection: &Connection, srp: bool) -> bool {
    !srp || (connection.allow_older_mac_sign_in && !connection.srp_seen)
}

/// Troubleshooting knob: `RC_VNC_SRP=off` (or `0`, `false`, `no`) makes direct Mac connections
/// sign in with Apple's older method (encrypted, but the Mac is not verified) instead of SRP.
const SRP_ENV: &str = "RC_VNC_SRP";

fn srp_enabled(value: Option<&str>) -> bool {
    !value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no"))
}

/// The tunnel's layer of protection. The host key was checked against the pin (a mismatch ends
/// the session before this), so the Mac is verified exactly when there was a pin.
fn tunnel_security(pinned: Option<&str>) -> SessionEvent {
    SessionEvent::security(true, pinned.is_some(), "SSH tunnel")
}

/// VNC, through an SSH tunnel to the Mac unless the connection opts out.
async fn run_vnc(connection: Connection, password: Zeroizing<String>, pinned: Option<String>, io: SessionIo) {
    // The tunnel needs its own copy only when there is a tunnel.
    let tunnel_password = connection.ssh_tunnel.then(|| password.clone());
    let config = rc_vnc::VncConfig {
        username: Some(connection.username.clone()).filter(|u| !u.is_empty()),
        password: Some(password),
        shared: true,
        view_only: false,
    };
    let srp = srp_enabled(std::env::var(SRP_ENV).ok().as_deref());
    if !srp {
        warn!("{SRP_ENV} turns SRP off: a direct connection will be encrypted, but the Mac will not be verified");
    }
    let allow_unverified = allow_unverified_sign_in(&connection, srp);
    let options = vnc_options(connection.ssh_tunnel, srp, allow_unverified);
    let port = if connection.ssh_tunnel { connection.ssh_port } else { connection.port };
    let route = match tailscale_route(&connection.host, port).await {
        Ok(route) => route,
        Err(error) => {
            warn!(kind = ?error.kind, detail = %error.detail, "connection stopped before it started");
            let _ = io.events.send(SessionEvent::Closed { error: Some(error) }).await;
            return;
        }
    };
    if !connection.ssh_tunnel {
        if connection.allow_older_mac_sign_in && connection.srp_seen {
            info!("older Mac sign-in is allowed for this connection, but ignored: this Mac has signed in with SRP before");
        }
        info!(
            encryption = ?options.encryption,
            srp,
            allow_unverified,
            "VNC without an SSH tunnel: Apple Screen Sharing encryption is required"
        );
        rc_vnc::connect_to_and_run_with_options(&connection.host, connection.port, route.as_deref(), config, options, io)
            .await;
        return;
    }

    let _ = io
        .events
        .send(SessionEvent::Status(format!(
            "Opening a secure tunnel to {}",
            connection.host
        )))
        .await;
    let tunnel = rc_tunnel::open(rc_tunnel::TunnelConfig {
        ssh_host: connection.host.clone(),
        ssh_port: connection.ssh_port,
        resolved: route,
        username: connection.username.clone(),
        password: tunnel_password.unwrap_or_default(),
        target_host: "127.0.0.1".to_owned(),
        target_port: connection.port,
        pinned_host_key_sha256: pinned.clone(),
    })
    .await;
    match tunnel {
        Ok(tunnel) => {
            let _ = io
                .events
                .send(SessionEvent::ServerIdentity {
                    sha256: tunnel.host_key_sha256.clone(),
                })
                .await;
            let _ = io.events.send(tunnel_security(pinned.as_deref())).await;
            let guard = tunnel.guard;
            rc_vnc::run_with_options(tunnel.stream, config, options, io).await;
            guard.close().await;
        }
        Err(error) => {
            warn!(kind = ?error.kind, detail = %error.detail, "SSH tunnel failed");
            let _ = io.events.send(SessionEvent::Closed { error: Some(error) }).await;
        }
    }
}

// ── Tailscale routing ────────────────────────────────────────────────────────
//
// A MagicDNS name or Tailscale address is only reached through Tailscale. If Tailscale is not
// running, "studio-mac.example.ts.net" could resolve through ordinary DNS to some other machine
// (and 100.64.0.0/10 is also carrier-grade NAT space), which would then get the sign-in attempt.
// So such a host is resolved once, every address must be a Tailscale address, and the session
// connects to exactly those addresses: no second lookup. TLS (SNI, the CredSSP name), messages and
// the saved pins still use the host as typed.
//
// The address range alone isn't enough: with Tailscale off, 100.x goes out the default gateway
// (hotel Wi-Fi, an ISP's carrier-grade NAT), and a rogue LAN DNS server can answer a MagicDNS
// name with a 100.x address. So the local Tailscale client must be running and connected, and
// every address must belong to a device it lists in my tailnet (not this computer itself).

/// The host as an IP address, if it is one (IPv6 with or without brackets).
fn host_ip(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    host.parse().ok()
}

/// Whether `host` must be reached through Tailscale: a name in `*.ts.net` or the tailnet's
/// MagicDNS domain (`suffix`), or an address in 100.64.0.0/10 or fd7a:115c:a1e0::/48.
fn is_tailscale_host(host: &str, suffix: Option<&str>) -> bool {
    match host_ip(host) {
        Some(ip) => rc_discover::tailscale::is_tailscale_ip(ip),
        None => rc_discover::tailscale::in_magic_dns_domain(host.trim(), suffix),
    }
}

/// Whether the local Tailscale client must be asked to decide: a Tailscale address, or a dotted
/// name (it may be a MagicDNS name). Other hosts (plain addresses, single-label names) never cost
/// a run of the Tailscale client.
fn needs_tailscale_status(host: &str) -> bool {
    let host = host.trim();
    match host_ip(host) {
        Some(ip) => rc_discover::tailscale::is_tailscale_ip(ip),
        None => host.contains('.'),
    }
}

/// The Tailscale addresses the local client lists for one device.
fn device_addresses(device: &rc_discover::tailscale::Device) -> Vec<IpAddr> {
    [device.ipv4.as_deref(), device.ipv6.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|a| a.trim().parse().ok())
        .filter(|ip| rc_discover::tailscale::is_tailscale_ip(*ip))
        .collect()
}

/// The devices the local client lists in my tailnet, this computer excluded.
fn tailnet_peers(
    status: &rc_discover::tailscale::TailscaleStatus,
) -> impl Iterator<Item = &rc_discover::tailscale::Device> {
    status.devices.iter().filter(|d| !d.is_self)
}

/// The addresses of the devices the local client lists in my tailnet, this computer excluded.
fn tailnet_peer_addresses(status: &rc_discover::tailscale::TailscaleStatus) -> Vec<IpAddr> {
    tailnet_peers(status).flat_map(device_addresses).collect()
}

/// A MagicDNS name compared without case or a trailing dot.
fn dns_key(name: &str) -> String {
    let name = name.trim();
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Where to connect for `host`: `None` for a host not reached through Tailscale (it is resolved as
/// usual), else the addresses it resolved to, every one the address of a device in my tailnet.
/// `status` is the local Tailscale client's view; `resolve` looks a name up (the system resolver;
/// tests inject one). Tailscale not connected, or an address that isn't one of my tailnet's
/// devices, stops the connection with [`ErrorKind::NotTailscale`].
async fn check_tailscale_route<R, F>(
    host: &str,
    port: u16,
    status: &rc_discover::tailscale::TailscaleStatus,
    resolve: R,
) -> Result<Option<Vec<SocketAddr>>, SessionError>
where
    R: FnOnce(String, u16) -> F,
    F: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    if !is_tailscale_host(host, status.magic_dns_suffix.as_deref()) {
        return Ok(None);
    }
    let host = host.trim();
    if !status.available {
        return Err(SessionError::new(
            ErrorKind::NotTailscale,
            format!(
                "{host} is reached through Tailscale, but Tailscale isn't running and connected on this computer. \
                 The connection was stopped so it can't reach a different machine."
            ),
        ));
    }
    let peers = tailnet_peer_addresses(status);
    let not_a_peer = |ip: IpAddr| {
        SessionError::new(
            ErrorKind::NotTailscale,
            format!(
                "{ip} isn't a device in your tailnet as Tailscale on this computer sees it. The connection was stopped \
                 so it can't reach a different machine."
            ),
        )
    };
    if let Some(ip) = host_ip(host) {
        // A Tailscale address needs no lookup, but it must be one of my devices.
        if !peers.contains(&ip) {
            return Err(not_a_peer(ip));
        }
        return Ok(Some(vec![SocketAddr::new(ip, port)]));
    }
    // A device the local client lists under this MagicDNS name: connect to its own addresses, with
    // no DNS at all. The system resolver may not be using MagicDNS, and another DNS server could
    // answer with a different device's address.
    let key = dns_key(host);
    let named: Vec<_> =
        tailnet_peers(status).filter(|d| d.dns_name.as_deref().is_some_and(|n| dns_key(n) == key)).collect();
    match named.as_slice() {
        [device] => {
            let addrs: Vec<SocketAddr> = device_addresses(device).into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
            if addrs.is_empty() {
                return Err(SessionError::new(
                    ErrorKind::NotTailscale,
                    format!("Tailscale on this computer lists {host}, but with no Tailscale address to connect to."),
                ));
            }
            info!(host, addresses = ?addrs, "Tailscale host found in my tailnet; using its addresses");
            return Ok(Some(addrs));
        }
        [] => {}
        _ => {
            return Err(SessionError::new(
                ErrorKind::NotTailscale,
                format!("Tailscale on this computer lists more than one device named {host}, so the connection was stopped."),
            ));
        }
    }
    let addrs = resolve(host.to_owned(), port)
        .await
        .map_err(|e| SessionError::new(ErrorKind::Unreachable, format!("cannot resolve {host}: {e}")))?;
    if addrs.is_empty() {
        return Err(SessionError::new(ErrorKind::Unreachable, format!("{host} did not resolve to any address")));
    }
    if let Some(outside) = addrs.iter().find(|a| !rc_discover::tailscale::is_tailscale_ip(a.ip())) {
        return Err(SessionError::new(
            ErrorKind::NotTailscale,
            format!(
                "{host} resolved to {}, which isn't a Tailscale address. Is Tailscale running and connected on this \
                 computer? The connection was stopped so it can't reach a different machine.",
                outside.ip()
            ),
        ));
    }
    if let Some(stranger) = addrs.iter().find(|a| !peers.contains(&a.ip())) {
        return Err(not_a_peer(stranger.ip()));
    }
    // Every address must belong to one and the same device.
    let one_device = tailnet_peers(status).any(|d| {
        let own = device_addresses(d);
        addrs.iter().all(|a| own.contains(&a.ip()))
    });
    if !one_device {
        return Err(SessionError::new(
            ErrorKind::NotTailscale,
            format!(
                "{host} resolved to addresses of different devices in your tailnet. The connection was stopped so it \
                 can't reach a different machine."
            ),
        ));
    }
    info!(host, addresses = ?addrs, "Tailscale host resolved to my tailnet's addresses");
    Ok(Some(addrs))
}

/// [`check_tailscale_route`] with the system resolver and the local Tailscale client's status,
/// read only when the host may be a Tailscale host.
async fn tailscale_route(host: &str, port: u16) -> Result<Option<Vec<SocketAddr>>, SessionError> {
    if !needs_tailscale_status(host) {
        return Ok(None);
    }
    let status = rc_discover::tailscale::status().await;
    check_tailscale_route(host, port, &status, |name, port| async move {
        tokio::net::lookup_host((name.as_str(), port)).await.map(Iterator::collect)
    })
    .await
}

/// Forwards one session's events to its window channel.
struct Pump {
    app: tauri::AppHandle,
    session_id: String,
    /// The connection as it was when the session started. Nothing learned in this session (the
    /// server identity, the password) is saved if the stored connection has since been pointed
    /// somewhere else.
    target: Connection,
    share_clipboard: bool,
    trust_new_identity: bool,
    /// The identity the server proved, kept until the sign-in succeeds.
    seen_identity: Option<String>,
    /// The Mac signed in with SRP (verified) in this session; remembered once the sign-in succeeds.
    srp_verified: bool,
    password_to_save: Option<Zeroizing<String>>,
    channel: Channel<InvokeResponseBody>,
    /// Keeps "remote clipboard ignored" from filling the log.
    clipboard_log: LogLimiter,
    /// Frame bytes sent to the window and not yet painted; see [`flow`].
    flow: Arc<FrameFlow>,
    /// Keeps "the window is behind" from filling the log.
    behind_log: LogLimiter,
    /// Why the app itself closed the session, reported in place of a clean close.
    close_error: Option<SessionError>,
    /// Set once closing: when to stop waiting for the backend's `Closed`.
    close_deadline: Option<tokio::time::Instant>,
}

/// The pin to store once the sign-in succeeded, if any. `current` is the stored connection now.
fn pin_after_sign_in(
    current: Option<&Connection>,
    target: &Connection,
    seen: Option<&str>,
    trust_new_identity: bool,
) -> Option<String> {
    let current = current?;
    let seen = seen?;
    if !current.same_target(target) {
        // Edited while signing in: this identity belongs to the old address.
        return None;
    }
    match current.pinned_identity.as_deref() {
        None => Some(seen.to_owned()),
        Some(pinned) if pinned.eq_ignore_ascii_case(seen) => None,
        // Only an explicit "trust new identity" replaces a pin.
        Some(_) if trust_new_identity => Some(seen.to_owned()),
        Some(_) => None,
    }
}

/// Whether to remember that this Mac does SRP: it just did, and the connection still points at it.
fn srp_seen_after_sign_in(current: Option<&Connection>, target: &Connection, srp_verified: bool) -> bool {
    srp_verified && current.is_some_and(|c| c.same_service(target) && !c.srp_seen)
}

/// A session that is trusting a new identity checks it against the identity the user just
/// accepted, not one saved from an earlier connection: never report that as verified.
fn security_for_session(event: SessionEvent, trust_new_identity: bool) -> SessionEvent {
    match event {
        SessionEvent::Security { encrypted, server_verified: true, method } if trust_new_identity => {
            SessionEvent::Security { encrypted, server_verified: false, method }
        }
        other => other,
    }
}

/// Whether a password typed for `target` may be saved under the stored connection `current`.
fn may_save_password(current: Option<&Connection>, target: &Connection) -> bool {
    current.is_some_and(|c| c.same_target(target) && c.same_account(target))
}

impl Pump {
    async fn run(mut self, mut handle: SessionHandle) {
        let mut pending: Option<SessionEvent> = None;
        loop {
            let event = match pending.take() {
                Some(event) => event,
                None => self.next_event(&mut handle).await,
            };

            let sent = match event {
                SessionEvent::Frame { .. } if self.flow.is_closing() => {
                    // Closing: the window no longer wants frames. Keep draining so a backend
                    // blocked on a full event channel gets to its Close.
                    true
                }
                SessionEvent::Frame { x, y, w, h, rgba } => {
                    // Pack every frame that is already waiting into one message: a burst of small
                    // rectangles costs one trip to the window instead of dozens.
                    let mut batch = Vec::with_capacity(8 + rgba.len());
                    push_frame(&mut batch, x, y, w, h, &rgba);
                    while batch.len() < MAX_BATCH_BYTES {
                        match handle.events.try_recv() {
                            Ok(SessionEvent::Frame { x, y, w, h, rgba }) => push_frame(&mut batch, x, y, w, h, &rgba),
                            Ok(other) => {
                                pending = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let bytes = batch.len() as u64;
                    let sent = self.channel.send(InvokeResponseBody::Raw(batch)).is_ok();
                    if sent {
                        self.flow.sent(bytes);
                    }
                    sent
                }
                SessionEvent::Closed { error } => {
                    let error = error.or_else(|| self.close_error.take());
                    info!(session = %self.session_id, error = ?error, "session closed");
                    let error = error.as_ref().map(UiError::from);
                    let _ = self.send_json(serde_json::json!({ "type": "closed", "error": error }));
                    break;
                }
                SessionEvent::Clipboard(text) if !self.share_clipboard => {
                    if let Some(skipped) = self.clipboard_log.check(std::time::Instant::now()) {
                        debug!(bytes = text.len(), skipped, "clipboard sharing is off; remote clipboard ignored");
                    }
                    true
                }
                SessionEvent::Clipboard(text) if text.len() > MAX_CLIPBOARD_BYTES => {
                    if let Some(skipped) = self.clipboard_log.check(std::time::Instant::now()) {
                        warn!(bytes = text.len(), limit = MAX_CLIPBOARD_BYTES, skipped, "remote clipboard text too large; ignored");
                    }
                    true
                }
                other => {
                    let other = security_for_session(other, self.trust_new_identity);
                    let notice = self.side_effects(&other);
                    let forwarded = match to_json(other) {
                        Some(json) => self.send_json(json),
                        None => true,
                    };
                    match notice {
                        Some(text) => forwarded && self.send_json(serde_json::json!({ "type": "notice", "text": text })),
                        None => forwarded,
                    }
                }
            };

            if !sent {
                // The window or tab went away: end the remote session too.
                info!(session = %self.session_id, "window channel closed; ending session");
                let _ = handle.input.send(SessionInput::Close);
                break;
            }
        }
        let state = self.app.state::<AppState>();
        lock(&state.sessions).remove(&self.session_id);
    }

    /// The next event from the session. Waits first while the window is too far behind. Once
    /// closing, drains for at most [`CLOSE_DRAIN`] and then ends the session itself.
    async fn next_event(&mut self, handle: &mut SessionHandle) -> SessionEvent {
        if !self.flow.is_closing() {
            self.wait_for_window().await;
        }
        let received = if self.flow.is_closing() {
            let deadline = *self.close_deadline.get_or_insert_with(|| tokio::time::Instant::now() + CLOSE_DRAIN);
            match tokio::time::timeout_at(deadline, handle.events.recv()).await {
                Ok(received) => received,
                Err(_) => {
                    warn!(
                        session = %self.session_id,
                        seconds = CLOSE_DRAIN.as_secs(),
                        "the session did not end in time after closing; dropping it"
                    );
                    return SessionEvent::Closed { error: self.close_error.take() };
                }
            }
        } else {
            handle.events.recv().await
        };
        received.unwrap_or_else(|| SessionEvent::Closed {
            error: Some(SessionError::new(ErrorKind::Other, "the session ended unexpectedly")),
        })
    }

    /// While the window has too many unpainted frame bytes, take nothing more from the session:
    /// its bounded event channel fills and the backend stops reading from the server, for as long
    /// as it takes (a minimized window may draw nothing for minutes).
    async fn wait_for_window(&mut self) {
        if !self.flow.must_wait() {
            return;
        }
        let started = std::time::Instant::now();
        let logged = match self.behind_log.check(started) {
            Some(skipped) => {
                info!(
                    session = %self.session_id,
                    unpainted_mb = self.flow.outstanding() / (1024 * 1024),
                    skipped,
                    "the window is behind drawing the remote screen; pausing frames until it catches up"
                );
                true
            }
            None => false,
        };
        // A minimized or hidden window may stop drawing for a long time: stay paused (memory is
        // bounded by the high-water mark plus the session's event channel) rather than end the
        // session. Disconnect still works through `closing`.
        let mut warned = false;
        loop {
            match self.flow.wait_until_caught_up(flow::ACK_TIMEOUT).await {
                Wait::Ready => {
                    if logged || warned {
                        info!(
                            session = %self.session_id,
                            waited_ms = started.elapsed().as_millis() as u64,
                            "the window caught up; resuming frames"
                        );
                    }
                    return;
                }
                Wait::Closing => return,
                Wait::Stalled => {
                    if !warned {
                        warned = true;
                        info!(
                            session = %self.session_id,
                            seconds = flow::ACK_TIMEOUT.as_secs(),
                            unpainted_mb = self.flow.outstanding() / (1024 * 1024),
                            "the window has not drawn anything for a while (minimized?); frames stay paused"
                        );
                    }
                }
            }
        }
    }

    fn send_json(&self, value: serde_json::Value) -> bool {
        self.channel.send(InvokeResponseBody::Json(value.to_string())).is_ok()
    }

    /// Things the app itself does on an event, besides forwarding it. Returns a notice for the
    /// user, if there is something they should know.
    fn side_effects(&mut self, event: &SessionEvent) -> Option<String> {
        match event {
            SessionEvent::ServerIdentity { sha256 } => {
                // Remembered only once the sign-in works: a machine that cannot sign us in must
                // not become the trusted one.
                self.seen_identity = Some(sha256.clone());
                None
            }
            SessionEvent::Security { .. } => {
                if rc_vnc::VncSecurity::from_event(event) == Some(rc_vnc::VncSecurity::EncryptedVerified) {
                    self.srp_verified = true;
                }
                None
            }
            SessionEvent::Connected { .. } => self.signed_in(),
            _ => None,
        }
    }

    fn signed_in(&mut self) -> Option<String> {
        let state = self.app.state::<AppState>();
        let id = self.target.id.clone();
        let save_password = {
            let mut store = lock(&state.store);
            let current = store.get(&id);
            let pin = pin_after_sign_in(
                current.as_ref(),
                &self.target,
                self.seen_identity.as_deref(),
                self.trust_new_identity,
            );
            if let Some(pin) = pin {
                info!(session = %self.session_id, fingerprint = %pin, "server identity saved");
                if let Err(e) = store.set_pin(&id, Some(pin)) {
                    error!(error = %e, "cannot save the server identity");
                }
            } else if self.seen_identity.is_some() && !current.as_ref().is_some_and(|c| c.same_target(&self.target)) {
                warn!(session = %self.session_id, "connection was changed while signing in; server identity not saved");
            }
            if srp_seen_after_sign_in(current.as_ref(), &self.target, self.srp_verified) {
                info!(session = %self.session_id, "this Mac signs in with SRP; the older sign-in is no longer allowed for it");
                if let Err(e) = store.set_srp_seen(&id) {
                    error!(error = %e, "cannot save that the Mac signs in with SRP");
                }
            }
            may_save_password(current.as_ref(), &self.target)
        };
        let password = self.password_to_save.take()?;
        if !save_password {
            warn!(session = %self.session_id, "connection was changed while signing in; password not saved");
            return None;
        }
        match secrets::set(&id, &password, &secrets::Binding::of(&self.target)) {
            Ok(()) => None,
            Err(e) => {
                warn!(error = %e, "password not saved");
                Some(format!(
                    "Signed in, but the password could not be saved in the keychain, so you will be asked for it next time. ({e})"
                ))
            }
        }
    }
}

fn push_frame(batch: &mut Vec<u8>, x: u16, y: u16, w: u16, h: u16, rgba: &[u8]) {
    batch.extend_from_slice(&x.to_le_bytes());
    batch.extend_from_slice(&y.to_le_bytes());
    batch.extend_from_slice(&w.to_le_bytes());
    batch.extend_from_slice(&h.to_le_bytes());
    batch.extend_from_slice(rgba);
}

fn to_json(event: SessionEvent) -> Option<serde_json::Value> {
    use serde_json::json;
    Some(match event {
        SessionEvent::Status(text) => json!({ "type": "status", "text": text }),
        SessionEvent::ServerIdentity { sha256 } => json!({ "type": "identity", "sha256": sha256 }),
        SessionEvent::Security { encrypted, server_verified, method } => json!({
            "type": "security", "encrypted": encrypted, "server_verified": server_verified, "method": method,
        }),
        SessionEvent::Connected { width, height, name } => {
            json!({ "type": "connected", "width": width, "height": height, "name": name })
        }
        SessionEvent::Resized { width, height } => json!({ "type": "resized", "width": width, "height": height }),
        SessionEvent::Cursor(CursorShape::Default) => json!({ "type": "cursor", "kind": "default" }),
        SessionEvent::Cursor(CursorShape::Hidden) => json!({ "type": "cursor", "kind": "hidden" }),
        SessionEvent::Cursor(CursorShape::Bitmap {
            width,
            height,
            hot_x,
            hot_y,
            rgba,
        }) => json!({
            "type": "cursor", "kind": "bitmap", "width": width, "height": height,
            "hot_x": hot_x, "hot_y": hot_y,
            "rgba_base64": base64::engine::general_purpose::STANDARD.encode(rgba),
        }),
        SessionEvent::Clipboard(text) => json!({ "type": "clipboard", "text": text }),
        SessionEvent::Bell => json!({ "type": "bell" }),
        SessionEvent::Frame { .. } | SessionEvent::Closed { .. } => return None,
    })
}

#[tauri::command]
fn send_input(state: State<'_, AppState>, session_id: String, input: SessionInput) {
    let mut sessions = lock(&state.sessions);
    let Some(session) = sessions.get_mut(&session_id) else {
        return;
    };
    if let SessionInput::Clipboard { text } = &input {
        if !session.share_clipboard {
            if let Some(skipped) = session.clipboard_log.check(std::time::Instant::now()) {
                debug!(bytes = text.len(), skipped, "clipboard sharing is off; local clipboard not sent");
            }
            return;
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            if let Some(skipped) = session.clipboard_log.check(std::time::Instant::now()) {
                warn!(bytes = text.len(), limit = MAX_CLIPBOARD_BYTES, skipped, "local clipboard text too large; not sent");
            }
            return;
        }
    }
    let _ = session.input.send(input);
}

#[tauri::command]
fn disconnect(state: State<'_, AppState>, session_id: String) {
    if let Some(session) = lock(&state.sessions).get(&session_id) {
        // Stops the pump forwarding (or waiting to forward) frames, so a backend blocked on its
        // full event channel is drained and reaches the Close.
        session.flow.close();
        let _ = session.input.send(SessionInput::Close);
    }
}

/// The window painted `bytes` of binary frame messages from this session. Unknown sessions
/// (already ended) are ignored.
#[tauri::command]
fn frames_painted(state: State<'_, AppState>, session_id: String, bytes: u64) {
    let flow = lock(&state.sessions).get(&session_id).map(|session| session.flow.clone());
    if let Some(flow) = flow {
        flow.painted(bytes);
    }
}

// ── Find computers ───────────────────────────────────────────────────────────

#[tauri::command]
fn list_subnets(state: State<'_, AppState>) -> Vec<discover::Subnet> {
    lock(&state.subnets).list()
}

#[tauri::command]
fn save_subnets(state: State<'_, AppState>, subnets: Vec<discover::Subnet>) -> Result<Vec<discover::Subnet>, UiError> {
    lock(&state.subnets).replace(subnets).map_err(UiError::other)
}

#[derive(Debug, Deserialize)]
struct ScanArgs {
    /// Ids of saved subnets. Raw ranges are never taken from the UI.
    subnet_ids: Vec<String>,
}

/// Start scanning the chosen saved subnets. Resolves with a scan id; progress, found machines and
/// a final "finished" event arrive on the channel.
#[tauri::command]
fn start_scan(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    args: ScanArgs,
    events: Channel<InvokeResponseBody>,
) -> Result<String, UiError> {
    if args.subnet_ids.len() > discover::MAX_SUBNETS {
        return Err(UiError::other("Too many subnets chosen."));
    }
    let saved = lock(&state.subnets).list();
    let plan = discover::scan_plan(&saved, &args.subnet_ids).map_err(UiError::other)?;
    let targets = rc_discover::targets(&plan).map_err(UiError::other)?;
    let subnets: Vec<String> = plan.iter().map(ToString::to_string).collect();
    let addresses = targets.len();
    let id = begin_scan(app, &state, events, |cancel, tx| rc_discover::scan(targets, rc_discover::ScanOptions::default(), cancel, tx))?;
    info!(scan = %id, ?subnets, addresses, "scan requested");
    Ok(id)
}

/// The private networks this computer is on (RFC 1918 only; large ones narrowed to a /24), read
/// from its network interfaces each time. Nothing is scanned or stored.
#[tauri::command]
async fn local_networks() -> Result<Vec<discover::LocalNetwork>, UiError> {
    read_local_networks().await
}

async fn read_local_networks() -> Result<Vec<discover::LocalNetwork>, UiError> {
    tauri::async_runtime::spawn_blocking(discover::local_networks)
        .await
        .map_err(|e| UiError::other(e.to_string()))?
        .map_err(UiError::other)
}

#[derive(Debug, Deserialize)]
struct LocalScanArgs {
    /// The `cidr` of networks `local_networks` offered. Only a key: each must match a network
    /// offered when the scan starts (read again here), and the plan is built from that.
    cidrs: Vec<String>,
}

/// Scan the chosen networks of this computer like saved subnets: same limits, events and
/// one-scan-at-a-time rule; `cancel_scan` stops it. This computer's own addresses are skipped.
#[tauri::command]
async fn start_local_scan(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    args: LocalScanArgs,
    events: Channel<InvokeResponseBody>,
) -> Result<String, UiError> {
    if args.cidrs.len() > discover::MAX_LOCAL_NETWORKS {
        return Err(UiError::other("Too many networks chosen."));
    }
    let offered = read_local_networks().await?;
    let (plan, own) = discover::local_scan_plan(&offered, &args.cidrs).map_err(UiError::other)?;
    let mut targets = rc_discover::targets(&plan).map_err(UiError::other)?;
    targets.retain(|ip| !own.contains(ip));
    let subnets: Vec<String> = plan.iter().map(ToString::to_string).collect();
    let addresses = targets.len();
    let id = begin_scan(app, &state, events, |cancel, tx| rc_discover::scan(targets, rc_discover::ScanOptions::default(), cancel, tx))?;
    info!(scan = %id, ?subnets, addresses, "local network scan requested");
    Ok(id)
}

/// Check the online devices of the tailnet (not this computer) like a subnet scan: same ports,
/// probes and limits, same events, and the same one-scan-at-a-time rule; `cancel_scan` stops it.
#[tauri::command]
async fn start_tailscale_scan(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    events: Channel<InvokeResponseBody>,
) -> Result<String, UiError> {
    use rc_discover::tailscale::{self, Reason};
    let status = tailscale::status().await;
    if !status.available {
        let detail = status.detail.unwrap_or_else(|| {
            match status.reason {
                Some(Reason::NotInstalled) => "Tailscale is not installed on this computer.",
                Some(Reason::NotRunning) => "Tailscale is not running on this computer.",
                Some(Reason::LoggedOut) => "Tailscale is not signed in on this computer.",
                _ => "Tailscale is not available.",
            }
            .to_owned()
        });
        return Err(UiError::other(detail));
    }
    let hosts = rc_discover::host_targets(tailscale::scan_targets(&status)).map_err(UiError::other)?;
    let devices = hosts.len();
    let id = begin_scan(app, &state, events, |cancel, tx| {
        rc_discover::scan_hosts(hosts, rc_discover::ScanOptions::default(), cancel, tx)
    })?;
    info!(scan = %id, devices, "tailscale scan requested");
    Ok(id)
}

/// Start a scan unless one is running, and pass its events to the channel. `scan` gets the cancel
/// token and the event sender.
fn begin_scan<F>(
    app: tauri::AppHandle,
    state: &AppState,
    events: Channel<InvokeResponseBody>,
    scan: impl FnOnce(rc_discover::CancelToken, mpsc::Sender<rc_discover::ScanEvent>) -> F,
) -> Result<String, UiError>
where
    F: std::future::Future<Output = rc_discover::ScanSummary> + Send + 'static,
{
    let mut running = lock(&state.scan);
    if running.is_some() {
        return Err(UiError::other("A scan is already running. Cancel it or wait for it to finish."));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let cancel = rc_discover::CancelToken::default();
    *running = Some(discover::RunningScan { id: id.clone(), cancel: cancel.clone() });
    drop(running);

    let (tx, rx) = mpsc::channel(256);
    let task = tauri::async_runtime::spawn(scan(cancel.clone(), tx));
    let scan_id = id.clone();
    tauri::async_runtime::spawn(async move {
        let send = |event: &rc_discover::ScanEvent| match serde_json::to_string(event) {
            Ok(json) => events.send(InvokeResponseBody::Json(json)).is_ok(),
            Err(e) => {
                error!(error = %e, "cannot encode a scan event");
                true
            }
        };
        forward_scan(task, rx, send, &cancel).await;
        let state = app.state::<AppState>();
        let mut running = lock(&state.scan);
        if running.as_ref().is_some_and(|s| s.id == scan_id) {
            *running = None;
        }
    });
    Ok(id)
}

/// Pass a scan's events to `send` until the scan task ends, however it ends. A scan that panics
/// may leave a sender alive (its progress reporter), so the end of the task is what counts, not the
/// channel closing; the UI then still gets a final "finished" (as cancelled) and the caller clears
/// the one-scan-at-a-time guard. `send` returning false (the window went away) cancels the scan.
async fn forward_scan<T, E: std::fmt::Display>(
    task: impl std::future::Future<Output = Result<T, E>>,
    mut rx: mpsc::Receiver<rc_discover::ScanEvent>,
    send: impl FnMut(&rc_discover::ScanEvent) -> bool,
    cancel: &rc_discover::CancelToken,
) {
    use rc_discover::ScanEvent;
    struct Forwarder<'a, S> {
        send: S,
        cancel: &'a rc_discover::CancelToken,
        finished: bool,
        progress: (usize, usize, usize),
    }
    impl<S: FnMut(&ScanEvent) -> bool> Forwarder<'_, S> {
        fn forward(&mut self, event: ScanEvent) {
            match &event {
                ScanEvent::Progress { done, total, found } => self.progress = (*done, *total, *found),
                ScanEvent::Finished { .. } => self.finished = true,
                ScanEvent::Host { .. } => {}
            }
            if !(self.send)(&event) {
                // The window went away: no one is watching, so stop.
                self.cancel.cancel();
            }
        }
    }
    let mut forwarder = Forwarder { send, cancel, finished: false, progress: (0, 0, 0) };
    tokio::pin!(task);
    let outcome = loop {
        tokio::select! {
            biased;
            event = rx.recv() => match event {
                Some(event) => forwarder.forward(event),
                // Every sender is gone: the task is ending.
                None => break (&mut task).await,
            },
            outcome = &mut task => break outcome,
        }
    };
    // What the scan sent before it ended, then close the channel (that stops a leftover reporter).
    while let Ok(event) = rx.try_recv() {
        forwarder.forward(event);
    }
    drop(rx);
    if let Err(error) = outcome {
        error!(%error, "the scan stopped unexpectedly");
    }
    if !forwarder.finished {
        warn!("the scan ended without finishing; telling the window it stopped");
        let (done, total, found) = forwarder.progress;
        forwarder.forward(ScanEvent::Finished { cancelled: true, too_many: false, done, total, found });
    }
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>, scan_id: String) {
    if let Some(scan) = lock(&state.scan).as_ref().filter(|s| s.id == scan_id) {
        info!(scan = %scan_id, "scan cancelled");
        scan.cancel.cancel();
    }
}

// ── Tailscale ────────────────────────────────────────────────────────────────

/// The tailnet as the Tailscale client signed in on this computer sees it. Nothing is stored.
#[tauri::command]
async fn tailscale_status() -> rc_discover::tailscale::TailscaleStatus {
    rc_discover::tailscale::status().await
}

// ── Diagnostics ──────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct AppInfo {
    version: String,
    os: &'static str,
    arch: &'static str,
    log_path: String,
}

#[tauri::command]
fn app_info(app: tauri::AppHandle, state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        version: app.package_info().version.to_string(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        log_path: state.log_path.display().to_string(),
    }
}

#[tauri::command]
fn log_text(state: State<'_, AppState>) -> String {
    logging::tail(&state.log_path)
}

#[tauri::command]
fn reveal_log(state: State<'_, AppState>) -> Result<(), UiError> {
    // A plain function of the opener crate: it needs no plugin registered (the web UI does not use
    // the opener plugin's commands).
    tauri_plugin_opener::reveal_item_in_dir(&state.log_path).map_err(|e| UiError::other(e.to_string()))
}

/// Log panics (with a backtrace) before the default handling, so a crash report has them.
fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        error!(panic = %info, backtrace = %std::backtrace::Backtrace::force_capture(), "panic");
        previous(info);
    }));
}

pub fn run() {
    install_panic_hook();
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            let log_dir = app.path().app_log_dir()?;
            let log_path = logging::init(&log_dir);
            info!(
                version = %app.package_info().version,
                os = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                "RemoteControl starting"
            );
            let config_dir = app.path().app_config_dir()?;
            app.manage(AppState {
                store: Mutex::new(Store::load(config_dir.join("connections.json"))),
                sessions: Mutex::new(HashMap::new()),
                subnets: Mutex::new(discover::SubnetStore::load(config_dir.join("subnets.json"))),
                scan: Mutex::new(None),
                log_path,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_connections,
            save_connection,
            delete_connection,
            has_saved_password,
            forget_password,
            connect,
            send_input,
            disconnect,
            frames_painted,
            list_subnets,
            save_subnets,
            start_scan,
            start_tailscale_scan,
            local_networks,
            start_local_scan,
            cancel_scan,
            tailscale_status,
            app_info,
            log_text,
            reveal_log,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RemoteControl");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_packed_as_the_ui_expects() {
        let mut batch = Vec::new();
        push_frame(&mut batch, 1, 2, 2, 1, &[10, 20, 30, 255, 40, 50, 60, 255]);
        push_frame(&mut batch, 300, 0, 1, 1, &[1, 2, 3, 255]);
        // Header: x, y, w, h as little-endian u16, then RGBA; frames back to back.
        assert_eq!(&batch[..8], &[1, 0, 2, 0, 2, 0, 1, 0]);
        assert_eq!(&batch[8..16], &[10, 20, 30, 255, 40, 50, 60, 255]);
        assert_eq!(&batch[16..24], &[44, 1, 0, 0, 1, 0, 1, 0]);
        assert_eq!(batch.len(), 28);
    }

    #[test]
    fn events_use_the_ui_field_names() {
        let json = to_json(SessionEvent::Connected { width: 800, height: 600, name: "pc".into() }).unwrap();
        assert_eq!(json, serde_json::json!({ "type": "connected", "width": 800, "height": 600, "name": "pc" }));
        let json = to_json(SessionEvent::Cursor(CursorShape::Bitmap {
            width: 1, height: 1, hot_x: 0, hot_y: 0, rgba: vec![255, 0, 0, 255],
        }))
        .unwrap();
        assert_eq!(json["kind"], "bitmap");
        assert_eq!(json["rgba_base64"], "/wAA/w==");
        assert!(to_json(SessionEvent::Bell).is_some());
    }

    #[test]
    fn security_events_use_the_ui_field_names() {
        let json = to_json(SessionEvent::security(true, false, "TLS + NLA")).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "security", "encrypted": true, "server_verified": false, "method": "TLS + NLA" })
        );
        let json = to_json(rc_vnc::VncSecurity::EncryptedVerified.to_event()).unwrap();
        assert_eq!(json["encrypted"], true);
        assert_eq!(json["server_verified"], true);
    }

    #[test]
    fn direct_mac_connections_require_encryption_and_tunnelled_ones_leave_it_to_ssh() {
        let direct = vnc_options(false, true, false);
        assert_eq!(direct.encryption, rc_vnc::EncryptionPolicy::Required);
        assert!(direct.srp);
        assert!(!direct.allow_unverified_sign_in);
        assert!(vnc_options(false, true, true).allow_unverified_sign_in);
        let tunnelled = vnc_options(true, true, false);
        assert_eq!(tunnelled.encryption, rc_vnc::EncryptionPolicy::Off);
        assert!(!vnc_options(false, false, true).srp);
        assert_eq!(vnc_options(false, false, true).encryption, rc_vnc::EncryptionPolicy::Required);
    }

    #[test]
    fn older_mac_sign_in_needs_the_setting_and_no_srp_history() {
        let mac = Connection { protocol: Protocol::Vnc, ssh_tunnel: false, pinned_identity: None, ..conn("m") };
        assert!(!allow_unverified_sign_in(&mac, true), "off by default");
        let allowed = Connection { allow_older_mac_sign_in: true, ..mac.clone() };
        assert!(allow_unverified_sign_in(&allowed, true));
        let seen = Connection { srp_seen: true, ..allowed.clone() };
        assert!(!allow_unverified_sign_in(&seen, true), "a Mac that did SRP before never falls back");
        assert!(allow_unverified_sign_in(&mac, false), "the RC_VNC_SRP=off knob asks for the older sign-in");
    }

    #[test]
    fn srp_is_on_unless_the_knob_turns_it_off() {
        assert!(srp_enabled(None));
        assert!(srp_enabled(Some("")));
        assert!(srp_enabled(Some("on")));
        for off in ["off", "0", "false", "no", " OFF "] {
            assert!(!srp_enabled(Some(off)), "{off}");
        }
    }

    #[test]
    fn the_tunnel_is_verified_only_against_a_pin() {
        let check = |pinned: Option<&str>, verified: bool| match tunnel_security(pinned) {
            SessionEvent::Security { encrypted, server_verified, method } => {
                assert!(encrypted);
                assert_eq!(server_verified, verified);
                assert_eq!(method, "SSH tunnel");
            }
            other => panic!("{other:?}"),
        };
        check(None, false);
        check(Some("ab"), true);
    }

    #[test]
    fn error_kinds_use_the_ui_names() {
        // Every kind the UI knows (app/src/ipc.ts ErrorKind, minus the UI-only "password_required").
        let kinds = [
            (ErrorKind::Unreachable, "unreachable"),
            (ErrorKind::TunnelUnavailable, "tunnel_unavailable"),
            (ErrorKind::AuthFailed, "auth_failed"),
            (ErrorKind::Unsupported, "unsupported"),
            (ErrorKind::Security, "security"),
            (ErrorKind::IdentityChanged, "identity_changed"),
            (ErrorKind::Protocol, "protocol"),
            (ErrorKind::Disconnected, "disconnected"),
            (ErrorKind::NotTailscale, "not_tailscale"),
            (ErrorKind::Other, "other"),
        ];
        for (kind, name) in kinds {
            assert_eq!(kind_name(kind), name);
            assert_eq!(serde_json::to_value(kind).unwrap(), serde_json::json!(name));
            let json = serde_json::to_value(UiError::from(&SessionError::new(kind, "d"))).unwrap();
            assert_eq!(json, serde_json::json!({ "kind": name, "detail": "d" }));
        }
    }

    /// A resolver that answers from a table and counts its lookups; never real DNS.
    fn fake_resolver(
        answers: &'static [&'static str],
        lookups: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl FnOnce(String, u16) -> std::future::Ready<std::io::Result<Vec<SocketAddr>>> {
        let lookups = std::sync::Arc::clone(lookups);
        move |_name, port| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(Ok(answers.iter().map(|a| SocketAddr::new(a.parse().unwrap(), port)).collect()))
        }
    }

    /// A connected tailnet as the local client would report it: this computer at 100.64.0.1, and
    /// one peer device per address in `peers`.
    fn tailnet(suffix: Option<&str>, peers: &[&str]) -> rc_discover::tailscale::TailscaleStatus {
        let device = |i: usize, addr: &str, is_self: bool| {
            let ip: IpAddr = addr.parse().unwrap();
            rc_discover::tailscale::Device {
                id: format!("n{i}"),
                name: format!("device-{i}"),
                dns_name: None,
                os: Some("windows".into()),
                ipv4: ip.is_ipv4().then(|| addr.to_owned()),
                ipv6: ip.is_ipv6().then(|| addr.to_owned()),
                online: true,
                last_seen: None,
                tags: Vec::new(),
                is_self,
            }
        };
        let mut devices = vec![device(0, "100.64.0.1", true)];
        devices.extend(peers.iter().enumerate().map(|(i, a)| device(i + 1, a, false)));
        rc_discover::tailscale::TailscaleStatus {
            available: true,
            reason: None,
            detail: None,
            tailnet: suffix.map(str::to_owned),
            magic_dns_suffix: suffix.map(str::to_owned),
            self_name: Some("device-0".into()),
            devices,
        }
    }

    /// The local client says Tailscale isn't running.
    fn tailscale_off() -> rc_discover::tailscale::TailscaleStatus {
        rc_discover::tailscale::TailscaleStatus {
            available: false,
            reason: Some(rc_discover::tailscale::Reason::NotRunning),
            ..tailnet(None, &[])
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(future)
    }

    #[test]
    fn a_magicdns_name_resolving_outside_tailscale_is_refused() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let net = tailnet(None, &["100.64.0.2"]);
        for host in ["studio-mac.example.ts.net", "Studio-Mac.Example.TS.net.", "pc.other-tailnet.ts.net"] {
            let error = block_on(check_tailscale_route(host, 3389, &net, fake_resolver(&["100.64.0.2", "10.0.0.2"], &lookups)))
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::NotTailscale, "{host}");
            assert!(error.detail.contains("resolved to 10.0.0.2, which isn't a Tailscale address"), "{}", error.detail);
            assert_eq!(UiError::from(&error).kind, "not_tailscale");
        }
        // A name in the tailnet's own MagicDNS domain, given by the local client.
        let net = tailnet(Some("corp.example"), &["fd7a:115c:a1e0::5"]);
        let error = block_on(check_tailscale_route(
            "pc.corp.example",
            5900,
            &net,
            fake_resolver(&["fd7a:115c:a1e0::5", "2001:db8::5"], &lookups),
        ))
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotTailscale);
        assert!(error.detail.contains("2001:db8::5"));
    }

    /// `status` plus one peer device with a MagicDNS name and both addresses.
    fn with_named_device(
        mut status: rc_discover::tailscale::TailscaleStatus,
        dns_name: Option<&str>,
        ipv4: &str,
        ipv6: Option<&str>,
    ) -> rc_discover::tailscale::TailscaleStatus {
        let mut device = status.devices[0].clone();
        device.id = format!("n{}", status.devices.len());
        device.name = format!("device-{}", status.devices.len());
        device.dns_name = dns_name.map(str::to_owned);
        device.ipv4 = Some(ipv4.to_owned());
        device.ipv6 = ipv6.map(str::to_owned);
        device.is_self = false;
        status.devices.push(device);
        status
    }

    #[test]
    fn a_magicdns_name_of_my_device_uses_its_addresses_without_dns() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let net = with_named_device(
            tailnet(Some("example.ts.net"), &["100.64.0.3"]),
            Some("studio-mac.example.ts.net"),
            "100.64.0.2",
            Some("fd7a:115c:a1e0::2"),
        );
        for host in ["studio-mac.example.ts.net", "Studio-Mac.Example.TS.net.", " studio-mac.example.ts.net "] {
            // DNS would point at another device: it is never asked.
            let route = block_on(check_tailscale_route(host, 22, &net, fake_resolver(&["100.64.0.3"], &lookups))).unwrap();
            assert_eq!(
                route,
                Some(vec!["100.64.0.2:22".parse().unwrap(), "[fd7a:115c:a1e0::2]:22".parse().unwrap()]),
                "{host}"
            );
        }
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0, "no DNS for a listed device");
        // This computer's own name is not a peer: resolved, and its address refused.
        let mut me = tailnet(Some("example.ts.net"), &["100.64.0.3"]);
        me.devices[0].dns_name = Some("this-pc.example.ts.net".into());
        let error = block_on(check_tailscale_route("this-pc.example.ts.net", 22, &me, fake_resolver(&["100.64.0.1"], &lookups)))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotTailscale);
    }

    #[test]
    fn a_resolved_magicdns_name_must_point_at_one_device() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // No device lists the name: DNS answers with two different devices' addresses.
        let net = tailnet(None, &["100.64.0.2", "100.64.0.3"]);
        let error = block_on(check_tailscale_route(
            "studio-mac.example.ts.net",
            22,
            &net,
            fake_resolver(&["100.64.0.2", "100.64.0.3"], &lookups),
        ))
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotTailscale);
        assert!(error.detail.contains("different devices"), "{}", error.detail);
        // One device's address is fine.
        let route = block_on(check_tailscale_route("studio-mac.example.ts.net", 22, &net, fake_resolver(&["100.64.0.3"], &lookups)))
            .unwrap();
        assert_eq!(route, Some(vec!["100.64.0.3:22".parse().unwrap()]));
    }

    #[test]
    fn a_magicdns_name_resolving_inside_tailscale_connects_to_those_addresses() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let net = with_named_device(tailnet(None, &[]), None, "100.64.0.2", Some("fd7a:115c:a1e0::2"));
        let route = block_on(check_tailscale_route(
            "studio-mac.example.ts.net",
            22,
            &net,
            fake_resolver(&["100.64.0.2", "fd7a:115c:a1e0::2"], &lookups),
        ))
        .unwrap();
        assert_eq!(
            route,
            Some(vec!["100.64.0.2:22".parse().unwrap(), "[fd7a:115c:a1e0::2]:22".parse().unwrap()])
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_tailscale_address_of_my_device_is_used_as_is() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let net = tailnet(None, &["100.64.0.2", "fd7a:115c:a1e0::2"]);
        for (host, expected) in [
            ("100.64.0.2", "100.64.0.2:3389"),
            ("fd7a:115c:a1e0::2", "[fd7a:115c:a1e0::2]:3389"),
            ("[fd7a:115c:a1e0::2]", "[fd7a:115c:a1e0::2]:3389"),
        ] {
            let route = block_on(check_tailscale_route(host, 3389, &net, fake_resolver(&["10.0.0.1"], &lookups))).unwrap();
            assert_eq!(route, Some(vec![expected.parse().unwrap()]), "{host}");
        }
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0, "no lookup for an address");
    }

    /// With Tailscale off, 100.x goes out the default gateway and DNS may lie: both are refused.
    #[test]
    fn tailscale_hosts_are_refused_when_tailscale_is_off() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for host in ["100.64.0.2", "fd7a:115c:a1e0::2", "studio-mac.example.ts.net"] {
            let error =
                block_on(check_tailscale_route(host, 3389, &tailscale_off(), fake_resolver(&["100.64.0.2"], &lookups)))
                    .unwrap_err();
            assert_eq!(error.kind, ErrorKind::NotTailscale, "{host}");
            assert!(error.detail.contains("isn't running and connected"), "{}", error.detail);
        }
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing is looked up");
    }

    /// An address in Tailscale's ranges that isn't one of my devices (carrier-grade NAT space, a
    /// rogue DNS answer, this computer itself) is refused.
    #[test]
    fn tailscale_addresses_outside_my_tailnet_are_refused() {
        let net = tailnet(None, &["100.64.0.2"]);
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for host in ["100.64.0.9", "100.64.0.1", "fd7a:115c:a1e0::9"] {
            let error = block_on(check_tailscale_route(host, 3389, &net, fake_resolver(&[], &lookups))).unwrap_err();
            assert_eq!(error.kind, ErrorKind::NotTailscale, "{host}");
            assert!(error.detail.contains("isn't a device in your tailnet"), "{}", error.detail);
        }
        let error = block_on(check_tailscale_route(
            "studio-mac.example.ts.net",
            3389,
            &net,
            fake_resolver(&["100.64.0.2", "100.64.0.5"], &lookups),
        ))
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotTailscale);
        assert!(error.detail.contains("100.64.0.5 isn't a device in your tailnet"), "{}", error.detail);
    }

    #[test]
    fn other_hosts_are_not_affected() {
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for net in [tailnet(Some("example.ts.net"), &[]), tailscale_off()] {
            for host in ["10.0.0.5", "pc.example.com", "studio-mac", "pc.local", "100.128.0.1", "ts.net", "pc.ts.net.example.com"] {
                let route = block_on(check_tailscale_route(host, 3389, &net, fake_resolver(&["10.0.0.5"], &lookups))).unwrap();
                assert_eq!(route, None, "{host}");
            }
        }
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0, "resolved later, as before");
        // The local client is only asked about Tailscale addresses and dotted names.
        for host in ["pc.corp.example", "studio-mac.example.ts.net", "100.64.0.2", "fd7a:115c:a1e0::2"] {
            assert!(needs_tailscale_status(host), "{host}");
        }
        for host in ["10.0.0.5", "studio-mac", "100.128.0.1", "2001:db8::1"] {
            assert!(!needs_tailscale_status(host), "{host}");
        }
    }

    #[test]
    fn a_failed_lookup_of_a_magicdns_name_is_unreachable() {
        let net = tailnet(None, &["100.64.0.2"]);
        let error = block_on(check_tailscale_route("gone.example.ts.net", 3389, &net, |_, _| {
            std::future::ready(Err(std::io::Error::other("no such host")))
        }))
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unreachable);
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let error = block_on(check_tailscale_route("empty.example.ts.net", 3389, &net, fake_resolver(&[], &lookups))).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unreachable);
    }

    #[test]
    fn a_mac_without_verified_sign_in_gets_its_own_kind() {
        let refused = SessionError::new(ErrorKind::Security, format!("{}; Offered: [30]", rc_vnc::SRP_NOT_OFFERED));
        assert_eq!(UiError::from(&refused).kind, "no_verified_sign_in");
        // The RC_VNC_SRP=off refusal and other security errors stay "security".
        let srp_off = SessionError::new(ErrorKind::Security, "SRP sign-in (Apple's verified sign-in) is turned off for this connection");
        assert_eq!(UiError::from(&srp_off).kind, "security");
        let other = SessionError::new(ErrorKind::Other, rc_vnc::SRP_NOT_OFFERED);
        assert_eq!(UiError::from(&other).kind, "other");
    }

    #[test]
    fn input_from_the_ui_deserializes() {
        let input: SessionInput =
            serde_json::from_str(r#"{"type":"pointer_button","button":"left","down":true,"x":5,"y":6}"#).unwrap();
        assert!(matches!(input, SessionInput::PointerButton { down: true, x: 5, y: 6, .. }));
        let input: SessionInput = serde_json::from_str(r#"{"type":"key","code":"KeyA","key":"a","down":false}"#).unwrap();
        assert!(matches!(input, SessionInput::Key { down: false, .. }));
        for unit in ["release_all", "refresh", "close"] {
            serde_json::from_str::<SessionInput>(&format!(r#"{{"type":"{unit}"}}"#)).unwrap();
        }
        serde_json::from_str::<SessionInput>(r#"{"type":"wheel","dx":0,"dy":-1.5,"x":1,"y":2}"#).unwrap();
        serde_json::from_str::<SessionInput>(r#"{"type":"resize","width":1280,"height":800}"#).unwrap();
        serde_json::from_str::<SessionInput>(r#"{"type":"clipboard","text":"hi"}"#).unwrap();
    }

    #[test]
    fn magicdns_host_names_are_kept() {
        let mut saved = Connection { name: String::new(), host: "  studio-mac.example.ts.net ".into(), ..conn("") };
        normalize_connection(&mut saved).unwrap();
        assert_eq!((saved.host.as_str(), saved.name.as_str()), ("studio-mac.example.ts.net", "studio-mac.example.ts.net"));
        // The same machine whatever the case; the pin and saved password stay with it.
        let edited = Connection { host: "Studio-Mac.Example.ts.net".into(), ..saved.clone() };
        assert!(edited.same_target(&saved));
        assert!(!decide_save(Some(&saved), &edited).clear_password);
        let mut blank = Connection { host: "   ".into(), ..conn("") };
        assert!(normalize_connection(&mut blank).is_err());
    }

    fn conn(id: &str) -> Connection {
        Connection {
            id: id.into(),
            name: "Office PC".into(),
            protocol: Protocol::Rdp,
            host: "10.0.0.5".into(),
            port: 3389,
            username: "sam".into(),
            domain: String::new(),
            nla: true,
            ssh_tunnel: true,
            ssh_port: 22,
            pinned_identity: Some("aa".repeat(32)),
            share_clipboard: true,
            allow_older_mac_sign_in: false,
            srp_seen: false,
        }
    }

    #[test]
    fn saving_a_renamed_connection_keeps_its_pin_and_password() {
        let existing = conn("a");
        let incoming = Connection { name: "Renamed".into(), pinned_identity: None, share_clipboard: false, ..existing.clone() };
        let decision = decide_save(Some(&existing), &incoming);
        assert_eq!(
            decision,
            SaveDecision {
                pinned_identity: existing.pinned_identity.clone(),
                srp_seen: false,
                allow_older_mac_sign_in: false,
                clear_password: false
            }
        );
        // What the backend learned about the Mac stays too, whatever the caller sends.
        let mac = Connection { protocol: Protocol::Vnc, ssh_tunnel: false, srp_seen: true, ..existing.clone() };
        let edited = Connection { name: "Mac".into(), srp_seen: false, allow_older_mac_sign_in: true, ..mac.clone() };
        assert!(decide_save(Some(&mac), &edited).srp_seen);
        assert!(!decide_save(None, &Connection { srp_seen: true, ..conn("new") }).srp_seen, "never taken from the caller");
    }

    #[test]
    fn a_new_target_drops_the_pin_and_the_saved_password() {
        let existing = conn("a");
        for incoming in [
            Connection { host: "10.0.0.6".into(), ..existing.clone() },
            Connection { port: 3390, ..existing.clone() },
            Connection { protocol: Protocol::Vnc, ..existing.clone() },
            Connection { ssh_tunnel: false, ..existing.clone() },
            Connection { ssh_port: 2222, ..existing.clone() },
        ] {
            let decision = decide_save(Some(&existing), &incoming);
            assert_eq!(
                decision,
                SaveDecision { pinned_identity: None, srp_seen: false, allow_older_mac_sign_in: false, clear_password: true },
                "{incoming:?}"
            );
        }
        // Another machine or service: what was learned about the old Mac goes, and so does the
        // opt-in to the older sign-in.
        let mac = Connection { protocol: Protocol::Vnc, ssh_tunnel: false, port: 5900, srp_seen: true, allow_older_mac_sign_in: true, ..existing.clone() };
        for incoming in [
            Connection { host: "10.0.0.6".into(), ..mac.clone() },
            Connection { host: "10.0.0.6".into(), ssh_tunnel: true, ..mac.clone() },
            Connection { port: 5901, ..mac.clone() },
            Connection { protocol: Protocol::Rdp, ..mac.clone() },
        ] {
            let decision = decide_save(Some(&mac), &incoming);
            assert!(!decision.srp_seen, "retargeting forgets SRP: {incoming:?}");
            assert!(!decision.allow_older_mac_sign_in, "retargeting asks for the opt-in again: {incoming:?}");
        }
    }

    #[test]
    fn switching_the_tunnel_keeps_what_was_learned_about_the_mac() {
        // A Mac that did SRP, with the older sign-in allowed: switching the tunnel off and on (the
        // session's "Connect without SSH" / "Use SSH tunnel", or the editor) must not re-open the
        // unverified sign-in for it.
        let direct = Connection {
            protocol: Protocol::Vnc,
            port: 5900,
            ssh_tunnel: false,
            srp_seen: true,
            allow_older_mac_sign_in: true,
            ..conn("m")
        };
        for incoming in [
            Connection { ssh_tunnel: true, ..direct.clone() },
            Connection { ssh_tunnel: true, ssh_port: 2222, ..direct.clone() },
            Connection { host: "10.0.0.5".into(), srp_seen: false, ..direct.clone() },
        ] {
            let decision = decide_save(Some(&direct), &incoming);
            assert!(decision.srp_seen, "{incoming:?}");
            assert!(decision.allow_older_mac_sign_in, "{incoming:?}");
        }
        let tunnelled = Connection { ssh_tunnel: true, ..direct.clone() };
        let back = Connection { ssh_tunnel: false, ..tunnelled.clone() };
        let decision = decide_save(Some(&tunnelled), &back);
        assert!(decision.srp_seen);
        assert!(decision.clear_password, "the password still follows the exact target");
        let saved = Connection { srp_seen: decision.srp_seen, allow_older_mac_sign_in: decision.allow_older_mac_sign_in, ..back };
        assert!(!allow_unverified_sign_in(&saved, true), "still no fallback for this Mac");
        // SRP seen in a session is remembered even if the tunnel was switched meanwhile.
        assert!(srp_seen_after_sign_in(Some(&Connection { srp_seen: false, ..tunnelled }), &Connection { srp_seen: false, ..direct }, true));
    }

    #[test]
    fn hosts_and_ports_are_checked() {
        for bad in [
            "10.0.0.5 10.0.0.6",
            "pc\tname",
            "pc\u{202E}lacol",
            "pc\u{200B}.local",
            "pc.local/admin",
            "http://pc.local",
            "pc\u{7}",
        ] {
            let mut c = Connection { host: bad.into(), ..conn("") };
            assert!(normalize_connection(&mut c).is_err(), "{bad:?}");
        }
        let mut long = Connection { host: "a".repeat(254), ..conn("") };
        assert!(normalize_connection(&mut long).is_err());
        let mut longest = Connection { host: "a".repeat(253), ..conn("") };
        assert!(normalize_connection(&mut longest).is_ok());
        for ok in ["10.0.0.5", "[fd7a:115c:a1e0::2]", "studio-mac.example.ts.net", "pc-01.local", " 10.0.0.9 "] {
            let mut c = Connection { host: ok.into(), ..conn("") };
            assert!(normalize_connection(&mut c).is_ok(), "{ok:?}");
        }
        assert!(normalize_connection(&mut Connection { port: 0, ..conn("") }).is_err());
        assert!(normalize_connection(&mut Connection { ssh_port: 0, ..conn("") }).is_err());
        // The SSH port is not used without the tunnel.
        assert!(normalize_connection(&mut Connection { ssh_tunnel: false, ssh_port: 0, ..conn("") }).is_ok());
    }

    #[test]
    fn repeated_log_lines_are_limited() {
        let start = std::time::Instant::now();
        let mut limiter = LogLimiter::default();
        assert_eq!(limiter.check(start), Some(0), "the first is logged");
        for _ in 0..5 {
            assert_eq!(limiter.check(start + std::time::Duration::from_secs(1)), None);
        }
        assert_eq!(limiter.check(start + std::time::Duration::from_secs(10)), Some(5), "then with the count skipped");
        assert_eq!(limiter.check(start + std::time::Duration::from_secs(11)), None);
        assert_eq!(limiter.check(start + std::time::Duration::from_secs(25)), Some(1));
    }

    fn progress(done: usize) -> rc_discover::ScanEvent {
        rc_discover::ScanEvent::Progress { done, total: 10, found: 1 }
    }

    #[test]
    fn a_scan_that_panics_still_finishes_for_the_window() {
        let sent = block_on(async {
            let (tx, rx) = mpsc::channel(16);
            // Like rc-discover's progress reporter: a sender that outlives the scan.
            let keep_alive = tx.clone();
            let reporter = tokio::spawn(async move {
                let _tx = keep_alive;
                std::future::pending::<()>().await;
            });
            let task = tokio::spawn(async move {
                tx.send(progress(3)).await.unwrap();
                panic!("scan bug");
            });
            let mut sent = Vec::new();
            let cancel = rc_discover::CancelToken::default();
            forward_scan(task, rx, |e: &rc_discover::ScanEvent| {
                sent.push(e.clone());
                true
            }, &cancel)
            .await;
            reporter.abort();
            sent
        });
        assert_eq!(
            sent,
            vec![progress(3), rc_discover::ScanEvent::Finished { cancelled: true, too_many: false, done: 3, total: 10, found: 1 }]
        );
    }

    #[test]
    fn a_scan_that_finishes_is_passed_on_as_is() {
        let finished = rc_discover::ScanEvent::Finished { cancelled: false, too_many: false, done: 10, total: 10, found: 1 };
        let expected = finished.clone();
        let (sent, cancelled) = block_on(async move {
            let (tx, rx) = mpsc::channel(16);
            let task = tokio::spawn(async move {
                tx.send(progress(10)).await.unwrap();
                tx.send(finished).await.unwrap();
            });
            let mut sent = Vec::new();
            let cancel = rc_discover::CancelToken::default();
            forward_scan(task, rx, |e: &rc_discover::ScanEvent| {
                sent.push(e.clone());
                false
            }, &cancel)
            .await;
            (sent, cancel.is_cancelled())
        });
        assert_eq!(sent, vec![progress(10), expected]);
        assert!(cancelled, "a window that went away cancels the scan");
    }

    #[test]
    fn a_new_account_drops_the_saved_password_but_keeps_the_pin() {
        let existing = conn("a");
        for incoming in [
            Connection { username: "admin".into(), ..existing.clone() },
            Connection { domain: "CORP".into(), ..existing.clone() },
        ] {
            let decision = decide_save(Some(&existing), &incoming);
            assert_eq!(decision.pinned_identity, existing.pinned_identity);
            assert!(decision.clear_password, "{incoming:?}");
        }
    }

    #[test]
    fn the_callers_pin_is_never_kept() {
        // A brand-new connection.
        let incoming = Connection { id: String::new(), ..conn("") };
        assert_eq!(
            decide_save(None, &incoming),
            SaveDecision { pinned_identity: None, srp_seen: false, allow_older_mac_sign_in: false, clear_password: false }
        );
        // An id that does not exist: no pin from the caller, and no stale password under that id.
        let unknown = conn("not-saved");
        assert_eq!(
            decide_save(None, &unknown),
            SaveDecision { pinned_identity: None, srp_seen: false, allow_older_mac_sign_in: false, clear_password: true }
        );
        // Deleted while its editor was open, then saved: the older-Mac opt-in does not survive.
        let vanished = Connection { allow_older_mac_sign_in: true, ..conn("gone") };
        assert!(!decide_save(None, &vanished).allow_older_mac_sign_in);
        // An existing connection: the stored pin wins over whatever the caller sent.
        let existing = Connection { pinned_identity: None, ..conn("a") };
        let incoming = Connection { pinned_identity: Some("bb".repeat(32)), ..existing.clone() };
        assert_eq!(decide_save(Some(&existing), &incoming).pinned_identity, None);
    }

    #[test]
    fn trusting_a_new_identity_needs_a_typed_password() {
        let z = |s: &str| Zeroizing::new(s.to_owned());
        let saved = || Ok(Some(Zeroizing::new("saved".to_owned())));
        assert_eq!(choose_password(None, false, saved).unwrap().as_str(), "saved");
        assert_eq!(choose_password(Some(z("typed")), false, saved).unwrap().as_str(), "typed");
        assert_eq!(choose_password(Some(z("typed")), true, saved).unwrap().as_str(), "typed");
        let error = choose_password(None, true, || panic!("the keychain must not be read")).unwrap_err();
        assert_eq!(error.kind, "password_required");
        let error = choose_password(Some(z("")), true, || panic!("the keychain must not be read")).unwrap_err();
        assert_eq!(error.kind, "password_required");
        assert_eq!(choose_password(None, false, || Ok(None)).unwrap_err().kind, "password_required");
        // A keychain problem (or a password for another target) is never "carry on without one".
        let error = choose_password(None, false, || Err(UiError::new("password_required", "keychain locked"))).unwrap_err();
        assert_eq!((error.kind, error.detail.as_str()), ("password_required", "keychain locked"));
    }

    #[test]
    fn the_identity_is_pinned_only_for_the_same_target() {
        let first = Connection { pinned_identity: None, ..conn("a") };
        let seen = "cc".repeat(32);
        // First connection: pin what was seen.
        assert_eq!(pin_after_sign_in(Some(&first), &first, Some(&seen), false), Some(seen.clone()));
        // Nothing seen (VNC without a tunnel), or the connection was deleted: nothing to pin.
        assert_eq!(pin_after_sign_in(Some(&first), &first, None, false), None);
        assert_eq!(pin_after_sign_in(None, &first, Some(&seen), false), None);
        // Edited to another host while signing in: the old host's identity is not pinned.
        let edited = Connection { host: "elsewhere".into(), ..first.clone() };
        assert_eq!(pin_after_sign_in(Some(&edited), &first, Some(&seen), false), None);
        assert_eq!(pin_after_sign_in(Some(&edited), &first, Some(&seen), true), None);
        // A matching pin needs no write; a different one is replaced only when trusting.
        let pinned = conn("a");
        let same = pinned.pinned_identity.clone().unwrap();
        assert_eq!(pin_after_sign_in(Some(&pinned), &pinned, Some(&same.to_uppercase()), false), None);
        assert_eq!(pin_after_sign_in(Some(&pinned), &pinned, Some(&seen), false), None);
        assert_eq!(pin_after_sign_in(Some(&pinned), &pinned, Some(&seen), true), Some(seen.clone()));
        // A rename while signing in does not matter.
        let renamed = Connection { name: "New name".into(), ..first.clone() };
        assert_eq!(pin_after_sign_in(Some(&renamed), &first, Some(&seen), false), Some(seen));
    }

    #[test]
    fn a_typed_password_is_saved_only_for_the_same_target_and_account() {
        let target = conn("a");
        assert!(may_save_password(Some(&target), &target));
        assert!(!may_save_password(None, &target));
        assert!(!may_save_password(Some(&Connection { host: "elsewhere".into(), ..target.clone() }), &target));
        assert!(!may_save_password(Some(&Connection { username: "other".into(), ..target.clone() }), &target));
    }

    #[test]
    fn identity_changes_carry_both_fingerprints_to_the_ui() {
        let error = SessionError::identity_changed(
            rc_types::IdentityKind::SshHostKey,
            "AA".repeat(32),
            "bb".repeat(32),
            "changed",
        );
        let json = serde_json::to_value(UiError::from(&error)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "identity_changed",
                "detail": "changed",
                "identity": {
                    "identity_kind": "ssh_host_key",
                    "expected_sha256": "aa".repeat(32),
                    "received_sha256": "bb".repeat(32),
                },
            })
        );
        // Errors from older backends (no identity field) still deserialize.
        let old: SessionError = serde_json::from_str(r#"{"kind":"security","detail":"x"}"#).unwrap();
        assert!(old.identity.is_none());
    }

    #[test]
    fn connect_args_never_show_the_password() {
        let args: ConnectArgs = serde_json::from_str(
            r#"{"id":"a","password":"hunter2","save_password":true,"width":800,"height":600,
                "scale_factor":100,"trust_new_identity":false}"#,
        )
        .unwrap();
        assert!(args.new_identity.is_none());
        let text = format!("{args:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }

    #[test]
    fn saved_connections_tell_the_ui_about_a_cleared_password() {
        let json = serde_json::to_value(SavedConnection { connection: conn("a"), password_cleared: true }).unwrap();
        assert_eq!(json["password_cleared"], true);
        assert_eq!(json["connection"]["share_clipboard"], true);
    }

    #[test]
    fn a_password_is_cleared_only_when_the_keychain_says_it_is_gone() {
        assert!(clear_saved_password(|| Ok(true), || Ok(false)).unwrap());
        assert!(!clear_saved_password(|| Ok(false), || Ok(false)).unwrap(), "nothing to remove is fine");
        let error = clear_saved_password(|| Err("locked".into()), || panic!("not read after a failed delete")).unwrap_err();
        assert!(error.detail.contains("locked"), "{}", error.detail);
        assert!(clear_saved_password(|| Ok(true), || Ok(true)).is_err(), "still there");
        assert!(clear_saved_password(|| Ok(true), || Err("no keychain".into())).is_err(), "an unreadable keychain is not gone");
    }

    #[test]
    fn names_lose_hidden_and_reordering_characters() {
        assert_eq!(clean_name("  Office\u{202E}CP\u{200B}\u{2066} Mac\u{FEFF}\u{7} "), "OfficeCP Mac");
        assert_eq!(clean_name("Café 💻"), "Café 💻");
    }

    #[test]
    fn trusting_a_new_identity_needs_the_reviewed_fingerprint() {
        let args = |trust: bool, new_identity: Option<String>| ConnectArgs {
            id: "a".into(),
            password: Some(Zeroizing::new("pw".to_owned())),
            save_password: false,
            width: 800,
            height: 600,
            scale_factor: 100,
            trust_new_identity: trust,
            new_identity,
        };
        let saved = "aa".repeat(32);
        assert_eq!(pin_for_connect(&args(false, None), Some(&saved)).unwrap(), Some(saved.clone()));
        assert_eq!(pin_for_connect(&args(false, None), None).unwrap(), None);
        let reviewed = "BB".repeat(32);
        assert_eq!(pin_for_connect(&args(true, Some(reviewed)), Some(&saved)).unwrap(), Some("bb".repeat(32)));
        for bad in [None, Some(String::new()), Some("bb".repeat(31)), Some("zz".repeat(32))] {
            assert!(pin_for_connect(&args(true, bad.clone()), Some(&saved)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_newly_trusted_identity_is_never_reported_as_verified() {
        let check = |event: SessionEvent, verified: bool| match event {
            SessionEvent::Security { server_verified, encrypted, .. } => {
                assert!(encrypted);
                assert_eq!(server_verified, verified);
            }
            other => panic!("{other:?}"),
        };
        check(security_for_session(SessionEvent::security(true, true, "SSH tunnel"), true), false);
        check(security_for_session(SessionEvent::security(true, true, "SSH tunnel"), false), true);
        check(security_for_session(SessionEvent::security(true, true, "TLS + NLA"), true), false);
        assert!(matches!(security_for_session(SessionEvent::Bell, true), SessionEvent::Bell));
    }

    #[test]
    fn srp_is_remembered_only_for_the_same_mac() {
        let mac = Connection { protocol: Protocol::Vnc, ssh_tunnel: false, pinned_identity: None, ..conn("m") };
        assert!(srp_seen_after_sign_in(Some(&mac), &mac, true));
        assert!(!srp_seen_after_sign_in(Some(&mac), &mac, false), "no SRP this time");
        assert!(!srp_seen_after_sign_in(None, &mac, true), "deleted while signing in");
        let moved = Connection { host: "10.0.0.77".into(), ..mac.clone() };
        assert!(!srp_seen_after_sign_in(Some(&moved), &mac, true), "edited to another Mac while signing in");
        let already = Connection { srp_seen: true, ..mac.clone() };
        assert!(!srp_seen_after_sign_in(Some(&already), &mac, true), "already saved: no write");
    }
}
