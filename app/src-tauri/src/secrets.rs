//! Passwords in the OS keychain (macOS Keychain, Windows Credential Manager, Secret Service).
//!
//! Each entry holds the password together with the machine and account it was saved for (a small
//! JSON payload), so a password can never be sent somewhere else even if the saved connection was
//! edited behind the keychain's back. Entries saved before that are plain passwords; they are taken
//! as belonging to the connection's current target and rewritten in the new form on first use.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::store::{Connection, Protocol};

const SERVICE: &str = "RemoteControl";
/// Marks an entry written in the bound form.
const FORMAT: u32 = 1;

/// The machine and account a saved password belongs to. Built normalized, so plain equality
/// matches `Connection::same_target` plus `Connection::same_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    protocol: Protocol,
    host: String,
    port: u16,
    ssh_tunnel: bool,
    /// 0 when the tunnel is off (the SSH port does not matter then).
    ssh_port: u16,
    username: String,
    domain: String,
}

impl Binding {
    pub fn of(connection: &Connection) -> Self {
        Self {
            protocol: connection.protocol,
            host: connection.host.to_ascii_lowercase(),
            port: connection.port,
            ssh_tunnel: connection.ssh_tunnel,
            ssh_port: if connection.ssh_tunnel { connection.ssh_port } else { 0 },
            username: connection.username.clone(),
            domain: connection.domain.to_ascii_lowercase(),
        }
    }
}

#[derive(Deserialize)]
struct Payload {
    remotecontrol_secret: u32,
    target: Binding,
    password: String,
}

/// What `encode` writes: the same shape as [`Payload`], borrowing the password so no extra copy of
/// it is made.
#[derive(Serialize)]
struct PayloadRef<'a> {
    remotecontrol_secret: u32,
    target: &'a Binding,
    password: &'a str,
}

/// What the keychain holds for a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    Missing,
    Found(Zeroizing<String>),
    /// A password saved for another machine or account. Never use it.
    WrongTarget,
    /// One of our entries in a form this version does not know (written by a newer version, or
    /// damaged). Never taken as a plain password.
    Unrecognized,
}

#[derive(Debug, PartialEq, Eq)]
enum Decoded {
    Bound(Zeroizing<String>),
    /// A plain password from before entries were bound.
    Legacy(Zeroizing<String>),
    WrongTarget,
    Unrecognized,
}

fn decode(raw: Zeroizing<String>, binding: &Binding) -> Decoded {
    match serde_json::from_str::<Payload>(&raw) {
        Ok(payload) => {
            let password = Zeroizing::new(payload.password);
            if payload.remotecontrol_secret != FORMAT {
                Decoded::Unrecognized
            } else if payload.target == *binding {
                Decoded::Bound(password)
            } else {
                Decoded::WrongTarget
            }
        }
        // Anything else that looks like one of ours (a JSON object with our marker) is not a
        // plain password, whatever its format number or shape.
        _ if is_marked(&raw) => Decoded::Unrecognized,
        _ => Decoded::Legacy(raw),
    }
}

/// Whether `raw` is a JSON object with a `remotecontrol_secret` member.
fn is_marked(raw: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw)
        .map(|object| {
            let marked = object.contains_key("remotecontrol_secret");
            // The parsed copy may hold the password: wipe its strings before dropping it.
            for (_, mut value) in object {
                wipe(&mut value);
            }
            marked
        })
        .unwrap_or(false)
}

fn wipe(value: &mut serde_json::Value) {
    use zeroize::Zeroize as _;
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe),
        serde_json::Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

fn encode(password: &str, binding: &Binding) -> Result<Zeroizing<String>, String> {
    serde_json::to_string(&PayloadRef { remotecontrol_secret: FORMAT, target: binding, password })
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

fn entry(id: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, id).map_err(|e| format!("keychain unavailable: {e}"))
}

/// The raw entry: `Ok(None)` only when the keychain says there is none. Any other failure is an
/// error, never "no password".
fn get_raw(id: &str) -> Result<Option<Zeroizing<String>>, String> {
    match entry(id)?.get_password() {
        Ok(raw) => Ok(Some(Zeroizing::new(raw))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(format!("cannot read the keychain: {e}")),
    }
}

/// Whether an entry exists under this id (whatever it is bound to).
pub fn exists(id: &str) -> Result<bool, String> {
    get_raw(id).map(|raw| raw.is_some())
}

/// The password saved for this connection's current target.
pub fn get(id: &str, binding: &Binding) -> Result<Saved, String> {
    let Some(raw) = get_raw(id)? else { return Ok(Saved::Missing) };
    Ok(match decode(raw, binding) {
        Decoded::Bound(password) => Saved::Found(password),
        Decoded::Legacy(password) => {
            // Bind it to the target it is being used for now.
            match set(id, &password, binding) {
                Ok(()) => tracing::info!(%id, "saved password bound to its connection's address and account"),
                Err(error) => tracing::warn!(%id, %error, "cannot rewrite the saved password in the new form"),
            }
            Saved::Found(password)
        }
        Decoded::WrongTarget => Saved::WrongTarget,
        Decoded::Unrecognized => {
            tracing::warn!(%id, "saved password is in a form this version does not know; not used");
            Saved::Unrecognized
        }
    })
}

pub fn set(id: &str, password: &str, binding: &Binding) -> Result<(), String> {
    entry(id)?
        .set_password(&encode(password, binding)?)
        .map_err(|e| format!("cannot save the password in the keychain: {e}"))
}

/// Remove the saved password. `Ok(true)` when one was removed, `Ok(false)` when there was none.
pub fn delete(id: &str) -> Result<bool, String> {
    match entry(id)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) => Err(format!("cannot remove the password from the keychain: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    fn connection() -> Connection {
        serde_json::from_str(r#"{"id":"a","name":"Mac","protocol":"vnc","host":"Mac.local","port":5900,"username":"sam"}"#)
            .unwrap()
    }

    #[test]
    fn bound_entries_are_used_only_for_their_target() {
        let c = connection();
        let binding = Binding::of(&c);
        let raw = encode("hunter2", &binding).unwrap();
        assert!(!raw.is_empty());
        assert_eq!(decode(raw.clone(), &binding), Decoded::Bound(z("hunter2")));
        // Host and domain compare without case; the SSH port only counts with the tunnel on.
        let same = Connection { host: "MAC.LOCAL".into(), ..c.clone() };
        assert_eq!(decode(raw.clone(), &Binding::of(&same)), Decoded::Bound(z("hunter2")));
        for other in [
            Connection { host: "10.0.0.66".into(), ..c.clone() },
            Connection { port: 5901, ..c.clone() },
            Connection { protocol: Protocol::Rdp, ..c.clone() },
            Connection { ssh_tunnel: false, ..c.clone() },
            Connection { ssh_port: 2222, ..c.clone() },
            Connection { username: "admin".into(), ..c.clone() },
            Connection { domain: "CORP".into(), ..c.clone() },
        ] {
            assert_eq!(decode(raw.clone(), &Binding::of(&other)), Decoded::WrongTarget, "{other:?}");
        }
        let direct = Connection { ssh_tunnel: false, ..c.clone() };
        let direct_raw = encode("pw", &Binding::of(&direct)).unwrap();
        assert_eq!(decode(direct_raw, &Binding::of(&Connection { ssh_port: 2222, ..direct })), Decoded::Bound(z("pw")));
    }

    #[test]
    fn plain_old_entries_are_legacy() {
        let binding = Binding::of(&connection());
        for raw in ["hunter2", "", "{\"not\":\"ours\"}", "{", "[\"remotecontrol_secret\"]", "\"remotecontrol_secret\""] {
            assert_eq!(decode(z(raw), &binding), Decoded::Legacy(z(raw)), "{raw}");
        }
    }

    #[test]
    fn our_entries_in_an_unknown_form_are_never_plain_passwords() {
        let binding = Binding::of(&connection());
        for raw in [
            r#"{"remotecontrol_secret":2}"#,
            r#"{"remotecontrol_secret":2,"target":{},"password":"hunter2"}"#,
            r#"{"remotecontrol_secret":1,"password":"hunter2"}"#,
            r#"{"remotecontrol_secret":"one","password":"hunter2"}"#,
        ] {
            assert_eq!(decode(z(raw), &binding), Decoded::Unrecognized, "{raw}");
        }
    }
}
