//! Saved connections, kept as JSON in the app's config directory. No secrets live here.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::private_fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Rdp,
    Vnc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "yes")]
    pub nla: bool,
    #[serde(default = "yes")]
    pub ssh_tunnel: bool,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    #[serde(default)]
    pub pinned_identity: Option<String>,
    /// Pass clipboard text both ways during a session. Connections saved before this setting
    /// existed keep sharing.
    #[serde(default = "yes")]
    pub share_clipboard: bool,
    /// Mac without the SSH tunnel: let a Mac that does not offer Apple's verified (SRP) sign-in
    /// sign in the older way (encrypted, but the Mac is not verified). Off by default.
    #[serde(default)]
    pub allow_older_mac_sign_in: bool,
    /// This Mac has signed in with SRP before, so `allow_older_mac_sign_in` is ignored for it.
    /// Set by the backend after such a sign-in; like the pin, never taken from the UI and dropped
    /// when the connection is pointed at another machine.
    #[serde(default)]
    pub srp_seen: bool,
}

impl Connection {
    /// Whether both point at the same machine and service: the pinned identity belongs to that,
    /// and so does a saved password. Kept in step with `pinnedIdentityAfterEdit` in app/src/state.ts.
    pub fn same_target(&self, other: &Connection) -> bool {
        self.protocol == other.protocol
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
            && self.ssh_tunnel == other.ssh_tunnel
            && (!self.ssh_tunnel || self.ssh_port == other.ssh_port)
    }

    /// Whether both reach the same service on the same machine, however they get there (with or
    /// without the SSH tunnel). What the backend learned about the machine's own sign-in
    /// (`srp_seen`) belongs to this, so switching the tunnel never forgets it. Kept in step with
    /// `sameService` in app/src/state.ts.
    pub fn same_service(&self, other: &Connection) -> bool {
        self.protocol == other.protocol && self.host.eq_ignore_ascii_case(&other.host) && self.port == other.port
    }

    /// Whether both sign in as the same account (a saved password belongs to it).
    pub fn same_account(&self, other: &Connection) -> bool {
        self.username == other.username && self.domain.eq_ignore_ascii_case(&other.domain)
    }
}

fn yes() -> bool {
    true
}

fn default_ssh_port() -> u16 {
    22
}

pub struct Store {
    path: PathBuf,
    connections: Vec<Connection>,
    /// Why the file could not be read. Set, the store never saves, so the file isn't overwritten.
    unreadable: Option<String>,
}

impl Store {
    /// Load the store; a missing file is an empty store. Unreadable entries are kept aside (see
    /// [`private_fs::read_list`]); a file that cannot be read at all makes the store read-only.
    pub fn load(path: PathBuf) -> Self {
        let (connections, unreadable) = match private_fs::read_list(&path, "connections", Some::<Connection>) {
            Ok(list) => (list, None),
            Err(why) => (Vec::new(), Some(why)),
        };
        Self { path, connections, unreadable }
    }

    /// Why saving is refused, if it is: the file could not be read at startup.
    pub fn unreadable_message(&self) -> Option<String> {
        self.unreadable.as_ref().map(|why| {
            format!("Couldn't read your saved connections file ({why}); not saving so it isn't overwritten.")
        })
    }

    pub fn list(&self) -> Vec<Connection> {
        self.connections.clone()
    }

    pub fn get(&self, id: &str) -> Option<Connection> {
        self.connections.iter().find(|c| c.id == id).cloned()
    }

    /// Insert or replace by id.
    pub fn upsert(&mut self, connection: Connection) -> Result<(), String> {
        self.change(|list| match list.iter_mut().find(|c| c.id == connection.id) {
            Some(existing) => *existing = connection,
            None => list.push(connection),
        })
    }

    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        self.change(|list| list.retain(|c| c.id != id))
    }

    pub fn set_pin(&mut self, id: &str, pin: Option<String>) -> Result<(), String> {
        if self.get(id).is_none() {
            return Ok(());
        }
        self.change(|list| {
            if let Some(connection) = list.iter_mut().find(|c| c.id == id) {
                connection.pinned_identity = pin;
            }
        })
    }

    pub fn set_srp_seen(&mut self, id: &str) -> Result<(), String> {
        if self.get(id).is_none() {
            return Ok(());
        }
        self.change(|list| {
            if let Some(connection) = list.iter_mut().find(|c| c.id == id) {
                connection.srp_seen = true;
            }
        })
    }

    /// Apply `edit` to a copy and keep it only once it is on disk: a refused or failed save
    /// leaves what the app uses exactly as it was.
    fn change(&mut self, edit: impl FnOnce(&mut Vec<Connection>)) -> Result<(), String> {
        let mut next = self.connections.clone();
        edit(&mut next);
        self.save(&next)?;
        self.connections = next;
        Ok(())
    }

    fn save(&self, connections: &[Connection]) -> Result<(), String> {
        if let Some(message) = self.unreadable_message() {
            tracing::error!("{message}");
            return Err(message);
        }
        let json = serde_json::to_vec_pretty(connections).map_err(|e| e.to_string())?;
        private_fs::write_atomic(&self.path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: &str) -> Connection {
        Connection {
            id: id.into(),
            name: "Office PC".into(),
            protocol: Protocol::Rdp,
            host: "10.0.0.5".into(),
            port: 3389,
            username: "nick".into(),
            domain: String::new(),
            nla: true,
            ssh_tunnel: true,
            ssh_port: 22,
            pinned_identity: None,
            share_clipboard: true,
            allow_older_mac_sign_in: false,
            srp_seen: false,
        }
    }

    #[test]
    fn round_trips_and_pins() {
        let dir = std::env::temp_dir().join(format!("rc-store-test-{}", std::process::id()));
        let path = dir.join("connections.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut store = Store::load(path.clone());
        assert!(store.list().is_empty());
        store.upsert(sample("a")).unwrap();
        store.upsert(sample("b")).unwrap();
        store.set_pin("a", Some("abc".into())).unwrap();
        store.set_srp_seen("a").unwrap();
        store.remove("b").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600, "connections.json is private");
            assert_eq!(mode(&dir), 0o700, "its directory is private");
        }

        let reloaded = Store::load(path);
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.get("a").unwrap().pinned_identity.as_deref(), Some("abc"));
        assert!(reloaded.get("a").unwrap().srp_seen);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_entries_are_kept_aside_and_an_unreadable_file_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("rc-store-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        private_fs::create_dir(&dir).unwrap();
        let path = dir.join("connections.json");
        let good = serde_json::to_value(sample("good")).unwrap();
        let json = serde_json::json!([good, {"id": "broken", "protocol": "telnet"}]);
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let mut store = Store::load(path.clone());
        assert_eq!(store.list().len(), 1);
        assert!(store.unreadable_message().is_none());
        store.upsert(sample("other")).unwrap();
        let backup = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("connections.json.corrupt-"))
            .expect("leftovers kept");
        assert!(std::fs::read_to_string(backup).unwrap().contains("telnet"));
        // The bad entry left the file, so loading again makes no second backup.
        let backups = |dir: &std::path::Path| {
            std::fs::read_dir(dir)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("connections.json.corrupt-"))
                .count()
        };
        assert_eq!(Store::load(path.clone()).list().len(), 2);
        assert_eq!(backups(&dir), 1);

        // A path that cannot be read as a file: read-only, saves refused, nothing written.
        let blocked = dir.join("blocked.json");
        std::fs::create_dir(&blocked).unwrap();
        let mut store = Store::load(blocked.clone());
        let error = store.upsert(sample("x")).unwrap_err();
        assert!(error.contains("not saving so it isn't overwritten"), "{error}");
        assert!(store.list().is_empty(), "a refused save changes nothing in memory either");
        assert!(store.unreadable_message().is_some());
        assert!(blocked.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_files_without_new_fields_still_load() {
        let json = r#"[{"id":"x","name":"Mac","protocol":"vnc","host":"mac.local","port":5900}]"#;
        let list: Vec<Connection> = serde_json::from_str(json).unwrap();
        assert!(list[0].ssh_tunnel && list[0].nla && list[0].share_clipboard);
        assert!(!list[0].allow_older_mac_sign_in && !list[0].srp_seen);
        assert_eq!(list[0].ssh_port, 22);
    }

    #[test]
    fn target_and_account_comparisons() {
        let a = sample("a");
        assert!(a.same_target(&Connection { host: "10.0.0.5".into(), name: "x".into(), ..a.clone() }));
        assert!(!a.same_target(&Connection { host: "PC.local".into(), ..a.clone() }));
        let named = Connection { host: "pc.LOCAL".into(), ..a.clone() };
        assert!(named.same_target(&Connection { host: "PC.local".into(), ..a.clone() }));
        assert!(!a.same_target(&Connection { port: 3390, ..a.clone() }));
        assert!(!a.same_target(&Connection { protocol: Protocol::Vnc, ..a.clone() }));
        assert!(!a.same_target(&Connection { ssh_tunnel: false, ..a.clone() }));
        assert!(!a.same_target(&Connection { ssh_port: 2222, ..a.clone() }));
        // The SSH port only matters while the tunnel is on.
        let direct = Connection { ssh_tunnel: false, ..a.clone() };
        assert!(direct.same_target(&Connection { ssh_port: 2222, ..direct.clone() }));

        assert!(a.same_account(&Connection { name: "y".into(), ..a.clone() }));
        assert!(!a.same_account(&Connection { username: "other".into(), ..a.clone() }));
        assert!(!a.same_account(&Connection { domain: "CORP".into(), ..a.clone() }));

        // The service ignores how it is reached (the tunnel and its port).
        assert!(a.same_service(&Connection { ssh_tunnel: false, ssh_port: 2222, ..a.clone() }));
        assert!(a.same_service(&Connection { host: "10.0.0.5".into(), name: "z".into(), ..a.clone() }));
        assert!(named.same_service(&Connection { host: "PC.local".into(), ..a.clone() }));
        assert!(!a.same_service(&Connection { host: "10.0.0.6".into(), ..a.clone() }));
        assert!(!a.same_service(&Connection { port: 3390, ..a.clone() }));
        assert!(!a.same_service(&Connection { protocol: Protocol::Vnc, ..a.clone() }));
    }
}
