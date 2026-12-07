//! "Find computers": the saved subnets (subnets.json in the config directory), the private
//! networks this computer is on, and on-demand scans of them. Nothing here runs unless the user
//! presses Scan.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use rc_discover::{CancelToken, Cidr};
use serde::{Deserialize, Serialize};

use crate::private_fs;

/// At most this many saved subnets.
pub const MAX_SUBNETS: usize = 64;
/// Labels are cut to this many characters.
pub const MAX_LABEL_CHARS: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subnet {
    /// Empty string when new; assigned on save.
    pub id: String,
    /// CIDR, e.g. "10.0.0.0/24". Normalized on save.
    pub cidr: String,
    #[serde(default)]
    pub label: String,
    /// The user confirmed that this public (non-private) range is their own network.
    #[serde(default)]
    pub allow_public: bool,
}

pub struct SubnetStore {
    path: PathBuf,
    subnets: Vec<Subnet>,
    /// Why the file could not be read. Set, the list is never saved, so the file isn't overwritten.
    unreadable: Option<String>,
}

impl SubnetStore {
    /// A missing file is an empty list. Entries that are unreadable or fail the checks are kept
    /// aside (see [`private_fs::read_list`]); a file that cannot be read at all is never saved over.
    pub fn load(path: PathBuf) -> Self {
        // Whatever is on disk passes the same checks as what the UI sends.
        let (subnets, unreadable) = match private_fs::read_list(&path, "subnets", |s: Subnet| validate_one(s).ok()) {
            Ok(list) => (list.into_iter().take(MAX_SUBNETS).collect(), None),
            Err(why) => (Vec::new(), Some(why)),
        };
        Self { path, subnets, unreadable }
    }

    pub fn list(&self) -> Vec<Subnet> {
        self.subnets.clone()
    }

    /// Validate and replace the whole list.
    pub fn replace(&mut self, incoming: Vec<Subnet>) -> Result<Vec<Subnet>, String> {
        if let Some(why) = &self.unreadable {
            return Err(format!("Couldn't read your saved subnets file ({why}); not saving so it isn't overwritten."));
        }
        let list = validate(incoming)?;
        let json = serde_json::to_vec_pretty(&list).map_err(|e| e.to_string())?;
        private_fs::write_atomic(&self.path, &json)?;
        self.subnets = list.clone();
        Ok(list)
    }
}

fn clean_label(label: &str) -> String {
    let label: String = label.chars().filter(|c| !rc_discover::is_unsafe_char(*c)).take(MAX_LABEL_CHARS).collect();
    label.trim().to_owned()
}

fn valid_id(id: &str) -> bool {
    id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn validate_one(subnet: Subnet) -> Result<Subnet, String> {
    let cidr = Cidr::parse(&subnet.cidr).map_err(|e| e.to_string())?;
    let id = if subnet.id.is_empty() || !valid_id(&subnet.id) {
        uuid::Uuid::new_v4().to_string()
    } else {
        subnet.id
    };
    Ok(Subnet {
        id,
        cidr: cidr.to_string(),
        label: clean_label(&subnet.label),
        // Only meaningful for public ranges.
        allow_public: subnet.allow_public && !cidr.is_private(),
    })
}

/// The list as it will be saved, or a message naming the first problem.
pub fn validate(incoming: Vec<Subnet>) -> Result<Vec<Subnet>, String> {
    if incoming.len() > MAX_SUBNETS {
        return Err(format!("At most {MAX_SUBNETS} subnets can be saved."));
    }
    let mut out: Vec<Subnet> = Vec::with_capacity(incoming.len());
    for subnet in incoming {
        let shown = subnet.cidr.trim().chars().take(40).collect::<String>();
        let mut subnet = validate_one(subnet).map_err(|e| format!("{shown}: {e}"))?;
        if out.iter().any(|s| s.cidr == subnet.cidr) {
            return Err(format!("{} is in the list twice.", subnet.cidr));
        }
        if out.iter().any(|s| s.id == subnet.id) {
            subnet.id = uuid::Uuid::new_v4().to_string();
        }
        out.push(subnet);
    }
    Ok(out)
}

/// The networks to scan for the chosen saved subnets, after every safety check.
pub fn scan_plan(saved: &[Subnet], ids: &[String]) -> Result<Vec<Cidr>, String> {
    if ids.is_empty() {
        return Err("Choose at least one subnet to scan.".into());
    }
    let mut plan = Vec::new();
    for id in ids {
        let subnet = saved
            .iter()
            .find(|s| &s.id == id)
            .ok_or("A chosen subnet is no longer in the list. Reload and try again.")?;
        let cidr = Cidr::parse(&subnet.cidr).map_err(|e| format!("{}: {e}", subnet.cidr))?;
        if !cidr.is_private() && !subnet.allow_public {
            return Err(format!(
                "{cidr} is a public address range. Edit it and confirm it is your own network before scanning it."
            ));
        }
        if !plan.contains(&cidr) {
            plan.push(cidr);
        }
    }
    Ok(plan)
}

// ── This computer's networks ─────────────────────────────────────────────────────────────────

/// At most this many local networks are offered (and accepted back from the UI).
pub const MAX_LOCAL_NETWORKS: usize = 16;
/// Interface names are cut to this many characters.
pub const MAX_INTERFACE_CHARS: usize = 64;
/// A network larger than this (more than 1,024 addresses) is narrowed to the /24 around this
/// computer, so one click never sweeps a /16.
pub const LOCAL_MAX_PREFIX: u8 = rc_discover::WARN_PREFIX;

/// A private network this computer is on, offered for "Scan local network".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalNetwork {
    /// The interface's name as the OS shows it ("Ethernet", "en0"), cleaned for display.
    pub interface: String,
    /// This computer's address on it.
    pub address: String,
    /// What a scan covers, e.g. "10.0.0.0/24". The UI sends this back to start a scan.
    pub cidr: String,
    /// The interface's whole network, e.g. "10.0.0.0/16"; the same as `cidr` unless narrowed.
    pub full_cidr: String,
    /// The network was larger than a /22, so `cidr` is only the /24 containing `address`.
    pub narrowed: bool,
}

/// One IPv4 address of a network interface, as the OS reports it.
#[derive(Debug, Clone)]
pub struct InterfaceAddr {
    pub name: String,
    pub addr: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub up: bool,
}

/// RFC 1918 only: 10/8, 172.16/12, 192.168/16. Loopback, link-local, Tailscale / CGNAT
/// (100.64/10, which has its own source) and public addresses are never offered.
fn is_lan_address(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn clean_interface_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !rc_discover::is_unsafe_char(*c)).take(MAX_INTERFACE_CHARS).collect();
    let name = name.trim();
    if name.is_empty() {
        "Unnamed interface".to_owned()
    } else {
        name.to_owned()
    }
}

/// The networks to offer, from a list of interface addresses: up interfaces with an RFC 1918
/// address and a contiguous netmask, narrowed to a /24 when larger than a /22, without
/// duplicates (the first interface keeps a network) and without /32s (nothing else is on them).
/// Pure, so it is tested with made-up interfaces.
pub fn local_networks_from(interfaces: impl IntoIterator<Item = InterfaceAddr>) -> Vec<LocalNetwork> {
    let mut out: Vec<LocalNetwork> = Vec::new();
    for iface in interfaces {
        if out.len() >= MAX_LOCAL_NETWORKS {
            break;
        }
        if !iface.up || !is_lan_address(iface.addr) {
            continue;
        }
        let mask = u32::from(iface.netmask);
        let prefix = mask.leading_ones();
        // A netmask with holes is not a network we can describe as a CIDR.
        if mask.count_ones() != prefix || prefix >= 32 {
            continue;
        }
        let prefix = prefix as u8;
        let full = Ipv4Addr::from(u32::from(iface.addr) & mask);
        let full_cidr = format!("{full}/{prefix}");
        let narrowed = prefix < LOCAL_MAX_PREFIX;
        let scan_prefix = if narrowed { 24 } else { prefix };
        // Built by the same parser as saved subnets, so every limit there applies here too.
        let Ok(cidr) = Cidr::parse(&format!("{}/{scan_prefix}", iface.addr)) else { continue };
        let cidr = cidr.to_string();
        if out.iter().any(|n| n.cidr == cidr) {
            continue;
        }
        out.push(LocalNetwork {
            interface: clean_interface_name(&iface.name),
            address: iface.addr.to_string(),
            cidr,
            full_cidr,
            narrowed,
        });
    }
    out
}

/// This computer's IPv4 interface addresses, read from the OS (getifaddrs on macOS and Linux,
/// GetAdaptersAddresses on Windows).
fn interface_addrs() -> Result<Vec<InterfaceAddr>, String> {
    let list = if_addrs::get_if_addrs().map_err(|e| format!("Couldn't read this computer's network interfaces: {e}"))?;
    Ok(list
        .into_iter()
        .filter_map(|iface| {
            let up = iface.is_oper_up();
            match iface.addr {
                if_addrs::IfAddr::V4(v4) => Some(InterfaceAddr { name: iface.name, addr: v4.ip, netmask: v4.netmask, up }),
                // IPv6 networks are far too large to sweep.
                if_addrs::IfAddr::V6(_) => None,
            }
        })
        .collect())
}

/// The private networks this computer is on right now.
pub fn local_networks() -> Result<Vec<LocalNetwork>, String> {
    Ok(local_networks_from(interface_addrs()?))
}

/// The networks to scan for the CIDRs the UI chose. Each must be exactly the `cidr` of one of the
/// networks offered now (`offered`, read again for this call); the UI's text is only a key, and
/// the plan is built from the offered network. Also returns this computer's addresses on them,
/// which are left out of the scan.
pub fn local_scan_plan(offered: &[LocalNetwork], chosen: &[String]) -> Result<(Vec<Cidr>, Vec<Ipv4Addr>), String> {
    if chosen.is_empty() {
        return Err("Choose at least one network to scan.".into());
    }
    if chosen.len() > MAX_LOCAL_NETWORKS {
        return Err("Too many networks chosen.".into());
    }
    let mut plan = Vec::new();
    let mut own = Vec::new();
    for text in chosen {
        let Some(network) = offered.iter().find(|n| &n.cidr == text) else {
            let shown: String = text.chars().filter(|c| !rc_discover::is_unsafe_char(*c)).take(40).collect();
            return Err(format!(
                "{} is not one of this computer's networks any more. Press Scan local network again.",
                shown.trim()
            ));
        };
        let cidr = Cidr::parse(&network.cidr).map_err(|e| format!("{}: {e}", network.cidr))?;
        // Belt and braces: what was offered passed these checks already.
        if !is_lan_address(cidr.network()) || cidr.prefix() < LOCAL_MAX_PREFIX {
            return Err(format!("{cidr} is not a private network RemoteControl can scan."));
        }
        if !plan.contains(&cidr) {
            plan.push(cidr);
        }
        if let Ok(address) = network.address.parse::<Ipv4Addr>() {
            if !own.contains(&address) {
                own.push(address);
            }
        }
    }
    Ok((plan, own))
}

/// The scan that is running, if any. One at a time.
pub struct RunningScan {
    pub id: String,
    pub cancel: CancelToken,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subnet(cidr: &str) -> Subnet {
        Subnet { id: String::new(), cidr: cidr.into(), label: "Office VLAN".into(), allow_public: false }
    }

    #[test]
    fn validation_normalizes_and_refuses() {
        let list = validate(vec![subnet("10.0.0.9/24"), Subnet { label: " a\u{7}b ".into(), ..subnet("192.0.2.0/24") }]).unwrap();
        assert_eq!(list[0].cidr, "10.0.0.0/24");
        assert!(!list[0].id.is_empty());
        assert_eq!(list[1].label, "ab");
        let spoofed = validate(vec![Subnet { label: "Lab\u{202E}\u{200B}\u{2066} VLAN\u{FEFF}".into(), ..subnet("10.0.2.0/24") }]).unwrap();
        assert_eq!(spoofed[0].label, "Lab VLAN");
        assert!(validate(vec![subnet("10.0.0.0/8")]).unwrap_err().contains("/16"));
        assert!(validate(vec![subnet("10.0.0.0/24"), subnet("10.0.0.1/24")]).unwrap_err().contains("twice"));
        assert!(validate(vec![subnet("fd00::/64")]).unwrap_err().contains("IPv6"));
        assert!(validate(vec![subnet("10.0.0.0/32"); MAX_SUBNETS + 1]).is_err());
        let long = validate(vec![Subnet { label: "x".repeat(500), ..subnet("10.0.0.0/24") }]).unwrap();
        assert_eq!(long[0].label.len(), MAX_LABEL_CHARS);
        // Ids from the UI are kept only when they look like ours.
        let kept = validate(vec![Subnet { id: "abc-123".into(), ..subnet("10.0.0.0/24") }]).unwrap();
        assert_eq!(kept[0].id, "abc-123");
        let replaced = validate(vec![Subnet { id: "<script>".into(), ..subnet("10.0.0.0/24") }]).unwrap();
        assert_ne!(replaced[0].id, "<script>");
    }

    #[test]
    fn public_ranges_need_confirmation() {
        let saved = validate(vec![
            Subnet { id: "a".into(), ..subnet("10.0.0.0/24") },
            Subnet { id: "b".into(), ..subnet("192.0.2.0/24") },
            Subnet { id: "c".into(), allow_public: true, ..subnet("198.51.100.0/24") },
            Subnet { id: "d".into(), allow_public: true, ..subnet("10.1.0.0/24") },
        ])
        .unwrap();
        assert!(!saved[3].allow_public, "the flag is dropped for private ranges");
        assert_eq!(scan_plan(&saved, &["a".into()]).unwrap().len(), 1);
        assert!(scan_plan(&saved, &["a".into(), "b".into()]).unwrap_err().contains("public"));
        assert_eq!(scan_plan(&saved, &["c".into(), "a".into(), "a".into()]).unwrap().len(), 2);
        assert!(scan_plan(&saved, &["zzz".into()]).is_err());
        assert!(scan_plan(&saved, &[]).is_err());
    }

    fn iface(name: &str, addr: &str, netmask: &str, up: bool) -> InterfaceAddr {
        InterfaceAddr { name: name.into(), addr: addr.parse().unwrap(), netmask: netmask.parse().unwrap(), up }
    }

    #[test]
    fn offers_only_private_lan_networks_of_up_interfaces() {
        let networks = local_networks_from(vec![
            iface("lo", "127.0.0.1", "255.0.0.0", true),
            iface("Ethernet", "10.0.0.15", "255.255.255.0", true),
            iface("Link-local", "169.254.10.2", "255.255.0.0", true),
            iface("Tailscale", "100.64.0.7", "255.192.0.0", true),
            iface("Public", "198.51.100.4", "255.255.255.0", true),
            iface("Wi-Fi (down)", "192.168.0.20", "255.255.255.0", false),
            iface("Docker", "172.17.0.1", "255.255.0.0", true),
            iface("Not 172.16/12", "172.32.0.1", "255.255.255.0", true),
            iface("Odd mask", "192.168.0.30", "255.0.255.0", true),
            iface("VPN host route", "10.0.5.1", "255.255.255.255", true),
            iface("Point-to-point", "10.0.6.0", "255.255.255.254", true),
        ]);
        let cidrs: Vec<&str> = networks.iter().map(|n| n.cidr.as_str()).collect();
        assert_eq!(cidrs, ["10.0.0.0/24", "172.17.0.0/24", "10.0.6.0/31"]);
        assert_eq!(
            networks[0],
            LocalNetwork {
                interface: "Ethernet".into(),
                address: "10.0.0.15".into(),
                cidr: "10.0.0.0/24".into(),
                full_cidr: "10.0.0.0/24".into(),
                narrowed: false,
            }
        );
    }

    #[test]
    fn large_networks_are_narrowed_to_the_24_around_this_computer() {
        let networks = local_networks_from(vec![
            iface("Ethernet", "10.0.7.15", "255.255.0.0", true),
            iface("Office", "192.168.4.9", "255.255.252.0", true),
            iface("Huge", "10.200.3.4", "255.0.0.0", true),
            iface("Wider than its block", "192.168.9.9", "254.0.0.0", true),
        ]);
        assert_eq!(networks[0].cidr, "10.0.7.0/24");
        assert_eq!(networks[0].full_cidr, "10.0.0.0/16");
        assert!(networks[0].narrowed);
        // A /22 is the largest network scanned whole.
        assert_eq!(networks[1].cidr, "192.168.4.0/22");
        assert!(!networks[1].narrowed);
        assert_eq!(networks[2].cidr, "10.200.3.0/24");
        assert_eq!(networks[2].full_cidr, "10.0.0.0/8");
        assert_eq!(networks[3].cidr, "192.168.9.0/24");
        assert_eq!(networks[3].full_cidr, "192.0.0.0/7");
        assert!(networks.iter().all(|n| Cidr::parse(&n.cidr).unwrap().prefix() >= LOCAL_MAX_PREFIX));
    }

    #[test]
    fn local_networks_are_deduplicated_cleaned_and_capped() {
        let networks = local_networks_from(vec![
            iface("Ethernet\u{202E}\u{7}", "10.0.0.15", "255.255.255.0", true),
            iface("Wi-Fi", "10.0.0.16", "255.255.255.0", true),
            iface("Bridge", "10.0.0.17", "255.255.0.0", true),
            iface("\u{200B} ", "192.168.0.2", "255.255.255.0", true),
            iface(&"x".repeat(500), "192.168.1.2", "255.255.255.0", true),
        ]);
        let cidrs: Vec<&str> = networks.iter().map(|n| n.cidr.as_str()).collect();
        assert_eq!(cidrs, ["10.0.0.0/24", "192.168.0.0/24", "192.168.1.0/24"]);
        assert_eq!(networks[0].interface, "Ethernet");
        assert_eq!(networks[0].address, "10.0.0.15", "the first interface keeps the network");
        assert_eq!(networks[1].interface, "Unnamed interface");
        assert_eq!(networks[2].interface.chars().count(), MAX_INTERFACE_CHARS);
        let many = local_networks_from((0..100).map(|i| iface("eth", &format!("10.0.{i}.1"), "255.255.255.0", true)));
        assert_eq!(many.len(), MAX_LOCAL_NETWORKS);
    }

    #[test]
    fn a_local_scan_takes_only_networks_offered_now() {
        let offered = local_networks_from(vec![
            iface("Ethernet", "10.0.0.15", "255.255.0.0", true),
            iface("Wi-Fi", "192.168.0.20", "255.255.255.0", true),
        ]);
        let chosen = ["10.0.0.0/24".to_owned(), "192.168.0.0/24".to_owned(), "10.0.0.0/24".to_owned()];
        let (plan, own) = local_scan_plan(&offered, &chosen).unwrap();
        assert_eq!(plan.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.0.0.0/24", "192.168.0.0/24"]);
        assert_eq!(own, [Ipv4Addr::new(10, 0, 0, 15), Ipv4Addr::new(192, 168, 0, 20)]);
        // The whole network behind a narrowed one, another spelling, other ranges: all refused.
        for bad in [
            "10.0.0.0/16",
            "10.0.0.5/24",
            " 10.0.0.0/24",
            "10.0.1.0/24",
            "192.168.0.0/16",
            "8.8.8.0/24",
            "0.0.0.0/0",
            "fd00::/64",
            "",
            "<b>x</b>\u{202E}",
        ] {
            let error = local_scan_plan(&offered, &[bad.into()]).unwrap_err();
            assert!(error.contains("not one of this computer's networks"), "{bad}: {error}");
            assert!(!error.contains('\u{202E}'));
        }
        assert!(local_scan_plan(&offered, &[]).is_err());
        assert!(local_scan_plan(&[], &["10.0.0.0/24".into()]).is_err());
        let too_many = vec!["10.0.0.0/24".to_owned(); MAX_LOCAL_NETWORKS + 1];
        assert!(local_scan_plan(&offered, &too_many).unwrap_err().contains("Too many"));
        // Even a tampered offer can't widen a scan past the local limits.
        let tampered = vec![LocalNetwork { cidr: "10.0.0.0/16".into(), ..offered[0].clone() }];
        assert!(local_scan_plan(&tampered, &["10.0.0.0/16".into()]).is_err());
        let public = vec![LocalNetwork { cidr: "198.51.100.0/24".into(), ..offered[0].clone() }];
        assert!(local_scan_plan(&public, &["198.51.100.0/24".into()]).is_err());
    }

    #[test]
    fn saved_list_round_trips_privately() {
        let dir = std::env::temp_dir().join(format!("rc-subnets-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("subnets.json");
        let mut store = SubnetStore::load(path.clone());
        assert!(store.list().is_empty());
        let saved = store.replace(vec![subnet("10.0.0.0/24")]).unwrap();
        assert!(store.replace(vec![subnet("bad")]).is_err());
        assert_eq!(SubnetStore::load(path.clone()).list(), saved);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_saved_subnets_are_kept_aside_and_an_unreadable_file_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("rc-subnets-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        private_fs::create_dir(&dir).unwrap();
        let path = dir.join("subnets.json");
        std::fs::write(&path, br#"[{"id":"a","cidr":"10.0.0.0/24"},{"id":"b","cidr":"not a range"},7]"#).unwrap();
        let store = SubnetStore::load(path.clone());
        assert_eq!(store.list().len(), 1);
        let backup = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("subnets.json.corrupt-"))
            .expect("leftovers kept");
        let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(backup).unwrap()).unwrap();
        assert_eq!(kept.as_array().unwrap().len(), 2);

        let blocked = dir.join("blocked.json");
        std::fs::create_dir(&blocked).unwrap();
        let mut store = SubnetStore::load(blocked.clone());
        let error = store.replace(vec![subnet("10.0.0.0/24")]).unwrap_err();
        assert!(error.contains("not saving so it isn't overwritten"), "{error}");
        assert!(blocked.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
