//! macOS: read the status from the Tailscale app's local API, the way its own command line does.
//! Tried before any command line client, because the app's bundled binary does not act as one
//! when another app starts it.
//!
//! The macOS app (standalone or App Store) serves the local API on 127.0.0.1 and leaves the port
//! and a per-boot token where processes of the same user can read them:
//!
//! * standalone ("macsys"): `/Library/Tailscale/ipnport` is a symbolic link whose target is the
//!   port, and `/Library/Tailscale/sameuserproof-<port>` holds the token;
//! * App Store: `~/Library/Group Containers/io.tailscale.ipn.macos/sameuserproof-<port>-<token>`.
//!
//! The request is `GET /localapi/v0/status` with HTTP basic auth (empty user, the token as
//! password) and `Sec-Tailscale: localapi`; the answer is the same JSON as `tailscale status
//! --json`. Only 127.0.0.1 is ever contacted, the port and token must look like a port and a token,
//! the answer is capped like the command's output, and the token is never logged.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// Where the standalone app keeps the port link and token file.
pub const MACSYS_DIR: &str = "/Library/Tailscale";
/// The App Store app's group container, under the user's home folder.
pub const APP_STORE_CONTAINER: &str = "Library/Group Containers/io.tailscale.ipn.macos";
const PROOF_PREFIX: &str = "sameuserproof-";
/// Longest token accepted, and the most directory entries looked at.
const MAX_TOKEN: usize = 256;
const MAX_ENTRIES: usize = 512;
/// Room for the status line and headers on top of the body cap.
const MAX_HEAD: usize = 16 * 1024;

/// Where the local API is listening, and the token it wants.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub port: u16,
    token: String,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").field("port", &self.port).field("token", &"<redacted>").finish()
    }
}

/// Where to look for the port and token.
#[derive(Debug, Clone)]
pub struct Locations {
    pub macsys_dir: PathBuf,
    /// The App Store app's group container, if the home folder is known.
    pub app_store_dir: Option<PathBuf>,
}

impl Locations {
    /// The real macOS locations.
    pub fn macos() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute());
        Locations { macsys_dir: PathBuf::from(MACSYS_DIR), app_store_dir: home.map(|h| h.join(APP_STORE_CONTAINER)) }
    }
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|&p| p != 0)
}

fn valid_token(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_TOKEN && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Find the endpoint: the standalone app's files first, then the App Store app's.
pub fn find(locations: &Locations) -> Option<Endpoint> {
    macsys(&locations.macsys_dir).or_else(|| locations.app_store_dir.as_deref().and_then(app_store))
}

fn macsys(dir: &Path) -> Option<Endpoint> {
    let target = std::fs::read_link(dir.join("ipnport")).ok()?;
    let port_text = target.to_str()?;
    let port = parse_port(port_text)?;
    let proof = dir.join(format!("{PROOF_PREFIX}{port}"));
    // A regular file, read with a cap.
    let meta = std::fs::symlink_metadata(&proof).ok()?;
    if !meta.is_file() || meta.len() > MAX_TOKEN as u64 + 2 {
        return None;
    }
    let token = std::fs::read_to_string(&proof).ok()?.trim().to_owned();
    valid_token(&token).then_some(Endpoint { port, token })
}

fn app_store(dir: &Path) -> Option<Endpoint> {
    let mut best: Option<(std::time::SystemTime, Endpoint)> = None;
    for entry in std::fs::read_dir(dir).ok()?.take(MAX_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(PROOF_PREFIX)) else {
            continue;
        };
        let Some((port_text, token)) = rest.split_once('-') else {
            continue;
        };
        let (Some(port), true) = (parse_port(port_text), valid_token(token)) else {
            continue;
        };
        // The newest proof wins: an old one can outlive a restart of the app.
        let modified = entry.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified > *t) {
            best = Some((modified, Endpoint { port, token: token.to_owned() }));
        }
    }
    best.map(|(_, e)| e)
}

/// Why the local API gave no status.
#[derive(Debug)]
pub enum FetchError {
    Connect(std::io::Error),
    Io(std::io::Error),
    TimedOut,
    TooLarge,
    /// Not an HTTP 200; the status code if one was readable (403: the token was refused).
    Status(Option<u16>),
}

/// `GET /localapi/v0/status` on 127.0.0.1:port; the body of a 200 answer.
pub async fn fetch_status(endpoint: &Endpoint, timeout: Duration, max_body: usize) -> Result<Vec<u8>, FetchError> {
    tokio::time::timeout(timeout, fetch_inner(endpoint, max_body)).await.map_err(|_| FetchError::TimedOut)?
}

async fn fetch_inner(endpoint: &Endpoint, max_body: usize) -> Result<Vec<u8>, FetchError> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, endpoint.port)).await.map_err(FetchError::Connect)?;
    // HTTP/1.0 so the answer is never chunked: the body runs to the end of the connection.
    let request = format!(
        "GET /localapi/v0/status HTTP/1.0\r\nHost: local-tailscaled.sock\r\nAuthorization: Basic {}\r\nSec-Tailscale: localapi\r\nConnection: close\r\n\r\n",
        base64(format!(":{}", endpoint.token).as_bytes())
    );
    stream.write_all(request.as_bytes()).await.map_err(FetchError::Io)?;
    let max = max_body + MAX_HEAD;
    let mut answer = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = stream.read(&mut chunk).await.map_err(FetchError::Io)?;
        if n == 0 {
            break;
        }
        if answer.len() + n > max {
            return Err(FetchError::TooLarge);
        }
        answer.extend_from_slice(&chunk[..n]);
    }
    split_response(&answer).map(<[u8]>::to_vec)
}

/// The body of an HTTP/1.x 200 response.
fn split_response(answer: &[u8]) -> Result<&[u8], FetchError> {
    let head_end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or(FetchError::Status(None))?;
    let status_line = answer[..head_end].split(|&b| b == b'\n').next().unwrap_or_default();
    let status_line = std::str::from_utf8(status_line).map_err(|_| FetchError::Status(None))?;
    let mut parts = status_line.split_whitespace();
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(FetchError::Status(None));
    };
    let code = code.parse::<u16>().ok();
    if !version.starts_with("HTTP/1.") || code != Some(200) {
        return Err(FetchError::Status(code));
    }
    Ok(&answer[head_end + 4..])
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> shift) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("rc-ts-{tag}-{}", hex(&r)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn base64_matches_rfc4648() {
        for (input, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), (":tok", "OnRvaw==")] {
            assert_eq!(base64(input.as_bytes()), want);
        }
    }

    #[test]
    fn ports_and_tokens_are_checked() {
        assert_eq!(parse_port("41112"), Some(41112));
        for bad in ["", "0", "65536", "-1", "12a", "123456", " 80"] {
            assert_eq!(parse_port(bad), None, "{bad:?}");
        }
        assert!(valid_token("abcDEF012_-"));
        assert!(!valid_token(""));
        assert!(!valid_token("has space"));
        assert!(!valid_token("../etc"));
        assert!(!valid_token(&"a".repeat(MAX_TOKEN + 1)));
    }

    #[cfg(unix)]
    #[test]
    fn finds_the_standalone_apps_files() {
        let dir = temp_dir("macsys");
        std::os::unix::fs::symlink("41112", dir.join("ipnport")).unwrap();
        std::fs::write(dir.join("sameuserproof-41112"), "s3cretToken\n").unwrap();
        let found = find(&Locations { macsys_dir: dir.clone(), app_store_dir: None }).unwrap();
        assert_eq!(found, Endpoint { port: 41112, token: "s3cretToken".into() });
        assert!(!format!("{found:?}").contains("s3cret"), "the token is never printed");
        // A link that isn't a port, or a token that isn't a token, finds nothing.
        std::fs::write(dir.join("sameuserproof-41112"), "bad token").unwrap();
        assert!(find(&Locations { macsys_dir: dir.clone(), app_store_dir: None }).is_none());
        std::fs::remove_file(dir.join("ipnport")).unwrap();
        std::os::unix::fs::symlink("../../etc/passwd", dir.join("ipnport")).unwrap();
        assert!(find(&Locations { macsys_dir: dir.clone(), app_store_dir: None }).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn finds_the_app_store_apps_proof() {
        let dir = temp_dir("appstore");
        for name in ["unrelated.txt", "sameuserproof-notaport-abc", "sameuserproof-5000-bad token", "sameuserproof-41113-tok123"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        let none = temp_dir("none");
        let found = find(&Locations { macsys_dir: none.clone(), app_store_dir: Some(dir.clone()) }).unwrap();
        assert_eq!(found, Endpoint { port: 41113, token: "tok123".into() });
        assert!(find(&Locations { macsys_dir: none.clone(), app_store_dir: None }).is_none());
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(none).unwrap();
    }

    /// A one-shot local API on 127.0.0.1 that checks the request and answers `reply`.
    async fn mock(reply: &'static [u8]) -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            s.write_all(reply).await.unwrap();
            String::from_utf8(req).unwrap()
        });
        (port, task)
    }

    #[tokio::test]
    async fn fetches_the_status_with_the_token() {
        let (port, server) = mock(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"BackendState\":\"Running\"}").await;
        let endpoint = Endpoint { port, token: "tok".into() };
        let body = fetch_status(&endpoint, Duration::from_secs(3), 1024).await.unwrap();
        assert_eq!(body, b"{\"BackendState\":\"Running\"}");
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /localapi/v0/status HTTP/1.0\r\n"));
        assert!(request.contains("\r\nAuthorization: Basic OnRvaw==\r\n"));
        assert!(request.contains("\r\nSec-Tailscale: localapi\r\n"));
    }

    #[tokio::test]
    async fn refusals_and_oversized_answers_are_errors() {
        let (port, _server) = mock(b"HTTP/1.0 403 Forbidden\r\n\r\ndenied").await;
        let err = fetch_status(&Endpoint { port, token: "x".into() }, Duration::from_secs(3), 1024).await.unwrap_err();
        assert!(matches!(err, FetchError::Status(Some(403))), "{err:?}");

        static BIG: [u8; 40 * 1024] = [b'a'; 40 * 1024];
        let (port, _server) = mock(&BIG).await;
        let err = fetch_status(&Endpoint { port, token: "x".into() }, Duration::from_secs(3), 1024).await.unwrap_err();
        assert!(matches!(err, FetchError::TooLarge), "{err:?}");

        assert!(matches!(split_response(b"garbage"), Err(FetchError::Status(None))));
        assert!(matches!(split_response(b"SSH-2.0 x\r\n\r\n"), Err(FetchError::Status(None))));
    }
}
