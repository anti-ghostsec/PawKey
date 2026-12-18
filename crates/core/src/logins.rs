//! Saved passwords: a label, the site's address, the username and the
//! password, kept in the vault next to the two-factor accounts. The
//! Passwords tab works like Wisp's: click one to copy its password.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::totp::new_uid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Login {
    /// What the list shows first ("Bank", "Work email").
    pub label: String,
    /// The site's address, as typed or tidied by [`tidy_address`].
    pub address: String,
    pub username: String,
    pub password: String,
    pub uid: String,
}

impl Login {
    /// A login; the label falls back to the address's host.
    pub fn new(label: &str, address: &str, username: &str, password: &str) -> Result<Login, String> {
        if password.is_empty() {
            return Err("The password can't be empty.".into());
        }
        let address = tidy_address(address);
        let label = match label.trim() {
            "" => host(&address).to_string(),
            l => l.to_string(),
        };
        if label.is_empty() {
            return Err("Give it a label or an address, so you can tell it apart.".into());
        }
        Ok(Login { label, address, username: username.trim().to_string(), password: password.to_string(), uid: new_uid() })
    }

    /// Lower case, for the search box.
    pub fn haystack(&self) -> String {
        format!("{} {} {}", self.label, self.address, self.username).to_lowercase()
    }
}

/// `example.com` → `https://example.com`; a local server gets `http://`.
/// Anything with a scheme, or empty, is left as it is.
pub fn tidy_address(text: &str) -> String {
    let t = text.trim();
    if t.is_empty() || t.contains("://") {
        return t.to_string();
    }
    let h = t.split(['/', ':']).next().unwrap_or("").to_ascii_lowercase();
    let local =
        h == "localhost" || h.ends_with(".localhost") || h.ends_with(".test") || h.parse::<std::net::Ipv4Addr>().is_ok() || t.starts_with('[');
    format!("{}{t}", if local { "http://" } else { "https://" })
}

/// The host of an address (`https://www.example.com/login` → `www.example.com`).
pub fn host(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit_once('@').map_or(authority, |(_, h)| h)
}

/// Whether an address may be handed to the system to open: web pages only.
pub fn openable(address: &str) -> bool {
    let a = address.to_ascii_lowercase();
    (a.starts_with("https://") || a.starts_with("http://")) && !host(address).is_empty()
}

/// 20 random characters from letters, digits and a few symbols, as Wisp's
/// "Generate" makes them (no 0/O, 1/l/I to mix up).
pub fn generate_password() -> Zeroizing<String> {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#$%*?";
    let limit = 256 - (256 % CHARS.len());
    let mut out = Zeroizing::new(String::with_capacity(20));
    let mut bytes = Zeroizing::new([0u8; 32]);
    while out.len() < 20 {
        vaultkit::random_bytes(&mut bytes[..]).expect("no OS randomness");
        for &b in bytes.iter().filter(|&&b| (b as usize) < limit) {
            if out.len() < 20 {
                out.push(CHARS[b as usize % CHARS.len()] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(tidy_address(" example.com/login "), "https://example.com/login");
        assert_eq!(tidy_address("localhost:8080"), "http://localhost:8080");
        assert_eq!(tidy_address("192.168.1.1"), "http://192.168.1.1");
        assert_eq!(tidy_address("ftp://x"), "ftp://x");
        assert_eq!(tidy_address(""), "");
        assert_eq!(host("https://me@www.example.com:443/a?b"), "www.example.com:443");
        assert!(openable("https://example.com"));
        assert!(!openable("javascript:alert(1)"));
        assert!(!openable("file:///etc/passwd"));
        assert!(!openable("https://"));
    }

    #[test]
    fn new_logins() {
        let l = Login::new("", "github.com", " me ", "pw").unwrap();
        assert_eq!((l.label.as_str(), l.address.as_str(), l.username.as_str()), ("github.com", "https://github.com", "me"));
        assert_eq!(l.uid.len(), 32);
        assert!(Login::new("Bank", "", "", "").is_err(), "no password");
        assert!(Login::new("", "", "", "pw").is_err(), "nothing to call it");
        assert!(Login::new("Wi-Fi", "", "", "pw").is_ok(), "a label alone will do");
    }

    #[test]
    fn generated() {
        let a = generate_password();
        let b = generate_password();
        assert_eq!(a.chars().count(), 20);
        assert_ne!(*a, *b);
    }
}
