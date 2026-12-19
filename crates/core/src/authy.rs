//! Moving over from Authy (Twilio), which has no export of its own. PawKey
//! reads the three ways people get their tokens out of it:
//!
//! - **Twilio's data export**: ask Twilio for your data (a GDPR access
//!   request to its privacy address) and you get a CSV with columns
//!   `name, encrypted_seed, salt, iv`. No root, no tricks.
//! - **The token list from Authy's servers** (JSON with
//!   `authenticator_tokens`), as caught with a proxy while the app syncs.
//! - **Authy's own file on a rooted phone**,
//!   `com.authy.storage.tokens.authenticator.xml`, where the secrets are
//!   already decrypted.
//!
//! The first two hold each secret encrypted with the Authy backup password:
//! PBKDF2-HMAC-SHA1 on the salt (as text) to an AES-256 key, then AES-CBC
//! with the given IV (all zeros on old tokens) and PKCS#7 padding. What's
//! inside is the base32 secret.

use crate::totp::{base32_decode, normalize_base32, Account};
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes_gcm::aes::Aes256;
use base64::Engine;
use serde::Deserialize;
use sha1::Sha1;
use zeroize::Zeroize;

/// What a token says when it doesn't say: newer tokens use 100 000 rounds,
/// older ones 1000.
const ROUNDS_TO_TRY: [u32; 2] = [100_000, 1_000];

/// What was read.
#[derive(Debug, Default)]
pub struct Found {
    pub accounts: Vec<Account>,
    /// Tokens whose secret couldn't be read (not TOTP, or not decryptable).
    pub skipped: usize,
}

/// Is `text` something [`read`] knows? Tells the UI whether to ask for the
/// backup password.
pub fn needs_password(text: &str) -> bool {
    !text.trim_start().starts_with('<')
}

/// Reads an Authy export. `password` is the Authy backup password (not
/// used for the rooted phone's file).
pub fn read(text: &str, password: &str) -> Result<Found, String> {
    let tokens = parse(text)?;
    if tokens.is_empty() {
        return Err("There are no tokens in that file.".into());
    }
    let encrypted = tokens.iter().any(|t| t.plain.is_none());
    if encrypted && password.is_empty() {
        return Err("Enter your Authy backup password: the secrets in this file are locked with it.".into());
    }
    let mut found = Found::default();
    let mut wrong = 0;
    for t in &tokens {
        let secret = match &t.plain {
            Some(s) => Some(s.clone()),
            None => {
                let s = t.decrypt(password);
                if s.is_none() {
                    wrong += 1;
                }
                s
            }
        };
        match secret.and_then(|mut s| {
            let acc = t.account(&s);
            s.zeroize();
            acc
        }) {
            Some(acc) => found.accounts.push(acc),
            None => found.skipped += 1,
        }
    }
    if found.accounts.is_empty() && wrong > 0 {
        return Err(
            "That isn't the backup password these were locked with. (It's the one Authy asked for when you turned on backups, not your phone's PIN.)"
                .into(),
        );
    }
    Ok(found)
}

/// The accounts in `found` that `existing` doesn't already have (same
/// secret and settings).
pub fn new_ones(existing: &[Account], found: Vec<Account>) -> Vec<Account> {
    let mut out: Vec<Account> = Vec::new();
    for a in found {
        let same = |b: &Account| b.secret == a.secret && b.digits == a.digits && b.period == a.period && b.algo == a.algo;
        if !existing.iter().any(same) && !out.iter().any(same) {
            out.push(a);
        }
    }
    out
}

// ---------------------------------------------------------------- tokens

struct Token {
    name: String,
    issuer: String,
    original_name: String,
    digits: u32,
    /// Encrypted: base64 (or hex) seed, salt as text, IV, rounds.
    seed: String,
    salt: String,
    iv: String,
    rounds: Option<u32>,
    /// Already decrypted (the rooted phone's file).
    plain: Option<String>,
}

impl Drop for Token {
    fn drop(&mut self) {
        if let Some(p) = self.plain.as_mut() {
            p.zeroize();
        }
    }
}

impl Token {
    fn decrypt(&self, password: &str) -> Option<String> {
        let data = b64_or_hex(&self.seed)?;
        if data.is_empty() || data.len() % 16 != 0 {
            return None;
        }
        let iv: [u8; 16] = if self.iv.trim().is_empty() { [0; 16] } else { b64_or_hex(&self.iv)?.try_into().ok()? };
        let rounds: &[u32] = match &self.rounds {
            Some(r) => std::slice::from_ref(r),
            None => &ROUNDS_TO_TRY,
        };
        rounds.iter().find_map(|&r| cbc_open(password.as_bytes(), self.salt.as_bytes(), r, &iv, &data))
    }

    fn account(&self, secret: &str) -> Option<Account> {
        let mut acc = Account::new("", "", secret).ok()?;
        // Authy's own tokens: 7 digits every 10 seconds.
        match self.digits {
            7 => (acc.digits, acc.period) = (7, 10),
            8 => acc.digits = 8,
            _ => {}
        }
        let (issuer, name) = names(&self.issuer, &self.name, &self.original_name);
        acc.issuer = issuer;
        acc.name = name;
        if acc.issuer.is_empty() && acc.name.is_empty() {
            acc.name = "Authy".into();
        }
        Some(acc)
    }
}

/// Service and account from what Authy keeps: the name the user gave it,
/// the issuer, and the name it came with (often "Service:account").
fn names(issuer: &str, name: &str, original: &str) -> (String, String) {
    let (issuer, name, original) = (issuer.trim(), name.trim(), original.trim());
    let split = |s: &str| s.split_once(':').map(|(a, b)| (a.trim().to_string(), b.trim().to_string()));
    let from_original = split(original);
    let service = if !issuer.is_empty() {
        issuer.to_string()
    } else if let Some((s, _)) = split(name).filter(|(s, _)| !s.is_empty()) {
        s
    } else if let Some((s, _)) = from_original.clone().filter(|(s, _)| !s.is_empty()) {
        s
    } else {
        name.to_string()
    };
    let who = if let Some((_, w)) = split(name).filter(|(_, w)| !w.is_empty()) {
        w
    } else if !name.is_empty() && name != service && split(name).is_none() {
        name.to_string()
    } else if let Some((_, w)) = from_original.filter(|(_, w)| !w.is_empty()) {
        w
    } else if !original.is_empty() && original != service {
        original.to_string()
    } else {
        String::new()
    };
    (service, who)
}

/// AES-256-CBC with a PBKDF2-HMAC-SHA1 key; `None` unless the padding is
/// right and the result is a base32 secret, so a wrong password is caught.
fn cbc_open(password: &[u8], salt: &[u8], rounds: u32, iv: &[u8; 16], data: &[u8]) -> Option<String> {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, &mut key);
    let cipher = Aes256::new(GenericArray::from_slice(&key));
    key.zeroize();
    let mut out = data.to_vec();
    let mut prev = *iv;
    for block in out.chunks_mut(16) {
        let ct: [u8; 16] = block.try_into().unwrap();
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
        for (b, p) in block.iter_mut().zip(prev) {
            *b ^= p;
        }
        prev = ct;
    }
    let pad = *out.last()? as usize;
    let ok = (1..=16).contains(&pad) && out[out.len() - pad..].iter().all(|&b| b as usize == pad);
    let text = ok.then(|| String::from_utf8(out[..out.len() - pad].to_vec()).ok()).flatten();
    out.zeroize();
    let text = text?;
    let secret = normalize_base32(&text);
    match base32_decode(&secret) {
        Some(b) if !b.is_empty() && text.trim().len() >= 8 => Some(secret),
        _ => None,
    }
}

fn b64_or_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let hex = s.len().is_multiple_of(2) && !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    if hex {
        return (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect();
    }
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

// ---------------------------------------------------------------- files

fn parse(text: &str) -> Result<Vec<Token>, String> {
    let t = text.trim_start_matches('\u{feff}').trim();
    // UTF-16 read as UTF-8 leaves a NUL after every ASCII letter.
    let no_nuls;
    let t = if t.contains('\0') {
        no_nuls = t.replace('\0', "");
        no_nuls.trim_start_matches(['\u{feff}', '\u{fffd}']).trim()
    } else {
        t
    };
    if t.starts_with('<') {
        return from_xml(t);
    }
    if t.starts_with('{') || t.starts_with('[') {
        return from_json(t);
    }
    from_csv(t)
}

/// One token as Authy's servers send it, or as the app keeps it.
#[derive(Deserialize, Default)]
#[serde(default)]
struct JsonToken {
    name: String,
    #[serde(alias = "originalName")]
    original_name: String,
    #[serde(alias = "originalIssuer")]
    issuer: String,
    digits: Option<u32>,
    #[serde(alias = "encryptedSecret", alias = "encryptedSeed")]
    encrypted_seed: String,
    salt: String,
    #[serde(alias = "uniqueIv", alias = "iv")]
    unique_iv: String,
    #[serde(alias = "keyDerivationIterations")]
    key_derivation_iterations: Option<u32>,
    #[serde(alias = "decryptedSecret", alias = "decryptedSeed")]
    decrypted_secret: Option<String>,
}

impl From<JsonToken> for Token {
    fn from(mut j: JsonToken) -> Token {
        Token {
            name: std::mem::take(&mut j.name),
            issuer: std::mem::take(&mut j.issuer),
            original_name: std::mem::take(&mut j.original_name),
            digits: j.digits.unwrap_or(6),
            seed: std::mem::take(&mut j.encrypted_seed),
            salt: std::mem::take(&mut j.salt),
            iv: std::mem::take(&mut j.unique_iv),
            rounds: j.key_derivation_iterations.filter(|&r| r > 0),
            plain: j.decrypted_secret.take().filter(|s| !s.trim().is_empty()),
        }
    }
}

fn from_json(t: &str) -> Result<Vec<Token>, String> {
    let v: serde_json::Value = serde_json::from_str(t).map_err(|_| "That file isn't one PawKey can read as Authy's.".to_string())?;
    let list = match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(mut o) => match o.remove("authenticator_tokens") {
            Some(serde_json::Value::Array(a)) => a,
            _ => return Err("That JSON has no authenticator_tokens in it.".into()),
        },
        _ => return Err("That file isn't one PawKey can read as Authy's.".into()),
    };
    Ok(list.into_iter().filter_map(|x| serde_json::from_value::<JsonToken>(x).ok()).map(Token::from).collect())
}

/// Android shared preferences: `<map><string name="...">[json]</string>...`.
fn from_xml(t: &str) -> Result<Vec<Token>, String> {
    let mut rest = t;
    while let Some(i) = rest.find("<string") {
        rest = &rest[i..];
        let Some(open_end) = rest.find('>') else { break };
        let body = &rest[open_end + 1..];
        let Some(close) = body.find("</string>") else { break };
        let value = unescape_xml(&body[..close]);
        if value.trim_start().starts_with('[') {
            if let Ok(tokens) = from_json(&value) {
                if !tokens.is_empty() {
                    return Ok(tokens);
                }
            }
        }
        rest = &body[close..];
    }
    Err("There are no Authy tokens in that file.".into())
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|&e| e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "quot" => Some('"'),
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Twilio's data export: a header with at least `encrypted_seed` and
/// `salt`, and `name` and `iv` if there.
fn from_csv(t: &str) -> Result<Vec<Token>, String> {
    let is_header = |r: &Vec<String>| {
        let h: Vec<String> = r.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
        h.iter().any(|c| ["encrypted_seed", "encryptedseed", "seed"].contains(&c.as_str())) && h.iter().any(|c| c == "salt")
    };
    // Commas, or what some spreadsheets save instead; lines may be quoted
    // whole; a title line or two may come before the column names.
    let mut found = None;
    'search: for sep in [',', ';', '\t'] {
        let mut rows = csv_rows(t, sep);
        if rows.iter().take(10).any(|r| r.len() == 1 && r[0].contains(sep)) {
            let unwrapped: Vec<String> = rows.iter().map(|r| r.join(&sep.to_string())).collect();
            rows = csv_rows(&unwrapped.join("\n"), sep);
        }
        if let Some(i) = rows.iter().take(10).position(is_header) {
            found = Some(rows.split_off(i));
            break 'search;
        }
    }
    let Some(rows) = found else {
        return Err("That file isn't one PawKey can read as Authy's. It reads Twilio's data export (a CSV with encrypted_seed and salt), Authy's token list (JSON), or Authy's file from a rooted phone.".into());
    };
    let mut rows = rows.into_iter();
    let header: Vec<String> = rows.next().unwrap_or_default().iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    let col = |names: &[&str]| header.iter().position(|h| names.contains(&h.as_str()));
    // is_header made sure both are there.
    let (seed, salt) = (col(&["encrypted_seed", "encryptedseed", "seed"]).unwrap_or(0), col(&["salt"]).unwrap_or(0));
    let (name, iv) = (col(&["name"]), col(&["iv", "unique_iv"]));
    let (issuer, digits, rounds) = (col(&["issuer"]), col(&["digits"]), col(&["key_derivation_iterations", "iterations"]));
    let get = |r: &Vec<String>, c: Option<usize>| c.and_then(|c| r.get(c)).map(|s| s.trim().to_string()).unwrap_or_default();
    Ok(rows
        .filter(|r| r.iter().any(|f| !f.trim().is_empty()))
        .map(|r| Token {
            name: get(&r, name),
            issuer: get(&r, issuer),
            digits: get(&r, digits).parse().unwrap_or(6),
            seed: get(&r, Some(seed)),
            salt: get(&r, Some(salt)),
            iv: get(&r, iv),
            rounds: get(&r, rounds).parse().ok().filter(|&r| r > 0),
            original_name: String::new(),
            plain: None,
        })
        .collect())
}

/// RFC 4180: quoted fields, doubled quotes, commas and newlines in quotes.
fn csv_rows(t: &str, sep: char) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut field) = (Vec::new(), Vec::new(), String::new());
    let mut quoted = false;
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            (true, '"') => quoted = false,
            (true, c) => field.push(c),
            (false, '"') => quoted = true,
            (false, c) if c == sep => row.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            (false, c) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made with openssl, not this code:
    //   openssl kdf -keylen 32 -kdfopt digest:SHA1 -kdfopt pass:'backup pw 123'
    //     -kdfopt salt:<salt> -kdfopt iter:<rounds> PBKDF2
    //   printf <secret> | openssl enc -aes-256-cbc -K <key> -iv <iv> -base64 -A
    const PW: &str = "backup pw 123";
    // JBSWY3DPEHPK3PXP, salt "Xy9saltString", 1000 rounds, IV 00112233...eeff.
    const SEED1: &str = "d1ohY+sRyOgc9tlVsb8pmEzHWt5c2wvMVX8R79dkTHY=";
    // GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, salt "otherSalt", 100000 rounds, zero IV.
    const SEED2: &str = "V4iYlfoj8zPT+Zot+AR3WK06WmcflRAgIfvBOTbvow1/VeDC2Kp8wLtq72uafmnO";

    #[test]
    fn twilio_csv_export() {
        let csv = format!(
            "\u{feff}name,encrypted_seed,salt,iv\r\n\"GitHub: octo, cat\",{SEED1},Xy9saltString,00112233445566778899aabbccddeeff\r\nGoogle,{SEED2},otherSalt,\r\n"
        );
        assert!(needs_password(&csv));
        let f = read(&csv, PW).unwrap();
        assert_eq!(f.skipped, 0);
        assert_eq!(f.accounts.len(), 2);
        let a = &f.accounts[0];
        assert_eq!((a.issuer.as_str(), a.name.as_str(), a.secret.as_str()), ("GitHub", "octo, cat", "JBSWY3DPEHPK3PXP"));
        assert_eq!((a.digits, a.period), (6, 30));
        assert_eq!(f.accounts[1].issuer, "Google");
        assert_eq!(f.accounts[1].secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(read(&csv, "wrong password").unwrap_err().contains("backup password"));
        assert!(read(&csv, "").unwrap_err().contains("backup password"));

        // Each line quoted whole, and a space after a comma in the header.
        let quoted = format!("\"name, encrypted_seed,salt,iv\"\n\"Google,{SEED2},otherSalt,\"\n");
        assert_eq!(read(&quoted, PW).unwrap().accounts[0].secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        // Twilio's own: lines quoted whole, "Service:" with nothing after the colon.
        let twilio = format!("\"name,encrypted_seed,salt,iv\"\n\"Google:,{SEED2},otherSalt,\"\n");
        let a = &read(&twilio, PW).unwrap().accounts[0];
        assert_eq!((a.issuer.as_str(), a.name.as_str()), ("Google", ""));
        // A title line first, and semicolons.
        let semi = format!("Authy tokens\r\nname;encrypted_seed;salt;iv\r\nGoogle;{SEED2};otherSalt;\r\n");
        assert_eq!(read(&semi, PW).unwrap().accounts[0].secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(read("a,b\n1,2\n", PW).unwrap_err().contains("isn't one PawKey can read"));
    }

    #[test]
    fn token_list_from_authys_servers() {
        let json = format!(
            r#"{{"authenticator_tokens":[
              {{"account_type":"github","digits":6,"encrypted_seed":"{SEED1}","issuer":"","key_derivation_iterations":1000,
                "name":"Work GitHub","original_name":"GitHub:octo-cat","salt":"Xy9saltString","unique_id":"1","unique_iv":"00112233445566778899aabbccddeeff"}},
              {{"account_type":"authy","digits":7,"encrypted_seed":"{SEED2}","key_derivation_iterations":100000,"name":"Twitch","salt":"otherSalt"}},
              {{"digits":6,"encrypted_seed":"{SEED2}","key_derivation_iterations":1000,"name":"Broken rounds","salt":"otherSalt"}}
            ],"deleted":[],"success":true}}"#
        );
        let f = read(&json, PW).unwrap();
        assert_eq!(f.accounts.len(), 2);
        assert_eq!(f.skipped, 1);
        assert_eq!((f.accounts[0].issuer.as_str(), f.accounts[0].name.as_str()), ("GitHub", "Work GitHub"));
        assert_eq!((f.accounts[1].digits, f.accounts[1].period), (7, 10));
    }

    #[test]
    fn rooted_phones_file() {
        let inner = r#"[{"accountType":"google","decryptedSecret":"jbsw y3dp ehpk 3pxp","digits":6,"name":"me@example.com","originalIssuer":"Google","originalName":"Google:me@example.com","encryptedSecret":"x","salt":"y"}]"#;
        let xml = format!(
            "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <long name=\"x\" value=\"1\" />\n    <string name=\"com.authy.storage.tokens.authenticator.key\">{}</string>\n</map>\n",
            inner.replace('&', "&amp;").replace('"', "&quot;")
        );
        assert!(!needs_password(&xml));
        let f = read(&xml, "").unwrap();
        assert_eq!(f.accounts.len(), 1);
        let a = &f.accounts[0];
        assert_eq!((a.issuer.as_str(), a.name.as_str(), a.secret.as_str()), ("Google", "me@example.com", "JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn already_there_is_left_out() {
        let have = vec![Account::new("GitHub", "x", "JBSWY3DPEHPK3PXP").unwrap()];
        let found = vec![
            Account::new("GitHub", "x", "JBSWY3DPEHPK3PXP").unwrap(),
            Account::new("A", "", "GEZDGNBVGY3TQOJQ").unwrap(),
            Account::new("B", "", "GEZDGNBVGY3TQOJQ").unwrap(),
        ];
        let n = new_ones(&have, found);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].issuer, "A");
    }

    #[test]
    fn other_files_are_refused() {
        assert!(read("hello,world\n1,2\n", PW).is_err());
        assert!(read("{\"x\":1}", PW).is_err());
        assert!(read("<map></map>", "").is_err());
        assert!(read("name,encrypted_seed,salt,iv\n", PW).is_err());
    }
}
