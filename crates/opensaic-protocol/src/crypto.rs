//! Digests, and the encryption of requests and answers (`crypto_utils.py`, `net/crypto.py`).
//!
//! A body is encrypted with AES-128-CBC under a key anyone can work out from the message
//! itself: it hides nothing by itself, and TLS is what protects a request. The gateway
//! refuses a request whose verification string is wrong.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit as _, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

use crate::error::{ProtocolError, Result};

/// The `User-Agent` of every request.
pub const USER_AGENT: &str = "Europe/2.1.0 (iPad; iOS 18.5; Scale/2.00)";

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data";

/// Headers in their order and case.
pub type Headers = Vec<(String, String)>;

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect();
    let digits = digits?;
    (digits.len() % 2 == 0).then(|| digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

/// The MD5 of a text, in lower-case hexadecimal.
#[must_use]
pub fn md5_hex(text: &str) -> String {
    hex(&Md5::digest(text.as_bytes()))
}

/// The SHA-1 of a text, in lower-case hexadecimal. A password is sent this way. It is
/// digested whole, however long it is.
#[must_use]
pub fn sha1_hex(text: &str) -> String {
    hex(&Sha1::digest(text.as_bytes()))
}

/// The SHA-256 of a text, in lower-case hexadecimal. A VIN is sent this way.
#[must_use]
pub fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

fn key_and_iv(key_hex: &str, iv_hex: &str) -> Result<([u8; 16], [u8; 16])> {
    let read = |text| unhex(text).and_then(|bytes| <[u8; 16]>::try_from(bytes).ok());
    read(key_hex)
        .zip(read(iv_hex))
        .ok_or_else(|| ProtocolError::input("an AES key or IV is not 32 hexadecimal digits"))
}

/// AES-128-CBC with PKCS#7 padding. The key and IV are hexadecimal, and so is the result.
pub fn aes_encrypt_hex(text: &str, key_hex: &str, iv_hex: &str) -> Result<String> {
    let (key, iv) = key_and_iv(key_hex, iv_hex)?;
    let cipher = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into());
    Ok(hex(&cipher.encrypt_padded_vec::<Pkcs7>(text.as_bytes())))
}

/// The reverse of [`aes_encrypt_hex`].
pub fn aes_decrypt_hex(sealed_hex: &str, key_hex: &str, iv_hex: &str) -> Result<String> {
    let (key, iv) = key_and_iv(key_hex, iv_hex)?;
    let sealed = unhex(sealed_hex)
        .ok_or_else(|| ProtocolError::decode("the encrypted body is not hexadecimal"))?;
    let cipher = cbc::Decryptor::<Aes128>::new(&key.into(), &iv.into());
    let text = cipher
        .decrypt_padded_vec::<Pkcs7>(&sealed)
        .map_err(|_| ProtocolError::decode("the encrypted body does not decrypt"))?;
    String::from_utf8(text)
        .map_err(|_| ProtocolError::decode("the decrypted body is not UTF-8 text"))
}

fn request_key(path: &str, tenant_id: &str, token: &str, timestamp: &str, kind: &str) -> String {
    let first = md5_hex(&format!("{path}{tenant_id}{token}app"));
    md5_hex(&format!("{first}{timestamp}1{kind}"))
}

fn response_key(timestamp: &str, kind: &str) -> String {
    md5_hex(&format!("{timestamp}1{kind}"))
}

/// The value of `APP-VERIFICATION-STRING`: an HMAC over the request as it is encrypted.
///
/// `request_path` starts at the endpoint and holds the query, as in
/// `/vehicle/status?vin=…`. `text` is the body before encryption, and may be empty.
pub fn app_verification_string(
    request_path: &str,
    timestamp: &str,
    tenant_id: &str,
    content_type: &str,
    text: &str,
    user_token: &str,
) -> Result<String> {
    let key = request_key(request_path, tenant_id, user_token, timestamp, content_type);
    let sealed = if text.is_empty() {
        String::new()
    } else {
        aes_encrypt_hex(text, &key, &md5_hex(timestamp))?
    };
    // The key of the HMAC is the digest's hexadecimal text, not its bytes.
    let hmac_key = md5_hex(&format!("{key}{timestamp}"));
    let mut mac =
        Hmac::<Sha256>::new_from_slice(hmac_key.as_bytes()).expect("any key length works");
    for part in [
        request_path,
        tenant_id,
        user_token,
        "app",
        timestamp,
        "1",
        content_type,
        &sealed,
    ] {
        mac.update(part.as_bytes());
    }
    Ok(hex(&mac.finalize().into_bytes()))
}

fn normalised(content_type: Option<&str>) -> &'static str {
    match content_type {
        Some(kind) if kind.contains("multipart") => MULTIPART,
        Some(kind) if kind.contains("x-www-form-urlencoded") => FORM,
        _ => JSON,
    }
}

fn find<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Replace a header where it stands, or add it at the end.
pub(crate) fn set(headers: &mut Headers, name: &str, value: impl Into<String>) {
    let value = value.into();
    match headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        Some(held) => *held = (name.to_owned(), value),
        None => headers.push((name.to_owned(), value)),
    }
}

/// What a message is encrypted and signed with, beside its own text.
#[derive(Clone, Copy)]
pub struct Sealing<'a> {
    /// The path from the endpoint on, with its query.
    pub request_path: &'a str,
    /// The time of the message, in milliseconds since the epoch.
    pub timestamp_ms: i64,
    /// The region's tenant id.
    pub tenant_id: &'a str,
    /// The session's token, or nothing before there is one.
    pub user_token: &'a str,
}

/// The type to declare, the text that is encrypted, and the body to send.
fn seal(
    sealing: &Sealing<'_>,
    content_type: Option<&str>,
    text: &str,
    key: impl Fn(&str, &str) -> String,
) -> Result<(String, String, String)> {
    let as_it_is = content_type.unwrap_or(JSON).to_owned();
    if text.is_empty() || content_type.is_some_and(|kind| kind.contains("multipart")) {
        return Ok((as_it_is, String::new(), text.to_owned()));
    }
    let kind = normalised(content_type);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok((kind.into(), String::new(), text.to_owned()));
    }
    let timestamp = sealing.timestamp_ms.to_string();
    let sealed = aes_encrypt_hex(trimmed, &key(&timestamp, kind), &md5_hex(&timestamp))?;
    Ok((kind.into(), trimmed.to_owned(), sealed))
}

/// Encrypt a request's body, and add the headers that go with it to `headers`.
///
/// A header that is already there is replaced where it stands. A multipart body is left
/// as it is.
pub fn encrypt_request(
    sealing: &Sealing<'_>,
    region_code: &str,
    headers: &mut Headers,
    text: &str,
) -> Result<String> {
    let given = find(headers, "Content-Type").map(ToOwned::to_owned);
    let (path, tenant, token) = (sealing.request_path, sealing.tenant_id, sealing.user_token);
    let (kind, signed, body) = seal(sealing, given.as_deref(), text, |timestamp, kind| {
        request_key(path, tenant, token, timestamp, kind)
    })?;
    let timestamp = sealing.timestamp_ms.to_string();
    let verification = app_verification_string(path, &timestamp, tenant, &kind, &signed, token)?;

    set(headers, "User-Agent", USER_AGENT);
    set(headers, "Content-Type", format!("{kind};charset=utf-8"));
    set(headers, "Accept", JSON);
    set(headers, "Accept-Encoding", "gzip");
    set(headers, "REGION", region_code);
    set(headers, "APP-SEND-DATE", timestamp);
    set(headers, "APP-CONTENT-ENCRYPTED", "1");
    set(headers, "tenant-id", tenant);
    set(headers, "User-Type", "app");
    set(headers, "APP-LANGUAGE-TYPE", "en");
    if !token.is_empty() {
        set(headers, "blade-auth", token);
    }
    set(headers, "APP-VERIFICATION-STRING", verification);
    set(headers, "ORIGINAL-CONTENT-TYPE", kind);
    Ok(body)
}

/// Read a request's body back, as the gateway does. A body without the sealing headers is
/// returned as it stands.
pub fn decrypt_request(
    request_path: &str,
    headers: &[(String, String)],
    body: &str,
) -> Result<String> {
    let sealed = body.trim();
    let sealing = find(headers, "APP-SEND-DATE").zip(find(headers, "ORIGINAL-CONTENT-TYPE"));
    let Some((timestamp, kind)) = sealing.filter(|_| !sealed.is_empty()) else {
        return Ok(body.to_owned());
    };
    let tenant = find(headers, "tenant-id").unwrap_or_default();
    let token = find(headers, "blade-auth").unwrap_or_default();
    let key = request_key(request_path, tenant, token, timestamp, kind);
    aes_decrypt_hex(sealed, &key, &md5_hex(timestamp))
}

/// Encrypt an answer, as the gateway does, and add its headers to `headers`. For tests.
pub fn encrypt_response(
    sealing: &Sealing<'_>,
    headers: &mut Headers,
    text: &str,
) -> Result<String> {
    let given = find(headers, "Content-Type").map(ToOwned::to_owned);
    let (kind, signed, body) = seal(sealing, given.as_deref(), text, response_key)?;
    let timestamp = sealing.timestamp_ms.to_string();
    let verification = app_verification_string(
        sealing.request_path,
        &timestamp,
        sealing.tenant_id,
        &kind,
        &signed,
        sealing.user_token,
    )?;
    set(headers, "Content-Type", format!("{kind};charset=utf-8"));
    set(headers, "APP-CONTENT-ENCRYPTED", "1");
    set(headers, "APP-SEND-DATE", timestamp);
    set(headers, "ORIGINAL-CONTENT-TYPE", kind);
    set(headers, "APP-VERIFICATION-STRING", verification);
    Ok(body)
}

/// Read an answer's body. One without the sealing headers is returned as it stands,
/// without the blanks around it.
pub fn decrypt_response(headers: &[(String, String)], body: &str) -> Result<String> {
    let sealed = body.trim();
    let sealing = find(headers, "APP-SEND-DATE").zip(find(headers, "ORIGINAL-CONTENT-TYPE"));
    let Some((timestamp, kind)) = sealing.filter(|_| !sealed.is_empty()) else {
        return Ok(sealed.to_owned());
    };
    aes_decrypt_hex(sealed, &response_key(timestamp, kind), &md5_hex(timestamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn a_bad_key_or_a_changed_body_is_an_error() {
        for bad in ["", "00", "zz0102030405060708090a0b0c0d0e0f", "\u{e9}"] {
            assert!(aes_encrypt_hex("x", bad, KEY).is_err());
            assert!(aes_encrypt_hex("x", KEY, bad).is_err());
        }
        let sealed = aes_encrypt_hex("synthetic", KEY, KEY).unwrap();
        assert_eq!(
            aes_decrypt_hex(&sealed, KEY, KEY).as_deref(),
            Ok("synthetic")
        );
        for bad in ["", "abc", "not hex", &sealed[2..], &"00".repeat(16)] {
            assert!(
                matches!(
                    aes_decrypt_hex(bad, KEY, KEY),
                    Err(ProtocolError::Decode(_))
                ),
                "{bad}"
            );
        }
        // Text that decrypts, but is not UTF-8.
        let cipher = cbc::Encryptor::<Aes128>::new(&[0; 16].into(), &[0; 16].into());
        let sealed = hex(&cipher.encrypt_padded_vec::<Pkcs7>(&[0xff, 0xfe]));
        let zeros = "0".repeat(32);
        assert!(aes_decrypt_hex(&sealed, &zeros, &zeros).is_err());
    }

    #[test]
    fn a_password_is_never_cut() {
        let long = "x".repeat(300);
        assert_ne!(sha1_hex(&long), sha1_hex(&long[..299]));
        assert_ne!(sha1_hex(&long[..17]), sha1_hex(&long[..16]));
    }

    #[test]
    fn a_header_is_replaced_where_it_stands() {
        let mut headers = vec![
            ("content-type".to_owned(), "a".to_owned()),
            ("X".into(), "b".into()),
        ];
        set(&mut headers, "Content-Type", "c");
        set(&mut headers, "Y", "d");
        let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["Content-Type", "X", "Y"]);
        assert_eq!(headers[0].1, "c");
    }
}
