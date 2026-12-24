//! Digests, the cipher, the sealing of requests and answers, and the regions.

use opensaic_protocol::crypto::{
    Sealing, aes_decrypt_hex, aes_encrypt_hex, app_verification_string, decrypt_request,
    decrypt_response, encrypt_request, encrypt_response, md5_hex, sha1_hex, sha256_hex,
};
use serde_json::Value;

use crate::support::{Vectors, pairs, region, same, text};

#[test]
fn crypto() {
    let file = Vectors::load("crypto");
    let failed = |e: opensaic_protocol::ProtocolError| e.to_string();
    file.check(|case| {
        let plain = case["text"].as_str().unwrap_or_default();
        let given = |case: &Value| match case["content_type"].as_str() {
            Some(kind) => vec![("Content-Type".to_owned(), kind.to_owned())],
            None => vec![],
        };
        let sealing = || Sealing {
            request_path: text(case, "path"),
            timestamp_ms: file.now_ms(),
            tenant_id: "459771",
            user_token: text(case, "user_token"),
        };
        match text(case, "call") {
            "md5" => same("digest", md5_hex(plain).as_str(), text(case, "result")),
            "sha1" => same("digest", sha1_hex(plain).as_str(), text(case, "result")),
            "sha256" => same("digest", sha256_hex(plain).as_str(), text(case, "result")),
            "aes" => {
                let (key, iv) = (text(case, "key"), text(case, "iv"));
                let sealed = aes_encrypt_hex(plain, key, iv).map_err(failed)?;
                same("sealed", sealed.as_str(), text(case, "result"))?;
                let opened = aes_decrypt_hex(&sealed, key, iv).map_err(failed)?;
                same("opened", opened.as_str(), plain)
            }
            "verification" => {
                let ours = app_verification_string(
                    text(case, "request_path"),
                    text(case, "current_ts"),
                    text(case, "tenant_id"),
                    text(case, "content_type"),
                    text(case, "request_content"),
                    text(case, "user_token"),
                )
                .map_err(failed)?;
                same("verification", ours.as_str(), text(case, "result"))
            }
            "encrypt_request" => {
                let mut headers = given(case);
                let sealed =
                    encrypt_request(&sealing(), "eu", &mut headers, plain).map_err(failed)?;
                same("body", sealed.as_str(), text(case, "body"))?;
                same("headers", headers.clone(), pairs(&case["headers"]))?;
                // The reference cannot open a multipart request, as it does not seal one.
                let Some(opened) = case["opened"].as_str() else {
                    return same("left alone", sealed.as_str(), plain);
                };
                let ours = decrypt_request(text(case, "path"), &headers, &sealed);
                same("opened", ours.map_err(failed)?.as_str(), opened)
            }
            "encrypt_response" => {
                let mut headers = given(case);
                let sealed = encrypt_response(&sealing(), &mut headers, plain).map_err(failed)?;
                same("body", sealed.as_str(), text(case, "body"))?;
                same("headers", headers.clone(), pairs(&case["headers"]))?;
                let ours = decrypt_response(&headers, &sealed).map_err(failed)?;
                same("opened", ours.as_str(), text(case, "opened"))
            }
            "decrypt_plain" => {
                let ours = decrypt_response(&[], plain).map_err(failed)?;
                same("opened", ours.as_str(), text(case, "opened"))
            }
            other => Err(format!("no comparison for {other}")),
        }
    });
}

/// Thailand and Israel are not here: the reference has no settings for them. Theirs are from
/// mg-saic-ha, and a unit test covers them.
#[test]
fn regions() {
    Vectors::load("regions").check(|case| {
        let ours = region(case);
        same("base", ours.base_uri().as_str(), text(case, "base_uri"))?;
        same("tenant", ours.tenant_id(), text(case, "tenant_id"))?;
        same("code", ours.region_code(), text(case, "region_code"))?;
        same("app", ours.device_app_id(), text(case, "device_app_id"))
    });
}
