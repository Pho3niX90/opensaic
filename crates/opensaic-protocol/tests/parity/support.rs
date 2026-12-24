//! Reading the vector files, and the invented identity they share.

use std::path::PathBuf;

use opensaic_protocol::keys::OAuthClientCredentials;
use opensaic_protocol::{SaicRegion, Secret, WireRequest, WireResponse};
use serde_json::Value;

pub fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

pub struct Vectors {
    pub root: Value,
    group: String,
}

impl Vectors {
    pub fn load(group: &str) -> Self {
        let path = folder().join(format!("{group}.json"));
        let text = std::fs::read_to_string(&path).expect("the vector file is there");
        Self {
            root: serde_json::from_str(&text).expect("the vector file is JSON"),
            group: group.to_owned(),
        }
    }

    pub fn input(&self, name: &str) -> &str {
        text(&self.root["inputs"], name)
    }

    /// The time every request was recorded at.
    pub fn now_ms(&self) -> i64 {
        self.root["inputs"]["timestamp_ms"].as_i64().unwrap()
    }

    pub fn token(&self) -> Secret {
        Secret::from(self.input("token"))
    }

    pub fn oauth(&self) -> OAuthClientCredentials {
        OAuthClientCredentials::new(self.input("client_id"), self.input("client_secret")).unwrap()
    }

    /// Runs `compare` on every case and fails with all the differences together.
    pub fn check(&self, compare: impl Fn(&Value) -> Result<(), String>) {
        let cases = self.root["cases"].as_array().expect("a list of cases");
        assert!(!cases.is_empty());
        let wrong: Vec<String> = cases
            .iter()
            .enumerate()
            .filter_map(|(i, case)| {
                let problem = compare(case).err()?;
                Some(format!("{} #{i} {}: {problem}", self.group, case["call"]))
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} of {} cases differ\n{}",
            wrong.len(),
            cases.len(),
            wrong.join("\n")
        );
    }
}

pub fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("no text called {name} in {value}"))
}

pub fn region(case: &Value) -> SaicRegion {
    SaicRegion::parse(text(case, "region")).unwrap()
}

pub fn pairs(value: &Value) -> Vec<(String, String)> {
    value
        .as_array()
        .expect("a list of pairs")
        .iter()
        .map(|p| (p[0].as_str().unwrap().into(), p[1].as_str().unwrap().into()))
        .collect()
}

pub fn answer(value: &Value) -> WireResponse {
    let status = value["status"].as_u64().unwrap().try_into().unwrap();
    WireResponse::new(status, pairs(&value["headers"]), text(value, "body"))
}

pub fn same<T: PartialEq + std::fmt::Debug>(what: &str, ours: T, theirs: T) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!(
            "{what}\n    ours:   {ours:?}\n    theirs: {theirs:?}"
        ))
    }
}

/// The whole request, byte for byte, with every header in its order and case.
pub fn same_request(ours: &WireRequest, case: &Value) -> Result<(), String> {
    ours.validate().map_err(|e| e.to_string())?;
    same("method", ours.method.as_str(), text(case, "method"))?;
    let url = format!("https://{}{}", ours.host, ours.path_and_query);
    same("url", url.as_str(), text(case, "url"))?;
    same("headers", ours.headers.clone(), pairs(&case["headers"]))?;
    let body = std::str::from_utf8(&ours.body).unwrap();
    same("body", body, text(case, "body"))
}
