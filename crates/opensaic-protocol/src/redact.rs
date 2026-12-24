//! Keeping secrets and identifiers out of logs.
//!
//! [`redact`] masks by field name, [`ValueMask`] masks known values wherever they stand
//! in a text, and [`mask_path`] and [`shorten_vin`] shorten a VIN. [`Secret`] holds a
//! value that must not be printed.

use std::collections::BTreeSet;
use std::fmt;

use regex::{Regex, RegexBuilder};
use serde_json::Value;
use zeroize::Zeroize;

/// What replaces a secret field.
pub const REDACTED: &str = "***redacted***";

/// Values shorter than this are left alone by [`ValueMask`]: they could be part of a
/// word.
pub const HIDE_MIN_LEN: usize = 6;

/// A value that must not reach a log. `Debug` and `Display` print a placeholder, it is
/// wiped when dropped, and it cannot be serialised.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// Wrap a value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The value itself.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether it is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for Secret {}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Field names whose values are secrets, lower-cased and without `-` and `_`.
const SECRET_KEYS: &[&str] = &[
    "token",
    "accesstoken",
    "refreshtoken",
    "usertoken",
    "bladeauth",
    "authorization",
    "appverificationstring",
    "password",
    "secret",
    "clientsecret",
    "jti",
    "license",
];

/// Field names that identify a person or a car. The last four characters stay.
const IDENTIFYING_KEYS: &[&str] = &[
    "vin",
    "clientid",
    "userid",
    "username",
    "useraccount",
    "account",
    "nickname",
    "deviceid",
    "oauthid",
    "subaccountid",
    "subscriberid",
    "email",
    "mobile",
    "phone",
];

/// Field names that say where a car is or was. The value is removed.
const PLACE_KEYS: &[&str] = &["latitude", "longitude", "altitude"];

fn normalised(name: &str) -> String {
    name.to_lowercase().replace(['-', '_'], "")
}

fn last_four(text: &str) -> String {
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(4)).collect()
}

fn mask_tail(value: &Value) -> Value {
    let text = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    Value::String(if text.chars().count() > 8 {
        format!("...{}", last_four(&text))
    } else {
        "***".into()
    })
}

/// A copy of a JSON value with secrets and positions removed, and identifiers cut to their
/// last four characters, judged by field name.
#[must_use]
pub fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let name = normalised(k);
                    let shown = if v.is_null() {
                        Value::Null
                    } else if SECRET_KEYS.contains(&name.as_str())
                        || PLACE_KEYS.contains(&name.as_str())
                    {
                        Value::String(REDACTED.into())
                    } else if IDENTIFYING_KEYS.contains(&name.as_str())
                        && !v.is_object()
                        && !v.is_array()
                    {
                        mask_tail(v)
                    } else {
                        redact(v)
                    };
                    (k.clone(), shown)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        other => other.clone(),
    }
}

/// Replace VIN-shaped segments of a path or URL (11 to 20 letters and digits standing
/// alone) with their last four characters, and SHA-256 digests, which stand for a VIN on
/// this API, with nothing but dots.
#[must_use]
pub fn mask_path(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let run = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let (word, after) = rest.split_at(run);
        if (11..=20).contains(&word.len()) {
            out.push_str("...");
            out.push_str(&word[word.len() - 4..]);
        } else if word.len() == 64 {
            out.push_str("...");
        } else {
            out.push_str(word);
        }
        let gap = after
            .find(|c: char| c.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        let (between, next) = after.split_at(gap);
        out.push_str(between);
        rest = next;
    }
    out
}

/// Shorten a VIN to its last four characters wherever it stands in a text, in any case.
#[must_use]
pub fn shorten_vin(text: &str, vin: &str) -> String {
    if vin.is_empty() {
        return text.to_owned();
    }
    any_case(vin)
        .replace_all(text, |m: &regex::Captures<'_>| {
            format!("...{}", last_four(&m[0]))
        })
        .into_owned()
}

fn any_case(value: &str) -> Regex {
    RegexBuilder::new(&regex::escape(value))
        .case_insensitive(true)
        .size_limit(usize::MAX)
        .build()
        .expect("an escaped literal is a valid pattern")
}

/// A value for [`ValueMask`] to hide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hidden {
    /// Matched as it stands: a token or an id. An email address (anything with an `@`)
    /// is matched in any case even so.
    Exact(Secret),
    /// Matched in any case: a VIN.
    AnyCase(Secret),
}

impl Hidden {
    /// A token, an id or an email address.
    #[must_use]
    pub fn exact(value: &str) -> Self {
        Self::Exact(value.into())
    }

    /// A VIN.
    #[must_use]
    pub fn any_case(value: &str) -> Self {
        Self::AnyCase(value.into())
    }

    fn value(&self) -> &str {
        match self {
            Self::Exact(s) | Self::AnyCase(s) => s.expose(),
        }
    }
}

enum Step {
    Exact { form: Secret, mask: String },
    Blind { has_at: bool, pattern: Regex },
}

/// Masks a set of known values wherever they stand in a text.
///
/// The mask keeps the length and the kind of each character, so words around a value read
/// as they did. Values under [`HIDE_MIN_LEN`] characters are left.
pub struct ValueMask {
    steps: Vec<Step>,
}

impl ValueMask {
    /// Work out the forms of each value once, for many texts.
    #[must_use]
    pub fn new(values: impl IntoIterator<Item = Hidden>) -> Self {
        let mut forms = BTreeSet::new();
        let mut blind = BTreeSet::new();
        for hidden in values {
            let value = hidden.value();
            if value.chars().count() < HIDE_MIN_LEN {
                continue;
            }
            if matches!(hidden, Hidden::AnyCase(_)) {
                blind.insert(value.to_owned());
            }
            forms.insert(value.to_owned());
        }
        let mut ordered: Vec<String> = forms.into_iter().collect();
        // The longest first, so a value held inside another is not split.
        ordered.sort_by(|a, b| {
            b.chars()
                .count()
                .cmp(&a.chars().count())
                .then_with(|| a.cmp(b))
        });
        let steps = ordered
            .into_iter()
            .map(|form| {
                let has_at = form.contains('@');
                if has_at || blind.contains(&form) {
                    Step::Blind {
                        has_at,
                        pattern: any_case(&form),
                    }
                } else {
                    Step::Exact {
                        mask: mask(&form),
                        form: form.into(),
                    }
                }
            })
            .collect();
        Self { steps }
    }

    /// The text with every value masked.
    #[must_use]
    pub fn hide(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for step in &self.steps {
            match step {
                Step::Exact { form, mask } => {
                    if out.contains(form.expose()) {
                        out = out.replace(form.expose(), mask);
                    }
                }
                Step::Blind { has_at, pattern } => {
                    if !has_at || text.contains('@') {
                        out = pattern
                            .replace_all(&out, |m: &regex::Captures<'_>| mask(&m[0]))
                            .into_owned();
                    }
                }
            }
        }
        out
    }
}

impl fmt::Debug for ValueMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ValueMask({} forms)", self.steps.len())
    }
}

/// Mask values in one text. Build a [`ValueMask`] to mask many.
#[must_use]
pub fn hide_values(text: &str, values: impl IntoIterator<Item = Hidden>) -> String {
    ValueMask::new(values).hide(text)
}

fn mask(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == '_' || c.is_alphanumeric() {
                'X'
            } else {
                '*'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_secret_never_prints() {
        let s = Secret::new("synthetic-value");
        assert_eq!(format!("{s:?} {s}"), "Secret(***) ***");
        assert_eq!(s.expose(), "synthetic-value");
        let h = Hidden::any_case("TESTVIN0000001234");
        assert!(!format!("{h:?}").contains("1234"));
    }

    #[test]
    fn redaction_goes_by_field_name() {
        let shown = redact(&json!({
            "access_token": "synthetic", "blade-auth": "synthetic", "expires_in": 5,
            "vinList": [{"vin": "TESTVN00000012345", "series": "EH32 S", "userName": "short"}],
            "gpsPosition": {"wayPoint": {"position": {"latitude": 1, "longitude": 2}}},
            "refresh_token": null, "subaccountId": 1_234_567_890,
        }));
        assert_eq!(shown["access_token"], REDACTED);
        assert_eq!(shown["blade-auth"], REDACTED);
        assert_eq!(shown["expires_in"], 5);
        assert_eq!(shown["refresh_token"], Value::Null);
        assert_eq!(shown["subaccountId"], "...7890");
        assert_eq!(
            shown["vinList"][0],
            json!({"vin": "...2345", "series": "EH32 S", "userName": "***"})
        );
        let place = &shown["gpsPosition"]["wayPoint"]["position"];
        assert_eq!(place["latitude"], REDACTED);
        assert_eq!(place["longitude"], REDACTED);
    }

    #[test]
    fn paths_and_texts_lose_the_vin() {
        let vin = "TESTVN00000012345";
        assert_eq!(mask_path(&format!("/v/{vin}/x")), "/v/...2345/x");
        let digest = "ab".repeat(32);
        assert_eq!(mask_path(&format!("/v?vin={digest}&a=1")), "/v?vin=...&a=1");
        assert_eq!(
            shorten_vin("car testvn00000012345 is", vin),
            "car ...2345 is"
        );
        assert_eq!(shorten_vin("as it was", ""), "as it was");
    }

    #[test]
    fn known_values_are_masked_wherever_they_stand() {
        let mask = ValueMask::new([
            Hidden::any_case("TESTVN00000012345"),
            Hidden::exact("synthetic-token"),
            Hidden::exact("Driver@Example.com"),
            Hidden::exact("tiny"),
        ]);
        let text = "testvn00000012345 synthetic-token driver@example.com tiny Synthetic-Token";
        assert_eq!(
            mask.hide(text),
            "XXXXXXXXXXXXXXXXX XXXXXXXXX*XXXXX XXXXXX*XXXXXXX*XXX tiny Synthetic-Token"
        );
        assert_eq!(format!("{mask:?}"), "ValueMask(3 forms)");
        assert_eq!(
            hide_values("a secret1", [Hidden::exact("secret1")]),
            "a XXXXXXX"
        );
    }
}
