//! Public FCM client identifiers only. Never pass the original document or
//! server-provided endpoints through to Firebase or to the WebView.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PACKAGE: &str = "dev.jmgao.passhkey";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidConfig {
    pub project_id: String,
    pub app_id: String,
    pub sender_id: String,
    pub api_key: String,
}

impl AndroidConfig {
    fn validate(&self) -> Result<()> {
        let project = self.project_id.as_bytes();
        ensure!(
            (6..=30).contains(&project.len())
                && project[0].is_ascii_lowercase()
                && !project.ends_with(b"-")
                && project
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'),
            "invalid Firebase project ID"
        );
        ensure!(
            (1..=20).contains(&self.sender_id.len())
                && self.sender_id.bytes().all(|b| b.is_ascii_digit()),
            "invalid Firebase project number"
        );
        ensure!(
            self.app_id
                .strip_prefix(&format!("1:{}:android:", self.sender_id))
                .is_some_and(
                    |id| (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
                ),
            "wrong Firebase Android app ID or sender"
        );
        ensure!(
            self.api_key.len() == 39
                && self.api_key.starts_with("AIza")
                && self
                    .api_key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "invalid Firebase Android API key"
        );
        Ok(())
    }

    pub fn google_services(&self) -> Result<Value> {
        self.validate()?;
        Ok(json!({
            "project_info": { "project_number": self.sender_id, "project_id": self.project_id },
            "client": [{
                "client_info": {
                    "mobilesdk_app_id": self.app_id,
                    "android_client_info": {"package_name": PACKAGE}
                },
                "api_key": [{ "current_key": self.api_key }]
            }]
        }))
    }

    pub fn from_google_services(bytes: &[u8]) -> Result<Self> {
        let doc: Value = serde_json::from_slice(bytes)?;
        let project = &doc["project_info"];
        let mut clients = doc["client"]
            .as_array()
            .context("missing clients")?
            .iter()
            .filter(|c| c["client_info"]["android_client_info"]["package_name"] == PACKAGE);
        let client = clients.next().context("missing Passhkey client")?;
        ensure!(clients.next().is_none(), "ambiguous Passhkey client");
        let field = |v: &Value| {
            v.as_str()
                .map(str::to_owned)
                .context("missing Firebase identifier")
        };
        let config = Self {
            project_id: field(&project["project_id"])?,
            sender_id: field(&project["project_number"])?,
            app_id: field(&client["client_info"]["mobilesdk_app_id"])?,
            api_key: field(&client["api_key"][0]["current_key"])?,
        };
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_matching_public_android_fields_are_imported() -> Result<()> {
        let config = AndroidConfig {
            project_id: "example-123".into(),
            sender_id: "123".into(),
            app_id: "1:123:android:012abc".into(),
            api_key: format!("AIza{}", "X".repeat(35)),
        };
        let mut doc = config.google_services()?;
        doc["project_info"]["firebase_url"] = json!("https://other.example");
        let parse = |v: &Value| AndroidConfig::from_google_services(&serde_json::to_vec(v)?);
        assert!(parse(&doc)? == config);
        for (path, bad) in [
            (
                "/client/0/client_info/android_client_info/package_name",
                "com.other",
            ),
            ("/project_info/project_number", "321"),
            ("/project_info/project_id", "../other"),
            ("/client/0/api_key/0/current_key", "invalid"),
        ] {
            let mut invalid = doc.clone();
            *invalid.pointer_mut(path).unwrap() = json!(bad);
            assert!(parse(&invalid).is_err());
        }
        doc["client"] = json!([doc["client"][0], doc["client"][0]]);
        assert!(parse(&doc).is_err());
        Ok(())
    }
}
