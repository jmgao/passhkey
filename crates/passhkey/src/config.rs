use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::hardware_attestation::{
    AttestationPolicy, DEFAULT_APP_PACKAGE, DEFAULT_APP_SIGNING_CERT_SHA256, ExpectedAppPolicy,
};
use crate::util::duration_serde;

pub use passhkey_protocol::request_state::MAX_ACCEPTED_REQUEST_TTL_SECS as MAX_SIGNING_TIMEOUT_SECS;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default)]
    pub timeout: TimeoutConfig,
    #[serde(default)]
    pub bluetooth: BluetoothConfig,
    #[serde(default)]
    pub attestation: AttestationConfig,
    /// Override the default HTTPS base URL of the WebSocket relay and wake service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Unix socket path (Linux/macOS) or named pipe path (Windows).
    #[serde(default)]
    pub socket_path: PathBuf,

    /// Friendly client hostname displayed on the phone during pairing and prompts.
    #[serde(default = "default_hostname")]
    pub hostname: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path().unwrap_or_default(),
            hostname: default_hostname(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeoutConfig {
    /// Maximum time for TLS setup or a complete key sync page, including retries.
    #[serde(default = "default_device_timeout", with = "duration_serde")]
    pub device: Duration,

    /// Overall deadline for a signing or import exchange, including TLS setup.
    #[serde(default = "default_signing_timeout", with = "duration_serde")]
    pub signing: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            device: default_device_timeout(),
            signing: default_signing_timeout(),
        }
    }
}

pub(crate) fn default_device_timeout() -> Duration {
    // A cold WinRT GATT lookup can consume 7–10 s before the first write.
    // Leave room for one fresh connection and the authenticated page reply.
    Duration::from_secs(if cfg!(all(windows, feature = "bluetooth")) {
        20
    } else {
        10
    })
}

fn default_signing_timeout() -> Duration {
    Duration::from_secs(180)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BluetoothConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for BluetoothConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationConfig {
    /// Expected Android package name in `attestationApplicationId` (tag 709).
    #[serde(default = "default_app_package")]
    pub app_package: String,
    /// Allowed 64-hex SHA-256 APK signing certificate digests (overrides the built-in default pin).
    #[serde(default)]
    pub app_signing_cert_sha256: Vec<String>,
    /// Disable Android package and APK signing certificate pinning (e.g. for self-built APKs).
    #[serde(default)]
    pub disable_app_pinning: bool,
    /// Trust locked `SelfSigned` devices listed in GrapheneOS's signed `attestation.json`.
    #[serde(default = "default_true")]
    pub trust_grapheneos: bool,
    /// Additional allowed 64-hex non-zero SHA-256 AVB `verifiedBootKey` digests for `SelfSigned`.
    #[serde(default)]
    pub allowed_verified_boot_keys: Vec<String>,
}

impl Default for AttestationConfig {
    fn default() -> Self {
        Self {
            app_package: default_app_package(),
            app_signing_cert_sha256: Vec::new(),
            disable_app_pinning: false,
            trust_grapheneos: true,
            allowed_verified_boot_keys: Vec::new(),
        }
    }
}

fn default_app_package() -> String {
    DEFAULT_APP_PACKAGE.to_owned()
}

fn parse_sha256_hex(field: &str, raw: &str, require_nonzero: bool) -> Result<[u8; 32]> {
    ensure!(
        raw.len() == 64 && raw.is_ascii(),
        "invalid {field} entry: expected 64 hex characters (SHA-256)"
    );
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out)
        .with_context(|| format!("invalid {field} entry: expected 64 hex characters (SHA-256)"))?;
    if require_nonzero {
        ensure!(
            out != [0u8; 32],
            "invalid {field} entry: must not be all-zero"
        );
    }
    Ok(out)
}

struct ParsedAttestationFields {
    signing_cert_digests: Vec<[u8; 32]>,
    allowed_verified_boot_keys: Vec<[u8; 32]>,
}

impl AttestationConfig {
    fn parse_fields(&self) -> Result<ParsedAttestationFields> {
        ensure!(
            !self.app_package.is_empty()
                && !self
                    .app_package
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "attestation.app_package must be non-empty without whitespace or control characters"
        );
        let signing_cert_digests = self
            .app_signing_cert_sha256
            .iter()
            .map(|s| parse_sha256_hex("attestation.app_signing_cert_sha256", s, false))
            .collect::<Result<Vec<_>>>()?;
        let allowed_verified_boot_keys = self
            .allowed_verified_boot_keys
            .iter()
            .map(|s| parse_sha256_hex("attestation.allowed_verified_boot_keys", s, true))
            .collect::<Result<Vec<_>>>()?;
        Ok(ParsedAttestationFields {
            signing_cert_digests,
            allowed_verified_boot_keys,
        })
    }

    /// Validate field syntax without requiring a signing certificate pin to be populated yet, so
    /// non-attestation commands (`start-agent`, `device`, `keys list`) work with default config.
    pub fn validate(&self) -> Result<()> {
        self.parse_fields()?;
        Ok(())
    }

    /// Build a ready-to-enforce [`AttestationPolicy`], failing closed when app pinning is enabled
    /// and no signing certificate SHA-256 digest is configured.
    pub fn to_policy(&self) -> Result<AttestationPolicy> {
        let ParsedAttestationFields {
            signing_cert_digests: configured_digests,
            allowed_verified_boot_keys,
        } = self.parse_fields()?;
        let expected_app = if self.disable_app_pinning {
            None
        } else {
            let signing_cert_sha256_digests = if !configured_digests.is_empty() {
                configured_digests
            } else if self.app_package == DEFAULT_APP_PACKAGE {
                DEFAULT_APP_SIGNING_CERT_SHA256.to_vec()
            } else {
                Vec::new()
            };
            Some(ExpectedAppPolicy {
                package_name: self.app_package.clone(),
                signing_cert_sha256_digests,
            })
        };
        let policy = AttestationPolicy {
            expected_app,
            trust_grapheneos: self.trust_grapheneos,
            allowed_verified_boot_keys,
            min_grapheneos_timestamp: None,
        };
        policy.validate()?;
        Ok(policy)
    }
}

fn default_true() -> bool {
    true
}

pub fn default_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".to_string())
}

fn project_dirs_from(dirs: Option<ProjectDirs>) -> Result<ProjectDirs> {
    dirs.context(
        "could not determine per-user passhkey directory (HOME/XDG directory environment unavailable); pass --config/--state explicitly",
    )
}

pub fn config_dir() -> Result<PathBuf> {
    Ok(
        project_dirs_from(ProjectDirs::from("dev", "passhkey", "passhkey"))?
            .config_dir()
            .to_path_buf(),
    )
}

pub fn data_dir() -> Result<PathBuf> {
    Ok(
        project_dirs_from(ProjectDirs::from("dev", "passhkey", "passhkey"))?
            .data_local_dir()
            .to_path_buf(),
    )
}

pub fn default_config_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config.toml"))
}

pub fn default_state_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("state.json"))
}

pub fn default_socket_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        Ok(PathBuf::from(
            crate::ipc_security::windows_ipc::default_windows_pipe_name()?,
        ))
    }
    #[cfg(not(windows))]
    {
        Ok(data_dir()?.join("agent.sock"))
    }
}

/// Validate that a Windows named pipe path targets the local `\\.\pipe\` namespace (never a
/// remote `\\host\pipe\...` SMB/NTLM endpoint) with a non-empty, non-traversing pipe name.
pub fn validate_windows_pipe_name(raw: &str) -> Result<()> {
    const PREFIX: &str = r"\\.\pipe\";
    const MAX_PIPE_PATH_LEN: usize = 256;
    let Some(name) = raw.strip_prefix(PREFIX) else {
        bail!(r"Windows named pipe path must start with \\.\pipe\");
    };
    ensure!(
        !name.is_empty(),
        "Windows named pipe name must not be empty"
    );
    ensure!(
        raw.len() <= MAX_PIPE_PATH_LEN,
        "Windows named pipe path exceeds {MAX_PIPE_PATH_LEN} bytes"
    );
    ensure!(
        !name.contains(['\\', '/']) && name != "." && name != "..",
        "Windows named pipe name must not contain path separators or traversal components"
    );
    ensure!(
        !name.chars().any(char::is_control),
        "Windows named pipe name must not contain control characters"
    );
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) fn validate_windows_pipe_path(path: &Path) -> Result<()> {
    let raw = path
        .to_str()
        .context("Windows named pipe path must be valid UTF-8")?;
    validate_windows_pipe_name(raw)
}

impl Config {
    pub fn wake_url(&self) -> &str {
        self.wake_url
            .as_deref()
            .unwrap_or(passhkey_protocol::wake::DEFAULT_WAKE_URL)
    }

    pub fn validate(&self) -> Result<()> {
        if self.agent.socket_path.as_os_str().is_empty() {
            bail!("agent.socket_path must not be empty");
        }
        #[cfg(windows)]
        {
            validate_windows_pipe_path(&self.agent.socket_path)
                .context("invalid agent.socket_path")?;
            validate_windows_pipe_path(&crate::control_ipc::control_socket_path(
                &self.agent.socket_path,
            ))
            .context("invalid derived control pipe path for agent.socket_path")?;
        }
        for (name, timeout) in [
            ("device", self.timeout.device),
            ("signing", self.timeout.signing),
        ] {
            if timeout > Duration::from_secs(MAX_SIGNING_TIMEOUT_SECS) {
                bail!(
                    "timeout.{name} ({timeout:?}) exceeds maximum allowed request TTL ({MAX_SIGNING_TIMEOUT_SECS}s)"
                );
            }
        }
        if let Some(raw) = &self.wake_url {
            passhkey_protocol::wake::base_url(raw).context("invalid wake_url")?;
        }
        self.attestation.validate()?;
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        let mut cfg: Self = match std::fs::read_to_string(path) {
            Ok(raw) => toml::from_str(&raw)
                .with_context(|| format!("failed parsing config at {}", path.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Distinguish a genuinely absent file from a dangling symlink.
                match std::fs::symlink_metadata(path) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        bail!("config path {} is a dangling symlink", path.display());
                    }
                    Ok(_) => {
                        return Err(err).with_context(|| {
                            format!("failed reading config at {}", path.display())
                        });
                    }
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(meta_err) => {
                        return Err(meta_err).with_context(|| {
                            format!("failed inspecting config at {}", path.display())
                        });
                    }
                }
                Self {
                    agent: AgentConfig {
                        socket_path: default_socket_path()?,
                        hostname: default_hostname(),
                    },
                    ..Self::default()
                }
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed reading config at {}", path.display()));
            }
        };
        if cfg.agent.socket_path.as_os_str().is_empty() {
            cfg.agent.socket_path = default_socket_path()?;
        }
        match std::env::var("PASSHKEY_WAKE_URL") {
            Ok(url) => cfg.wake_url = Some(url),
            Err(std::env::VarError::NotPresent) => {}
            Err(err) => return Err(err).context("invalid PASSHKEY_WAKE_URL"),
        }
        cfg.validate()
            .with_context(|| format!("invalid config at {}", path.display()))?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_timeout_durations_from_toml() {
        let cfg: Config = toml::from_str(
            r#"
[timeout]
device = "500ms"
signing = "30s"
"#,
        )
        .unwrap();
        assert_eq!(cfg.timeout.device, Duration::from_millis(500));
        assert_eq!(cfg.timeout.signing, Duration::from_secs(30));

        let serialized = toml::to_string_pretty(&cfg).unwrap();
        assert!(serialized.contains("device = \"500ms\""), "{serialized}");
        assert!(serialized.contains("signing = \"30s\""), "{serialized}");
    }

    #[test]
    fn omitted_wake_url_uses_hosted_relay() {
        for config in [Config::default(), toml::from_str("").unwrap()] {
            assert_eq!(config.wake_url(), "https://passhkey.jmgao.dev/api");
        }
    }

    #[test]
    fn wake_url_accepts_https_base_urls() {
        let mut cfg = Config::default();
        for valid in [
            "https://wake.example.com",
            "https://wake.example.com:8443/",
            "https://passhkey.jmgao.dev/api",
            "https://example.com/nested/path/",
        ] {
            cfg.wake_url = Some(valid.into());
            assert!(cfg.validate().is_ok(), "{valid}");
            assert_eq!(cfg.wake_url(), valid);
        }
        for invalid in [
            "",
            "http://wake.example.com",
            "https:///wake.example.com",
            "https://@wake.example.com",
            "https://wake.example.com/api//wake",
            "https://wake.example.com/a/..",
            "https://wake.example.com?",
            "https://wake.example.com#",
        ] {
            cfg.wake_url = Some(invalid.into());
            assert!(cfg.validate().is_err(), "{invalid}");
        }
    }

    #[test]
    fn bounds_device_and_signing_timeouts_by_the_request_ttl() {
        let mut cfg = Config::default();
        cfg.timeout.device = Duration::from_secs(600);
        cfg.timeout.signing = Duration::from_secs(600);
        cfg.validate().unwrap();
        cfg.timeout.device += Duration::from_millis(1);
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("timeout.device")
        );
    }

    #[test]
    fn rejects_excessive_signing_timeout() {
        let dir = std::env::temp_dir().join(format!("passhkey_cfg_bounds_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let bad_path = dir.join("bad.toml");
        std::fs::write(&bad_path, "[timeout]\nsigning = \"601s\"\n").unwrap();
        assert!(
            Config::load_or_default(&bad_path).is_err(),
            "timeout.signing > 600s must be rejected"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_project_dirs_fails_closed_without_relative_fallback() {
        assert!(project_dirs_from(None).is_err());
        let mut cfg = Config::default();
        cfg.agent.socket_path = PathBuf::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validates_local_windows_pipe_names() {
        for valid in [
            r"\\.\pipe\passhkey-ssh-agent-S-1-5-21-1-2-3-1001",
            r"\\.\pipe\openssh-ssh-agent",
            r"\\.\pipe\passhkey.test_1",
        ] {
            assert!(
                validate_windows_pipe_path(Path::new(valid)).is_ok(),
                "{valid}"
            );
        }
        let too_long = format!(r"\\.\pipe\{}", "a".repeat(250));
        for invalid in [
            "",
            r"\\.\pipe\",
            r"\\.\pipe\.",
            r"\\.\pipe\..",
            r"\\.\pipe\..\other",
            r"\\.\pipe\sub\name",
            r"\\.\pipe\sub/name",
            r"\\evil.example\pipe\passhkey",
            r"\\localhost\pipe\passhkey",
            r"\\?\pipe\passhkey",
            "//./pipe/passhkey",
            r"C:\temp\agent.sock",
            "\\\\.\\pipe\\bad\0name",
            "\\\\.\\pipe\\bad\nname",
            too_long.as_str(),
        ] {
            assert!(
                validate_windows_pipe_name(invalid).is_err(),
                "must reject {invalid:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_config_fields() {
        for raw in [
            "unknown = 1\n",
            "[agent]\nextra = true\n",
            "[timeout]\nextra = \"1s\"\n",
            "[bluetooth]\nextra = false\n",
            "[attestation]\nextra = true\n",
        ] {
            assert!(toml::from_str::<Config>(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn attestation_config_defaults_validation_and_policy() {
        let cfg = Config::default();
        assert_eq!(cfg.attestation.app_package, DEFAULT_APP_PACKAGE);
        assert!(cfg.attestation.trust_grapheneos);
        assert!(!cfg.attestation.disable_app_pinning);
        cfg.validate().unwrap();
        let default_policy = cfg.attestation.to_policy();
        if DEFAULT_APP_SIGNING_CERT_SHA256.is_empty() {
            let err = default_policy.unwrap_err();
            assert!(err.to_string().contains("app_signing_cert_sha256"), "{err}");
        } else {
            assert_eq!(default_policy.unwrap(), AttestationPolicy::default());
        }

        let mut pinned = cfg.attestation.clone();
        pinned.app_signing_cert_sha256 = vec!["aB".repeat(32)];
        pinned.allowed_verified_boot_keys = vec!["11".repeat(32)];
        let policy = pinned.to_policy().unwrap();
        assert_eq!(
            policy.expected_app.unwrap().signing_cert_sha256_digests,
            vec![[0xAB; 32]]
        );
        assert_eq!(policy.allowed_verified_boot_keys, vec![[0x11; 32]]);

        let mut disabled = cfg.attestation.clone();
        disabled.disable_app_pinning = true;
        disabled.trust_grapheneos = false;
        let policy = disabled.to_policy().unwrap();
        assert!(policy.expected_app.is_none());
        assert!(!policy.trust_grapheneos);

        for bad in [
            AttestationConfig {
                app_package: String::new(),
                ..Default::default()
            },
            AttestationConfig {
                app_package: "dev.bad pkg".into(),
                ..Default::default()
            },
            AttestationConfig {
                app_signing_cert_sha256: vec!["deadbeef".into()],
                ..Default::default()
            },
            AttestationConfig {
                app_signing_cert_sha256: vec!["zz".repeat(32)],
                ..Default::default()
            },
            AttestationConfig {
                allowed_verified_boot_keys: vec!["00".repeat(32)],
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(bad.to_policy().is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_or_default_rejects_dangling_symlink_and_unreadable_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("passhkey_cfg_io_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        assert!(Config::load_or_default(&dir.join("missing.toml")).is_ok());

        let dangling = dir.join("dangling.toml");
        std::os::unix::fs::symlink(dir.join("nonexistent.toml"), &dangling).unwrap();
        let err = Config::load_or_default(&dangling).unwrap_err();
        assert!(err.to_string().contains("dangling symlink"), "{err:#}");

        let unreadable = dir.join("unreadable.toml");
        std::fs::write(&unreadable, "").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(Config::load_or_default(&unreadable).is_err());
        }
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
