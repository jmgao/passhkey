//! User-facing diff of the cached and freshly synced SSH identities.
use std::collections::HashMap;
use std::fmt::Write;

use passhkey_crypto::keys::SshPublicKey;
use passhkey_crypto::ssh_wire::ssh_fingerprint_sha256;
use passhkey_protocol::types::PublicKeySummary;

use super::sanitize_terminal_str;

fn key_description(key: &PublicKeySummary) -> String {
    let alg = SshPublicKey::from_ssh_blob(&key.ssh_public_key_blob)
        .and_then(|pk| pk.signing_algorithm())
        .unwrap_or(key.algorithm)
        .ssh_name();
    format!(
        "{:?} ({alg} {})",
        sanitize_terminal_str(&key.label),
        ssh_fingerprint_sha256(&key.ssh_public_key_blob)
    )
}

fn protection_description(key: &PublicKeySummary) -> String {
    format!(
        "{:?} / {:?} / {:?}, invalidate on enrollment: {}",
        key.protection_tier,
        key.security_level,
        key.auth_policy,
        key.invalidate_on_biometric_enrollment
    )
}

fn by_blob(keys: &[PublicKeySummary]) -> HashMap<&[u8], &PublicKeySummary> {
    keys.iter()
        .map(|key| (key.ssh_public_key_blob.as_slice(), key))
        .collect()
}

pub(super) fn format_changes(before: &[PublicKeySummary], after: &[PublicKeySummary]) -> String {
    let before_by_blob = by_blob(before);
    let after_by_blob = by_blob(after);
    let mut output = String::new();

    for key in before {
        if !after_by_blob.contains_key(key.ssh_public_key_blob.as_slice()) {
            writeln!(output, "Removed key {}", key_description(key)).unwrap();
        }
    }
    for key in after {
        let Some(old) = before_by_blob.get(key.ssh_public_key_blob.as_slice()) else {
            writeln!(output, "Added key {}", key_description(key)).unwrap();
            continue;
        };
        let description = key_description(key);
        if old.label != key.label {
            writeln!(
                output,
                "Renamed key {:?} to {description}",
                sanitize_terminal_str(&old.label)
            )
            .unwrap();
        }
        if old.protection_tier != key.protection_tier
            || old.security_level != key.security_level
            || old.auth_policy != key.auth_policy
            || old.invalidate_on_biometric_enrollment != key.invalidate_on_biometric_enrollment
        {
            writeln!(
                output,
                "Updated protection for key {description}: {} -> {}",
                protection_description(old),
                protection_description(key)
            )
            .unwrap();
        }
        for cert in &old.certificates {
            if !key.certificates.contains(cert) {
                writeln!(
                    output,
                    "Removed certificate {} (CA {}) from key {description}",
                    cert.details().fingerprint,
                    cert.issuer()
                )
                .unwrap();
            }
        }
        for cert in &key.certificates {
            if !old.certificates.contains(cert) {
                writeln!(
                    output,
                    "Added certificate {} (CA {}) to key {description}",
                    cert.details().fingerprint,
                    cert.issuer()
                )
                .unwrap();
            }
        }
    }

    if output.is_empty() {
        output.push_str("No key changes.\n");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::keys::{
        BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
        SshKeyAlgorithm,
    };

    fn key(seed: u8, label: &str) -> PublicKeySummary {
        let public = SoftwareKeyPair::Ed25519 {
            ed25519_seed: [seed; 32],
        }
        .public_key()
        .unwrap();
        PublicKeySummary {
            key_id: seed.to_string(),
            label: label.into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: public.to_ssh_blob(),
            certificates: Vec::new(),
            fingerprint_sha256: public.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        }
    }

    #[test]
    fn reports_added_removed_and_renamed_keys_and_protection_changes() {
        let before = [key(1, "obsolete"), key(2, "personal")];
        let mut after = [key(2, "new\u{1b} name"), key(3, "work")];
        after[0].security_level = HardwareSecurityLevel::StrongBox;
        let changes = format_changes(&before, &after);
        assert!(changes.contains("Removed key \"obsolete\""));
        assert!(changes.contains("Added key \"work\""));
        assert!(changes.contains("Renamed key \"personal\" to \"new\u{FFFD} name\""));
        assert!(changes.contains("Updated protection for key \"new\u{FFFD} name\""));
        assert!(!changes.contains('\u{1b}'));
        assert_eq!(changes.lines().count(), 4);
    }

    #[test]
    fn reordering_keys_is_not_a_change() {
        let before = [key(1, "first"), key(2, "second")];
        let after = [before[1].clone(), before[0].clone()];
        assert_eq!(format_changes(&before, &after), "No key changes.\n");
    }

    #[test]
    fn reports_certificate_replacement_by_fingerprint() {
        use passhkey_crypto::openssh::UserCertificate;
        use ssh_key::{PrivateKey, PublicKey, certificate::Builder, private::Ed25519Keypair};

        let mut before = key(1, "work");
        let mut after = before.clone();
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[2; 32]).into(), "").unwrap();
        let public = PublicKey::from_bytes(&before.ssh_public_key_blob).unwrap();
        let issue = |serial| {
            let mut cert =
                Builder::new(vec![0; 32], public.key_data().clone(), 0, u64::MAX).unwrap();
            cert.serial(serial)
                .unwrap()
                .valid_principal("alice")
                .unwrap();
            UserCertificate::parse(&cert.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
        };
        let old = issue(1);
        let new = issue(2);
        before.certificates.push(old.clone());
        after.certificates.push(new.clone());
        let changes = format_changes(&[before], &[after]);
        assert!(changes.contains(&format!(
            "Removed certificate {}",
            old.details().fingerprint
        )));
        assert!(changes.contains(&format!("Added certificate {}", new.details().fingerprint)));
        assert_eq!(changes.lines().count(), 2);
    }
}
