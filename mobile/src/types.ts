export type SshKeyAlgorithm =
  | "ml_dsa44_ed25519"
  | "ed25519"
  | "ecdsa_p384"
  | "ml_dsa87_p384"
  | "rsa3072"
  | "rsa4096";

export type ProtectionTier =
  | "hardware_signing_key"
  | "hybrid_hardware_plus_sealed_pqc"
  | "hardware_sealed_software_key"
  | "software_only";

export type HardwareSecurityLevel =
  | "strong_box"
  | "tee"
  | "secure_enclave"
  | "software";

export interface KeystoreCapabilities {
  aesGcmSecurityLevel: HardwareSecurityLevel;
  ed25519SecurityLevel: HardwareSecurityLevel;
  ecP384SecurityLevel: HardwareSecurityLevel;
  rsa3072SecurityLevel: HardwareSecurityLevel;
  rsa4096SecurityLevel: HardwareSecurityLevel;
}

export type KeystoreKeyStatus = "valid" | "invalidated" | "incompatible" | "missing";

export type BiometricAuthPolicy =
  | { kind: "per_operation_crypto_object" }
  | { kind: "auth_window"; seconds: number };

export interface PublicKeySummary {
  key_id: string;
  label: string;
  algorithm: SshKeyAlgorithm;
  ssh_public_key_blob: string;
  certificates?: string[];
  fingerprint_sha256: string;
  protection_tier: ProtectionTier;
  security_level: HardwareSecurityLevel;
  auth_policy: BiometricAuthPolicy;
  invalidate_on_biometric_enrollment: boolean;
}

export interface CertificateDetails {
  fingerprint: string;
  issuer: string;
  algorithm: string;
  keyId: string;
  principals: string[];
  serial: string;
  validAfter: string;
  validBefore: string;
  criticalOptions: [string, string][];
  extensions: [string, string][];
}

export interface StoredMobileKey {
  summary: PublicKeySummary;
  certificateDetails: CertificateDetails[];
  authorizedKeyLine: string;
}

export interface PairingPreview {
  handle: string;
  hostname: string;
  shortFingerprint: string;
  phoneFingerprint: string;
  expiresAt: number;
  expired: boolean;
  remote: boolean;
  remoteAvailable: boolean;
  remoteEnabled: boolean;
}

export interface MobileSettings {
  bleServerEnabled: boolean;
  remoteSetupComplete: boolean;
  remoteEnabled: boolean;
  wakeUrl: string;
  invalidateOnBiometricEnrollment: boolean;
  allowUnverifiedPublicKey: boolean;
  allowSoftwareKeys: boolean;
}

export interface PairedDesktopView {
  pairingIdHex: string;
  hostname: string;
  agentPkShortHash: string;
  active: boolean;
  usesRemote: boolean;
  lastUsedAt: number | null;
}

export interface KnownHostEntry {
  host: string;
  hostKeyFingerprint: string;
  hostKeyAlgorithm: string;
  firstSeenAt: number;
}

export type ActivityKind =
  | "sign_approved"
  | "sign_failed"
  | "sign_denied"
  | "sign_cancelled"
  | "sign_expired"
  | "client_paired"
  | "client_unpaired"
  | "key_generated"
  | "key_imported"
  | "key_renamed"
  | "key_deleted"
  | "certificate_attached"
  | "certificate_deleted";

export interface ActivityEntry {
  id: string;
  timestamp: number;
  kind: ActivityKind;
  title: string;
  subtitle: string;
  messageHash: string | null;
  transport: string | null;
  hostVerified?: boolean | null;
  protectionTier?: ProtectionTier | null;
}

export interface UnverifiedDesktopContext {
  peer_process_name: string | null;
  peer_pid: number | null;
  target_host: string | null;
}

export type ParsedSignPayload =
  | {
      kind: "user_auth";
      session_id: number[];
      username: string;
      service: string;
      algorithm: string;
      public_key_blob: number[];
    }
  | {
      kind: "ssh_sig";
      namespace: string;
      hash_algorithm: string;
      message_hash: number[];
    };

export type HostVerificationSummary =
  | {
      status: "known_host_match";
      host: string;
      host_key_fingerprint: string;
      host_key_algorithm: string;
      is_forwarding_reported_by_client: boolean;
    }
  | {
      status: "verified_new_host";
      default_name: string | null;
      existing_fingerprint_for_default_name: string | null;
      host_key_fingerprint: string;
      host_key_algorithm: string;
      is_forwarding_reported_by_client: boolean;
    }
  | {
      status: "hostbound_without_session_proof";
      known_host: string | null;
      reported_host: string | null;
      host_key_fingerprint: string;
      host_key_algorithm: string;
    }
  | {
      status: "unverified_non_hostbound";
      reported_host: string | null;
      session_bind_host_key_fingerprint: string;
      session_bind_host_key_algorithm: string;
    }
  | {
      status: "unverified_absent_proof";
      reported_host: string | null;
    };

export interface PendingApprovalView {
  requestHandle: string;
  requestIdHex: string;
  transport: "bluetooth_le" | "relay";
  expiresAt: number;
  pairedDesktopHostname: string;
  pairedDesktopShortHash: string;
  keyId: string;
  keyLabel: string;
  keyAlgorithm: string;
  keyFingerprint: string;
  certificateCaFingerprint?: string;
  parsedPayload: ParsedSignPayload;
  hostVerification: HostVerificationSummary;
  unverifiedDesktopContext: UnverifiedDesktopContext;
  viaForwardedAgent: boolean;
  forwardedViaHosts: string[];
  derivedPromptTitle: string;
  derivedPromptSubtitle: string;
  notificationTitle: string;
  notificationBody: string;
  allowQuickApprove: boolean;
}
