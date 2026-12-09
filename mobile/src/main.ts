import "./styles.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  ActivityEntry,
  ActivityKind,
  CertificateDetails,
  HardwareSecurityLevel,
  KeystoreCapabilities,
  KeystoreKeyStatus,
  KnownHostEntry,
  MobileSettings,
  PairedDesktopView,
  PairingPreview,
  PendingApprovalView,
  ProtectionTier,
  SshKeyAlgorithm,
  StoredMobileKey,
} from "./types";

declare global {
  interface Window {
    __passhkeyHandleBack?: () => boolean;
  }
}

type Page = "keys" | "generate-key" | "clients" | "activity" | "settings";
type RatingTone = "green" | "light-green" | "yellow" | "orange" | "red" | "muted";
type Badge = { label: string; tone: RatingTone };
type PermissionStep = "notifications" | "bluetooth";
type ConnectionPermissions = Record<PermissionStep, boolean>;
type PairingStatus = {
  kind: "info" | "error";
  message: string;
  phoneFingerprint?: string;
  pendingPairingIdHex?: string;
};
type BooleanSettingKey =
  | "invalidateOnBiometricEnrollment"
  | "allowUnverifiedPublicKey"
  | "allowSoftwareKeys";

type OpenMenu =
  | { kind: "clients-add" }
  | { kind: "client-item"; pairingIdHex: string }
  | { kind: "key-item"; keyId: string }
  | null;

type ActiveDialog =
  | { kind: "paste-link" }
  | { kind: "confirm-pair"; preview: PairingPreview }
  | { kind: "rename-client"; pairingIdHex: string; currentName: string }
  | { kind: "rename-key"; keyId: string; currentLabel: string }
  | {
      kind: "rename-host";
      hostKeyFingerprint: string;
      hostKeyAlgorithm: string;
      currentName: string;
    }
  | { kind: "confirm-unpair"; pairingIdHex: string; hostname: string }
  | { kind: "certificates"; keyId: string; confirm?: string; removing?: boolean }
  | { kind: "confirm-delete-key"; keyId: string; label: string }
  | { kind: "confirm-enroll-inval" }
  | null;

let activePage: Page = "keys";
let drawerOpen = false;
let drawerClosing = false;
let drawerCloseTimer: number | null = null;
let openMenu: OpenMenu = null;
let activeDialog: ActiveDialog = null;

let prevDrawerOpen = false;
let prevDrawerClosing = false;
let prevOpenMenuKey: string | null = null;
let prevDialog: ActiveDialog = null;
let prevApprovalHandle: string | null = null;
let animateMenuInCurrentRender = false;

function menuClass(): string {
  return animateMenuInCurrentRender ? "md-menu animate-in" : "md-menu";
}

type RelayEditor = {
  step: PermissionStep | "relay";
  enabled: boolean;
  wakeUrl: string;
  saving: "enable" | "disable" | "url" | null;
  error: string | null;
};

let startupError: string | null = null;
let settingsLoaded = false;
let settingsLoadError: string | null = null;
let relayEditor: RelayEditor | null = null;
let permissions: ConnectionPermissions = { notifications: false, bluetooth: false };
let bleOn = false;
let permissionQuery = 0;
let requesting: PermissionStep | null = null;
let changingRelay: "enable" | "disable" | null = null;
let relayError: string | null = null;
const MAX_QUEUED_PAIRING_PREVIEWS = 1;
const PAIR_CONFIRM_LOCKOUT_MS = 600;
const queuedPairingPreviews: PairingPreview[] = [];
let pairingInFlight = false;
let pairConfirmLockoutActive = false;
let pairConfirmLockoutTimer: number | null = null;
let pairConfirmLockoutHandle: string | null = null;

let initialStateLoaded = false;
let refreshGeneration = 0;
let keys: StoredMobileKey[] = [];
let pairedDesktops: PairedDesktopView[] = [];
let knownHosts: KnownHostEntry[] = [];
let activity: ActivityEntry[] = [];
let settings: MobileSettings = {
  bleServerEnabled: false,
  remoteSetupComplete: false,
  remoteEnabled: false,
  wakeUrl: "",
  invalidateOnBiometricEnrollment: false,
  allowUnverifiedPublicKey: false,
  allowSoftwareKeys: false,
};

let keystoreCaps: KeystoreCapabilities | null = null;
let probingCaps = false;
let keyStatuses: Record<string, KeystoreKeyStatus> = {};
let probingKeyStatuses = false;
let reprobeKeyStatusesQueued = false;

let selectedAlgorithm: SshKeyAlgorithm = "ml_dsa44_ed25519";
let isGeneratingKey = false;

let phoneFingerprint: string | null = null;
let pairingStatus: PairingStatus | null = null;
let activeApproval: PendingApprovalView | null = null;
let approvingHandle: string | null = null;
let expiryTimer: number | null = null;

const ICONS = {
  menu: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M3 18h18v-2H3v2zm0-5h18v-2H3v2zm0-7v2h18V6H3z"/></svg>`,
  back: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z"/></svg>`,
  add: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z"/></svg>`,
  moreVert: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M12 8c1.1 0 2-.9 2-2s-.9-2-2-2-2 .9-2 2 .9 2 2 2zm0 2c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2zm0 6c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2z"/></svg>`,
  key: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M12.65 10A6 6 0 1 0 7 18a5.98 5.98 0 0 0 5.65-4H17v4h4v-4h2v-4H12.65zM7 14c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2z"/></svg>`,
  devices: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M4 6h18V4H4c-1.1 0-2 .9-2 2v11H0v3h14v-3H4V6zm19 2h-6c-.55 0-1 .45-1 1v10c0 .55.45 1 1 1h6c.55 0 1-.45 1-1V9c0-.55-.45-1-1-1zm-1 9h-4v-7h4v7z"/></svg>`,
  history: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M13 3a9 9 0 0 0-9 9H1l3.89 3.89.07.14L9 12H6c0-3.87 3.13-7 7-7s7 3.13 7 7-3.13 7-7 7c-1.93 0-3.68-.79-4.94-2.06l-1.42 1.42A8.954 8.954 0 0 0 13 21a9 9 0 0 0 0-18zm-1 5v5l4.28 2.54.72-1.21-3.5-2.08V8H12z"/></svg>`,
  settings: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M19.14 12.94c.04-.31.06-.63.06-.94 0-.31-.02-.63-.06-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.49.49 0 0 0-.59-.22l-2.39.96a7.03 7.03 0 0 0-1.62-.94l-.36-2.54a.48.48 0 0 0-.48-.41h-3.84a.48.48 0 0 0-.48.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96a.49.49 0 0 0-.59.22L2.74 8.87a.48.48 0 0 0 .12.61l2.03 1.58c-.04.31-.06.63-.06.94s.02.63.06.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.37 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.48-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32a.49.49 0 0 0-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z"/></svg>`,
  qrScanner: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M9.5 6.5v3h-3v-3h3M11 5H5v6h6V5zm-1.5 9.5v3h-3v-3h3M11 13H5v6h6v-6zm6.5-6.5v3h-3v-3h3M19 5h-6v6h6V5zm-6 8h1.5v1.5H13V13zm1.5 1.5H16V16h-1.5v-1.5zM16 13h1.5v1.5H16V13zm-3 3h1.5v1.5H13V16zm1.5 1.5H16V19h-1.5v-1.5zM16 16h1.5v1.5H16V16zm1.5-1.5H19V16h-1.5v-1.5zm0 3H19V19h-1.5v-1.5zM22 7h-2V4h-3V2h5v5zm0 15v-5h-2v3h-3v2h5zM2 22h5v-2H4v-3H2v5zM2 2v5h2V4h3V2H2z"/></svg>`,
  link: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M3.9 12c0-1.71 1.39-3.1 3.1-3.1h4V7H7c-2.76 0-5 2.24-5 5s2.24 5 5 5h4v-1.9H7c-1.71 0-3.1-1.39-3.1-3.1zM8 13h8v-2H8v2zm9-6h-4v1.9h4c1.71 0 3.1 1.39 3.1 3.1s-1.39 3.1-3.1 3.1h-4V17h4c2.76 0 5-2.24 5-5s-2.24-5-5-5z"/></svg>`,
  edit: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1.003 1.003 0 0 0 0-1.42l-2.34-2.34a1.003 1.003 0 0 0-1.42 0l-1.83 1.83 3.75 3.75 1.84-1.82z"/></svg>`,
  linkOff: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M17 7h-4v1.9h4c1.71 0 3.1 1.39 3.1 3.1 0 1.43-.98 2.63-2.31 2.98l1.46 1.46C20.88 15.61 22 13.95 22 12c0-2.76-2.24-5-5-5zm-1 4h-2.19l2 2H16v-2zM2 4.27l3.11 3.11A4.991 4.991 0 0 0 2 12c0 2.76 2.24 5 5 5h4v-1.9H7c-1.71 0-3.1-1.39-3.1-3.1 0-1.59 1.21-2.9 2.76-3.07L8.73 11H8v2h2.73L13 15.27V17h1.73l4.01 4L20 19.74 3.27 3 2 4.27z"/></svg>`,
  copy: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>`,
  delete: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>`,
  checkCircle: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg>`,
  cancel: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.47 10-10S17.53 2 12 2zm5 13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 15.59 7 17 8.41 13.41 12 17 15.59z"/></svg>`,
  schedule: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z"/></svg>`,
  shield: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z"/></svg>`,
  close: `<svg class="md-icon sm" viewBox="0 0 24 24"><path d="M19 6.41 17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg>`,
  clearAll: `<svg class="md-icon" viewBox="0 0 24 24"><path d="M15 16h4v2h-4zm0-8h7v2h-7zm0 4h6v2h-6zM3 18c0 1.1.9 2 2 2h6c1.1 0 2-.9 2-2V8H3v10zM14 5h-3l-1-1H6L5 5H2v2h12z"/></svg>`,
};

interface AlgorithmSpec {
  sshName: string;
  strengthLabel: string;
  strengthTone: RatingTone;
  compatLabel: string;
  compatTone: RatingTone;
}

// Classical ECC strengths assume a 2^(n/3) attack, inferred from the NSA
// advisory deeming P-256 insecure while still permitting P-384.
const ALGORITHM_SPECS: Record<SshKeyAlgorithm, AlgorithmSpec> = {
  ml_dsa87_p384: {
    sshName: "ssh-mldsa87-p384",
    strengthLabel: "PQ Level 5",
    strengthTone: "green",
    compatLabel: "Unreleased OpenSSH",
    compatTone: "orange",
  },
  ml_dsa44_ed25519: {
    sshName: "ssh-mldsa44-ed25519",
    strengthLabel: "PQ Level 2",
    strengthTone: "light-green",
    compatLabel: "OpenSSH 10.6",
    compatTone: "yellow",
  },
  ecdsa_p384: {
    sshName: "ecdsa-sha2-nistp384",
    strengthLabel: "ECC 128 bit",
    strengthTone: "yellow",
    compatLabel: "OpenSSH 5.7+",
    compatTone: "green",
  },
  ed25519: {
    sshName: "ssh-ed25519",
    strengthLabel: "ECC 85 bit",
    strengthTone: "orange",
    compatLabel: "OpenSSH 6.5+",
    compatTone: "green",
  },
  rsa4096: {
    sshName: "rsa-4096",
    strengthLabel: "RSA 140 bit",
    strengthTone: "yellow",
    compatLabel: "OpenSSH 7.2+",
    compatTone: "green",
  },
  rsa3072: {
    sshName: "rsa-3072",
    strengthLabel: "RSA 128 bit",
    strengthTone: "yellow",
    compatLabel: "OpenSSH 7.2+",
    compatTone: "green",
  },
};

const ALGORITHM_ORDER: readonly SshKeyAlgorithm[] = [
  "ml_dsa87_p384",
  "ml_dsa44_ed25519",
  "ecdsa_p384",
  "ed25519",
  "rsa4096",
  "rsa3072",
];

function isAlgorithm(value: string | undefined): value is SshKeyAlgorithm {
  return value !== undefined && Object.hasOwn(ALGORITHM_SPECS, value);
}

function visibleAlgorithms(caps: KeystoreCapabilities | null): SshKeyAlgorithm[] {
  const showRsa3072 =
    caps !== null &&
    evaluateHsmSecurity("rsa3072", caps).tone !== evaluateHsmSecurity("rsa4096", caps).tone;
  return ALGORITHM_ORDER.filter((id) => id !== "rsa3072" || showRsa3072);
}

const SECURITY_RANK: Record<HardwareSecurityLevel, number> = {
  software: 0,
  tee: 1,
  strong_box: 2,
  secure_enclave: 2,
};

// Matches KeystoreManager.weakerSecurityLevel so hybrid previews agree with stored keys.
function weakerSecurityLevel(
  a: HardwareSecurityLevel,
  b: HardwareSecurityLevel,
): HardwareSecurityLevel {
  return SECURITY_RANK[a] <= SECURITY_RANK[b] ? a : b;
}

function evaluateHsmSecurity(alg: SshKeyAlgorithm, caps: KeystoreCapabilities | null): Badge {
  if (!caps) {
    return {
      tone: "muted",
      label: probingCaps ? "Testing…" : "Unknown",
    };
  }

  const sealedCpuBadge = (): Badge => ({
    tone: "red",
    label: caps.aesGcmSecurityLevel !== "software" ? "CPU (Sealed)" : "Software-only",
  });

  const nativeHwBadge = (level: HardwareSecurityLevel): Badge => {
    if (level === "strong_box") return { tone: "green", label: "StrongBox" };
    if (level !== "software") return { tone: "light-green", label: "Trusty (TEE)" };
    return { tone: "red", label: "Software-only" };
  };

  const hybridBadge = (hwLevel: HardwareSecurityLevel): Badge => {
    if (hwLevel === "software") {
      // Only Ed25519 has a hardware-sealed seed fallback for the classical key.
      return alg === "ml_dsa44_ed25519" ? sealedCpuBadge() : nativeHwBadge(hwLevel);
    }
    const effective = weakerSecurityLevel(hwLevel, caps.aesGcmSecurityLevel);
    if (effective === "software") {
      return { tone: "red", label: "Software-only" };
    }
    const hwName = effective === "strong_box" ? "StrongBox" : "Trusty";
    return { tone: "orange", label: `${hwName} + CPU` };
  };

  switch (alg) {
    case "ecdsa_p384":
      return nativeHwBadge(caps.ecP384SecurityLevel);
    case "rsa3072":
      return nativeHwBadge(caps.rsa3072SecurityLevel);
    case "rsa4096":
      return nativeHwBadge(caps.rsa4096SecurityLevel);
    case "ed25519":
      return caps.ed25519SecurityLevel !== "software"
        ? nativeHwBadge(caps.ed25519SecurityLevel)
        : sealedCpuBadge();
    case "ml_dsa44_ed25519":
      return hybridBadge(caps.ed25519SecurityLevel);
    case "ml_dsa87_p384":
      return hybridBadge(caps.ecP384SecurityLevel);
  }
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    // Fallback for Android WebView without Clipboard API permission
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.className = "clipboard-fallback";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
}

function showToast(msg: string, longDuration = false) {
  void invoke("show_toast", { message: msg, longDuration }).catch((e) => {
    console.warn("show_toast failed:", e);
  });
}

function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function keyHsmBadge(k: StoredMobileKey): Badge {
  const level = k.summary.security_level;
  const tier = k.summary.protection_tier;
  if (level === "software" || tier === "software_only") {
    return { label: "Software-only", tone: "red" };
  }
  switch (tier) {
    case "hardware_sealed_software_key":
      return { label: "CPU (Sealed)", tone: "red" };
    case "hybrid_hardware_plus_sealed_pqc":
      return {
        label: level === "strong_box" ? "StrongBox + CPU" : "Trusty + CPU",
        tone: "orange",
      };
    case "hardware_signing_key":
      switch (level) {
        case "strong_box":
          return { label: "StrongBox", tone: "green" };
        case "tee":
          return { label: "Trusty (TEE)", tone: "light-green" };
        case "secure_enclave":
          return { label: "Secure Enclave", tone: "green" };
      }
  }
}

const TIMESPAN_UNITS = [
  { name: "year", seconds: 365 * 86400 },
  { name: "month", seconds: 30 * 86400 },
  { name: "week", seconds: 7 * 86400 },
  { name: "day", seconds: 86400 },
  { name: "hour", seconds: 3600 },
  { name: "minute", seconds: 60 },
] as const;

// Switch to a larger unit only at >= 2x (e.g. "13 days ago" -> "2 weeks ago").
function formatFriendlyTimespan(unixSec: number): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const diff = Math.max(0, nowSec - unixSec);
  if (diff < 5) return "Just now";

  for (const unit of TIMESPAN_UNITS) {
    if (diff >= 2 * unit.seconds) {
      return `${Math.floor(diff / unit.seconds)} ${unit.name}s ago`;
    }
  }
  return `${diff} seconds ago`;
}

const STARTUP_RETRY_DELAYS = [100, 250, 500, 1000] as const;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function ensureKeystoreCapabilitiesProbed() {
  if (keystoreCaps || probingCaps) return;
  probingCaps = true;
  if (activePage === "generate-key") {
    render();
  }
  try {
    keystoreCaps = await invoke<KeystoreCapabilities>("get_keystore_capabilities");
  } catch (e) {
    console.warn("Keystore capability probe failed:", e);
  } finally {
    probingCaps = false;
    if (activePage === "generate-key") {
      render();
    }
  }
}

async function probeKeyStatuses() {
  if (probingKeyStatuses) {
    reprobeKeyStatusesQueued = true;
    return;
  }
  probingKeyStatuses = true;
  try {
    do {
      reprobeKeyStatusesQueued = false;
      const next = await invoke<Record<string, KeystoreKeyStatus>>("probe_key_statuses");
      const prevKeys = Object.keys(keyStatuses);
      const nextKeys = Object.keys(next);
      const changed =
        prevKeys.length !== nextKeys.length ||
        nextKeys.some((id) => keyStatuses[id] !== next[id]);
      keyStatuses = next;
      if (changed && activePage === "keys") {
        render();
      }
    } while (reprobeKeyStatusesQueued);
  } catch (e) {
    console.warn("Keystore status probe failed:", e);
  } finally {
    probingKeyStatuses = false;
  }
}

async function refreshState(): Promise<boolean> {
  if (startupError !== null) return false;
  const generation = ++refreshGeneration;
  let ok = false;
  try {
    const [k, d, kh, act, fp] = await Promise.all([
      invoke<StoredMobileKey[]>("list_keys"),
      invoke<PairedDesktopView[]>("list_paired_desktops"),
      invoke<KnownHostEntry[]>("list_known_hosts"),
      invoke<ActivityEntry[]>("list_activity"),
      invoke<string>("get_phone_fingerprint"),
    ]);
    if (generation !== refreshGeneration || startupError !== null) return false;
    keys = k;
    pairedDesktops = d;
    knownHosts = kh;
    activity = act;
    phoneFingerprint = fp;
    if (pairingStatus?.kind === "info" && pairingStatus.pendingPairingIdHex) {
      const pendingId = pairingStatus.pendingPairingIdHex;
      const matched = pairedDesktops.find((x) => x.pairingIdHex === pendingId);
      if (matched?.active) {
        pairingStatus = null;
        showToast(`Paired with ${matched.hostname}`);
      } else if (!matched) {
        pairingStatus = null;
      }
    }
    initialStateLoaded = true;
    ok = true;
  } catch (e) {
    if (generation !== refreshGeneration || startupError !== null) return false;
    console.warn("Running outside Tauri runtime or error refreshing:", e);
  }
  render();
  if (ok) {
    void probeKeyStatuses();
  }
  return ok;
}

function clearActiveApproval() {
  activeApproval = null;
  if (expiryTimer !== null) {
    window.clearInterval(expiryTimer);
    expiryTimer = null;
  }
}

function scheduleLocalExpiry() {
  if (expiryTimer !== null) {
    window.clearInterval(expiryTimer);
  }
  expiryTimer = window.setInterval(() => {
    const now = Math.floor(Date.now() / 1000);
    if (!activeApproval || now > activeApproval.expiresAt) {
      clearActiveApproval();
      render();
      return;
    }
    const el = document.getElementById("approval-countdown");
    if (el) {
      el.textContent = `Expires in ${Math.max(0, activeApproval.expiresAt - now)}s`;
    }
  }, 500);
}

const PAGE_TITLES: Record<Page, string> = {
  keys: "Keys",
  "generate-key": "Generate Key",
  clients: "Clients",
  activity: "Activity",
  settings: "Settings",
};

function isPage(value: string | undefined): value is Page {
  return value !== undefined && Object.hasOwn(PAGE_TITLES, value);
}

function renderTopBar(): string {
  const isSubView = activePage === "generate-key";
  const leftBtn = isSubView
    ? `<button class="md-icon-btn" id="btn-nav-back" aria-label="Back">${ICONS.back}</button>`
    : `<button class="md-icon-btn" id="btn-open-drawer" aria-label="Open menu">${ICONS.menu}</button>`;

  let rightActions = "";
  if (activePage === "keys") {
    rightActions = `
      <button class="md-icon-btn" id="btn-keys-add" aria-label="Generate key">
        ${ICONS.add}
      </button>
    `;
  } else if (activePage === "clients") {
    const menuOpen = openMenu?.kind === "clients-add";
    rightActions = `
      <div class="md-menu-anchor">
        <button class="md-icon-btn" id="btn-clients-add" aria-label="Add client" aria-expanded="${menuOpen}">
          ${ICONS.add}
        </button>
        ${
          menuOpen
            ? `<div class="${menuClass()}" role="menu">
                 <button class="md-menu-item" id="menu-scan-qr" role="menuitem">
                   ${ICONS.qrScanner}
                   <span>Scan QR Code</span>
                 </button>
                 <button class="md-menu-item" id="menu-paste-link" role="menuitem">
                   ${ICONS.link}
                   <span>Paste Pairing Link</span>
                 </button>
               </div>`
            : ""
        }
      </div>
    `;
  } else if (activePage === "activity" && activity.length > 0) {
    rightActions = `
      <button class="md-icon-btn" id="btn-clear-activity" aria-label="Clear activity" title="Clear activity">
        ${ICONS.clearAll}
      </button>
    `;
  }

  return `
    <header class="md-topbar">
      ${leftBtn}
      <h1 class="md-topbar-title">${escapeHtml(PAGE_TITLES[activePage])}</h1>
      <div class="md-topbar-actions">${rightActions}</div>
    </header>
  `;
}

function renderDrawer(animateIn: boolean, animateOut: boolean): string {
  if (!drawerOpen && !drawerClosing) return "";

  let animClass = "";
  if (animateOut) animClass = " animate-out";
  else if (animateIn) animClass = " animate-in";

  const navItems: Array<{ page: Page; label: string; icon: string; badge?: string }> = [
    { page: "keys", label: "Keys", icon: ICONS.key, badge: keys.length ? String(keys.length) : undefined },
    {
      page: "clients",
      label: "Clients",
      icon: ICONS.devices,
      badge: pairedDesktops.length ? String(pairedDesktops.length) : undefined,
    },
    {
      page: "activity",
      label: "Activity",
      icon: ICONS.history,
      badge: activity.length ? String(activity.length) : undefined,
    },
    { page: "settings", label: "Settings", icon: ICONS.settings },
  ];

  const isNavActive = (p: Page) =>
    activePage === p || (p === "keys" && activePage === "generate-key");

  return `
    <div class="md-scrim${animClass}" id="drawer-scrim"></div>
    <aside class="md-drawer${animClass}" aria-label="Navigation">
      <nav class="md-drawer-nav">
        ${navItems
          .map(
            (item) => `
          <button class="md-drawer-item ${isNavActive(item.page) ? "active" : ""}" data-nav="${item.page}">
            ${item.icon}
            <span class="md-drawer-item-label">${item.label}</span>
            ${item.badge ? `<span class="md-drawer-badge">${item.badge}</span>` : ""}
          </button>
        `,
          )
          .join("")}
      </nav>

      <div class="md-drawer-footer">
        <span class="md-chip ${bleOn ? "green" : ""}">
          ${bleOn ? "BLE On" : "BLE Off"}
        </span>
        ${
          settings.remoteEnabled
            ? `<span class="md-chip primary">Relay Enabled</span>`
            : `<span class="md-chip">Local Only</span>`
        }
      </div>
    </aside>
  `;
}

function keyStatusNoticeHtml(k: StoredMobileKey): string {
  switch (keyStatuses[k.summary.key_id]) {
    case "invalidated":
      return `<div class="key-meta-row"><span class="key-meta-value red">Invalidated (new biometric enrolled) — delete &amp; regenerate</span></div>`;
    case "incompatible":
      return `<div class="key-meta-row"><span class="key-meta-value red">Incompatible Keystore digest — delete &amp; regenerate</span></div>`;
    case "missing":
      return `<div class="key-meta-row"><span class="key-meta-value red">Missing from Android Keystore — delete &amp; regenerate</span></div>`;
    default:
      return k.summary.invalidate_on_biometric_enrollment
        ? `<div class="key-meta-row"><span class="key-meta-value yellow">Invalidates on new biometric</span></div>`
        : "";
  }
}

function renderKeysPage(): string {
  if (!initialStateLoaded) {
    return "";
  }
  if (keys.length === 0) {
    return `
      <div class="md-empty">
        <div class="md-empty-icon">${ICONS.key}</div>
        <h2>No SSH keys yet</h2>
        <p>Generate a hardware-backed SSH key protected by your phone's keystore and biometrics.</p>
        <button class="md-btn filled" id="btn-empty-gen-key">
          ${ICONS.add}
          <span>Generate Key</span>
        </button>
      </div>
    `;
  }

  return `
    <div class="md-list">
      ${keys
        .map((k) => {
          const sec = keyHsmBadge(k);
          const isMenuOpen = openMenu?.kind === "key-item" && openMenu.keyId === k.summary.key_id;
          return `
            <div class="md-list-item">
              <div class="md-card-header">
                <div>
                  <h2 class="md-card-title">${escapeHtml(k.summary.label)}</h2>
                  <div class="key-meta">
                    <div class="key-meta-row">
                      <span class="key-meta-label">Algorithm:</span>
                      <span class="key-meta-value mono">${escapeHtml(ALGORITHM_SPECS[k.summary.algorithm].sshName)}</span>
                    </div>
                    ${k.summary.certificates?.length ? `<div class="key-meta-row">User certificates: ${k.summary.certificates.length}</div>` : ""}
                    <div class="key-meta-row">
                      <span class="key-meta-label">HSM:</span>
                      <span class="key-meta-value ${sec.tone}">${escapeHtml(sec.label)}</span>
                    </div>
                    ${keyStatusNoticeHtml(k)}
                  </div>
                </div>
                <div class="md-menu-anchor">
                  <button class="md-icon-btn small" data-key-menu="${escapeHtml(k.summary.key_id)}" aria-label="Key options">
                    ${ICONS.moreVert}
                  </button>
                  ${
                    isMenuOpen
                      ? `<div class="${menuClass()}" role="menu">
                           <button class="md-menu-item" data-copy-key="${escapeHtml(k.authorizedKeyLine)}" role="menuitem">
                             ${ICONS.copy}
                             <span>Copy Public Key</span>
                           </button>
                           <button class="md-menu-item" data-certificates="${escapeHtml(k.summary.key_id)}" role="menuitem">
                             ${ICONS.shield}
                             <span>Certificates</span>
                           </button>
                           <button class="md-menu-item" data-ask-rename-key="${escapeHtml(k.summary.key_id)}" data-key-label="${escapeHtml(k.summary.label)}" role="menuitem">
                             ${ICONS.edit}
                             <span>Rename</span>
                           </button>
                           <button class="md-menu-item danger" data-ask-delete-key="${escapeHtml(k.summary.key_id)}" data-key-label="${escapeHtml(k.summary.label)}" role="menuitem">
                             ${ICONS.delete}
                             <span>Delete Key</span>
                           </button>
                         </div>`
                      : ""
                  }
                </div>
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

function renderGenerateKeyPage(): string {
  const algs = visibleAlgorithms(keystoreCaps);
  if (!algs.includes(selectedAlgorithm)) {
    selectedAlgorithm = "ml_dsa44_ed25519";
  }

  const rowsHtml = algs
    .map((id) => {
      const alg = ALGORITHM_SPECS[id];
      const hsm = evaluateHsmSecurity(id, keystoreCaps);
      const isSelected = id === selectedAlgorithm;
      return `
      <tr class="alg-row ${isSelected ? "selected" : ""}" data-select-alg="${id}" role="radio" aria-checked="${isSelected}">
        <td>
          <div class="alg-name-cell">
            <span class="md-radio"></span>
            <span class="alg-name-text">${escapeHtml(alg.sshName)}</span>
          </div>
        </td>
        <td>
          <div class="alg-cell-label">Strength</div>
          <span class="alg-pill ${alg.strengthTone}">${escapeHtml(alg.strengthLabel)}</span>
        </td>
        <td>
          <div class="alg-cell-label">HSM</div>
          <span class="alg-pill ${hsm.tone}">${escapeHtml(hsm.label)}</span>
        </td>
        <td>
          <div class="alg-cell-label">Compatibility</div>
          <span class="alg-pill ${alg.compatTone}">${escapeHtml(alg.compatLabel)}</span>
        </td>
      </tr>
    `;
    })
    .join("");

  return `
    <div class="md-padded gen-key-label-wrap">
      <div class="md-field">
        <label for="key-label">Key Label</label>
        <input
          id="key-label"
          class="md-input"
          placeholder="${escapeHtml(ALGORITHM_SPECS[selectedAlgorithm].sshName)}"
          autocomplete="off"
        />
      </div>
    </div>

    <div class="md-section-title">Algorithm</div>
    <div class="alg-table-wrap">
      <table class="alg-table" role="radiogroup" aria-label="SSH Key Algorithm">
        <thead>
          <tr>
            <th>Name</th>
            <th>Strength</th>
            <th>HSM Security</th>
            <th>Compatibility</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </div>

    <div class="md-padded">
      <button class="md-btn filled full" id="btn-gen-key" ${isGeneratingKey ? "disabled" : ""}>
        ${ICONS.key}
        <span>${isGeneratingKey ? "Waiting for Biometrics…" : "Generate with Biometrics"}</span>
      </button>
    </div>
  `;
}

function renderClientsPage(): string {
  const pendingDesktop = pairedDesktops.find((d) => !d.active);
  const effectiveBanner: PairingStatus | null =
    pairingStatus ??
    (pendingDesktop
      ? {
          kind: "info",
          message: `Waiting for ${pendingDesktop.hostname} to confirm pairing…`,
          phoneFingerprint: phoneFingerprint ?? undefined,
        }
      : null);

  const bannerHtml = effectiveBanner
    ? `
      <div class="pairing-banner ${effectiveBanner.kind}">
        <div class="pairing-banner-body">
          <div>${escapeHtml(effectiveBanner.message)}</div>
          ${
            effectiveBanner.kind === "info" && effectiveBanner.phoneFingerprint
              ? `<div class="pairing-banner-fp">
                   <span class="pairing-banner-fp-label">Phone fingerprint:</span>
                   <span class="mono">${escapeHtml(effectiveBanner.phoneFingerprint)}</span>
                 </div>`
              : ""
          }
        </div>
        ${
          effectiveBanner.kind === "error"
            ? `<button class="md-icon-btn small" id="btn-dismiss-pairing-banner" aria-label="Dismiss">
                 ${ICONS.close}
               </button>`
            : ""
        }
      </div>
    `
    : "";

  if (!initialStateLoaded) {
    return bannerHtml;
  }

  if (pairedDesktops.length === 0) {
    return `
      ${bannerHtml}
      <div class="md-empty">
        <div class="md-empty-icon">${ICONS.devices}</div>
        <h2>No paired clients</h2>
        <p>Run <code>passhkey pair</code> on your computer, then tap <strong>+</strong> in the top right to scan the QR code or paste the pairing link.</p>
        <div class="md-empty-actions">
          <button class="md-btn filled" id="btn-empty-scan-qr">
            ${ICONS.qrScanner}
            <span>Scan QR Code</span>
          </button>
          <button class="md-btn tonal" id="btn-empty-paste-link">
            ${ICONS.link}
            <span>Paste Link</span>
          </button>
        </div>
      </div>
    `;
  }

  const rowsHtml = pairedDesktops
    .map((d) => {
      const isMenuOpen =
        openMenu?.kind === "client-item" && openMenu.pairingIdHex === d.pairingIdHex;
      const lastUsed = d.lastUsedAt ? formatFriendlyTimespan(d.lastUsedAt) : "Never";
      let transportChip = "BLE Only";
      if (d.usesRemote) {
        transportChip = bleOn ? "BLE + Relay" : "Relay";
      }
      return `
        <div class="md-list-item">
          <div class="md-card-header">
            <div>
              <h2 class="md-card-title">${escapeHtml(d.hostname)}</h2>
              <div class="md-card-subtitle">Last Used: ${escapeHtml(lastUsed)}</div>
            </div>
            <div class="md-menu-anchor">
              <button class="md-icon-btn small" data-client-menu="${escapeHtml(d.pairingIdHex)}" aria-label="Client options">
                ${ICONS.moreVert}
              </button>
              ${
                isMenuOpen
                  ? `<div class="${menuClass()}" role="menu">
                       <button class="md-menu-item" data-ask-rename-client="${escapeHtml(d.pairingIdHex)}" data-client-name="${escapeHtml(d.hostname)}" role="menuitem">
                         ${ICONS.edit}
                         <span>Rename</span>
                       </button>
                       <button class="md-menu-item danger" data-ask-unpair-client="${escapeHtml(d.pairingIdHex)}" data-client-name="${escapeHtml(d.hostname)}" role="menuitem">
                         ${ICONS.linkOff}
                         <span>Unpair</span>
                       </button>
                     </div>`
                  : ""
              }
            </div>
          </div>

          <div class="md-chips flush-bottom">
            <span class="md-chip ${d.active ? "green" : "yellow"}">
              ${d.active ? "Active" : "Pending Confirmation"}
            </span>
            <span class="md-chip ${d.usesRemote ? "primary" : ""}">
              ${transportChip}
            </span>
          </div>
        </div>
      `;
    })
    .join("");

  return `${bannerHtml}<div class="md-list">${rowsHtml}</div>`;
}

const ACTIVITY_UI: Record<
  ActivityKind,
  { tone: "green" | "red" | "yellow" | "primary"; icon: string; label: string }
> = {
  sign_approved: { tone: "green", icon: ICONS.checkCircle, label: "Approved" },
  sign_failed: { tone: "red", icon: ICONS.cancel, label: "Authorization failed" },
  sign_denied: { tone: "red", icon: ICONS.cancel, label: "Denied" },
  sign_cancelled: { tone: "yellow", icon: ICONS.close, label: "Cancelled" },
  sign_expired: { tone: "yellow", icon: ICONS.schedule, label: "Expired" },
  client_paired: { tone: "primary", icon: ICONS.devices, label: "Paired" },
  client_unpaired: { tone: "red", icon: ICONS.linkOff, label: "Unpaired" },
  key_imported: { tone: "primary", icon: ICONS.key, label: "Key Imported" },
  key_generated: { tone: "primary", icon: ICONS.key, label: "Key Created" },
  key_renamed: { tone: "primary", icon: ICONS.edit, label: "Key Renamed" },
  key_deleted: { tone: "red", icon: ICONS.delete, label: "Key Deleted" },
  certificate_attached: { tone: "primary", icon: ICONS.shield, label: "Certificate Attached" },
  certificate_deleted: { tone: "red", icon: ICONS.shield, label: "Certificate Removed" },
};

const TRANSPORT_LABELS: Record<string, string> = {
  bluetooth_le: "Bluetooth LE",
  relay: "Relay",
};

const PROTECTION_TIER_LABELS: Record<ProtectionTier, string> = {
  hardware_signing_key: "Hardware",
  hybrid_hardware_plus_sealed_pqc: "Hardware + CPU",
  hardware_sealed_software_key: "CPU (Sealed)",
  software_only: "Software-only",
};

function expandableDigest(digest: string): string {
  return `<details class="expandable-digest"><summary class="mono"><span>${escapeHtml(digest.slice(0, 8))}…${escapeHtml(digest.slice(-8))}</span><span>${escapeHtml(digest)}</span></summary></details>`;
}

function renderActivityPage(): string {
  if (!initialStateLoaded) {
    return "";
  }
  if (activity.length === 0) {
    return `
      <div class="md-empty">
        <div class="md-empty-icon">${ICONS.history}</div>
        <h2>No activity yet</h2>
        <p>SSH sign-in approvals, denials, key changes, and client pairings will appear here.</p>
      </div>
    `;
  }

  return `
    <div class="activity-list">
      ${activity
        .map((entry) => {
          const ui = ACTIVITY_UI[entry.kind];
          const transportLabel =
            entry.transport && Object.hasOwn(TRANSPORT_LABELS, entry.transport)
              ? TRANSPORT_LABELS[entry.transport]
              : null;
          const metaParts = [
            `<span>${escapeHtml(ui.label)}</span>`,
            `<span>${escapeHtml(formatFriendlyTimespan(entry.timestamp))}</span>`,
          ];
          if (entry.hostVerified === true) {
            metaParts.push(`<span class="verified">Verified host</span>`);
          } else if (entry.hostVerified === false) {
            metaParts.push(`<span class="unverified">Unverified host</span>`);
          }
          if (entry.protectionTier) {
            const tierClass = entry.protectionTier === "software_only" ? ' class="software"' : "";
            metaParts.push(`<span${tierClass}>${escapeHtml(PROTECTION_TIER_LABELS[entry.protectionTier])}</span>`);
          }
          if (transportLabel) {
            metaParts.push(`<span>${escapeHtml(transportLabel)}</span>`);
          }
          return `
            <div class="activity-item">
              <div class="activity-avatar ${ui.tone}">${ui.icon}</div>
              <div class="activity-body">
                <div class="activity-title"><bdi>${escapeHtml(entry.title)}</bdi>${entry.messageHash ? ` (${expandableDigest(entry.messageHash)})` : ""}</div>
                ${entry.subtitle ? `<div class="activity-sub">${escapeHtml(entry.subtitle)}</div>` : ""}
                <div class="activity-meta">${metaParts.join("<span>•</span>")}</div>
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

function newRelayEditor(): RelayEditor {
  return {
    step: settings.remoteSetupComplete ? "relay" : "notifications",
    enabled: settings.remoteEnabled,
    wakeUrl: settings.wakeUrl,
    saving: null,
    error: null,
  };
}

const SETUP_STEPS = {
  notifications: {
    number: 1,
    title: "Get approval requests",
    label: "Notifications",
    description: "Passhkey needs notification permission to ask you to approve SSH requests when the app isn’t open.",
    icon: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/>',
  },
  bluetooth: {
    number: 2,
    title: "Connect nearby",
    label: "Bluetooth",
    description: "Passhkey uses Bluetooth to authenticate SSH connections on nearby paired computers, even without internet access. Android calls this permission Nearby devices.",
    icon: '<path d="M6 6l11 11-5 5V2l5 5L6 18"/>',
  },
  relay: {
    number: 3,
    title: "Connect over the internet",
    label: "Relay",
    description: 'Use an internet relay to authenticate SSH connections on paired computers outside Bluetooth range. Use the public relay or <a href="https://passhkey.jmgao.dev/selfhost" data-setup-link="selfhost">host your own</a>.',
    icon: '<circle cx="12" cy="12" r="10"/><ellipse cx="12" cy="12" rx="4" ry="10"/><path d="M2 12h20"/>',
  },
} as const;

function splitPreference(kind: "notifications" | "relay", welcome = false): string {
  const relay = kind === "relay";
  const label = relay ? "Relay" : "Notifications";
  const checked = relay ? settings.remoteEnabled && changingRelay !== "disable" : permissions.notifications;
  const disabled = relay && changingRelay ? "disabled" : "";
  const subtitle = relay ? escapeHtml(settings.wakeUrl) : "Receive approval requests when Passhkey isn’t open.";
  const subtitleHtml = welcome
    ? ""
    : `<span class="md-card-subtitle ${relay ? "relay-url" : ""}">${subtitle}</span>`;
  return `
    <div class="split-pref ${welcome ? "setup-toggle" : "md-pref-row"}">
      <button type="button" class="md-pref-target" ${relay ? 'id="btn-edit-relay"' : "data-notification-settings"}
        aria-label="${relay ? "Change relay settings" : "Open Android notification settings"}" ${disabled}>
        <span>
          <span class="md-card-title">${label}</span>
          ${subtitleHtml}
        </span>
        <svg class="md-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6" fill="none" stroke="currentColor" stroke-width="2"/></svg>
      </button>
      <span class="md-pref-vdivider" aria-hidden="true"></span>
      <button type="button" id="${welcome ? "setup-toggle" : `btn-toggle-${kind}`}" ${disabled}
        class="split-switch" ${relay ? "" : "data-notification-toggle"} role="switch" aria-label="${label}" aria-checked="${checked}">
        <span class="md-switch ${checked ? "checked" : ""}" aria-hidden="true"></span>
      </button>
    </div>`;
}

function wireNotificationRow(root: HTMLElement) {
  root.querySelector("[data-notification-settings]")?.addEventListener("click", () => void openSetupLink("notifications"));
  root.querySelector("[data-notification-toggle]")?.addEventListener("click", () => void toggleNotifications());
}

// Keep the same DOM nodes, focus and scroll offset across Android permission dialogs.
function updateNotificationSwitch() {
  for (const button of document.querySelectorAll<HTMLElement>("[data-notification-toggle]")) {
    button.setAttribute("aria-checked", String(permissions.notifications));
    button.querySelector(".md-switch")?.classList.toggle("checked", permissions.notifications);
  }
}

async function toggleNotifications() {
  if (requesting) return;
  requesting = "notifications";
  permissionQuery++;
  let status: ConnectionPermissions;
  try {
    status = await invoke<ConnectionPermissions>("connection_permissions", {
      request: permissions.notifications ? "muteNotifications" : "notifications",
    });
  } catch (e) {
    showToast(String(e));
    return;
  } finally {
    requesting = null;
  }
  applyPermissions(status);
}

function renderRelayEditor(editor: RelayEditor, welcome: boolean): string {
  const step = editor.step;
  const { number, title, label, description, icon } = SETUP_STEPS[step];
  const disabled = editor.saving || requesting ? "disabled" : "";
  const checked = step === "relay" ? editor.enabled : bleOn;
  const urlLocked = settings.remoteEnabled;

  let toggleHtml = "";
  if (welcome) {
    toggleHtml =
      step === "notifications"
        ? splitPreference("notifications", true)
        : `<button type="button" role="switch" aria-checked="${checked}" id="setup-toggle" class="setup-toggle" ${disabled}>
             ${label}<span class="md-switch ${checked ? "checked" : ""}" aria-hidden="true"></span>
           </button>`;
  }

  let cancelLabel = "Cancel";
  if (welcome) {
    cancelLabel = "Back";
  } else if (urlLocked) {
    cancelLabel = "Done";
  }

  const urlHelp = urlLocked
    ? "Turn off the relay before editing its URL."
    : "Use the same HTTPS URL on your computer. Pairing QR codes never set this URL.";
  const unpairNote = welcome ? "" : " Unpair any clients that use the relay before changing its URL.";

  const stepBodyHtml =
    step === "relay"
      ? `
        <div class="md-field">
          <label for="relay-url">Relay base URL</label>
          <input class="md-input mono" id="relay-url" type="url" inputmode="url" autocomplete="off"
            autocapitalize="off" autocorrect="off" spellcheck="false" aria-describedby="relay-url-help"
            value="${escapeHtml(editor.wakeUrl)}" ${urlLocked ? "readonly" : ""} ${disabled} />
          <p id="relay-url-help">${urlHelp}${unpairNote}</p>
        </div>
        <a class="setup-link" href="https://passhkey.jmgao.dev/privacy" data-setup-link="privacy">Privacy policy</a>
      `
      : `<p class="setup-hint">Optional. You can change this later in Settings.</p>`;

  let feedbackHtml = "";
  if (editor.saving && editor.saving !== "disable") {
    const savingText =
      editor.saving === "enable"
        ? "Registering with the relay and waiting for a Firebase push challenge. This can take about a minute…"
        : "Saving settings…";
    feedbackHtml = `<div class="relay-feedback" id="relay-feedback" role="status">
      <span class="relay-spinner" aria-hidden="true"></span>
      ${savingText}
    </div>`;
  }

  let errorHtml = "";
  if (editor.error) {
    const permissionsBtn =
      step === "bluetooth"
        ? `<button type="button" class="md-btn text" data-setup-link="permissions">Open Android settings</button>`
        : "";
    errorHtml = `<div class="relay-feedback error" id="relay-feedback" role="alert">${escapeHtml(editor.error)}</div>${permissionsBtn}`;
  }

  const submitHtml = urlLocked
    ? ""
    : `<button class="md-btn filled full" type="submit" ${disabled}>${welcome ? "Continue" : "Save"}</button>`;

  return `
    <header class="relay-header">
      <div class="relay-emblem" aria-hidden="true">
        <svg viewBox="0 0 24 24" class="md-icon" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icon}</svg>
      </div>
      ${welcome ? `<p class="relay-eyebrow">PASSHKEY · STEP ${number} OF 3</p>` : ""}
      <h1 id="relay-title" tabindex="-1">${welcome ? title : "Relay"}</h1>
      <p>${description}</p>
    </header>
    <form id="relay-form" class="relay-options" novalidate>
      ${step === "relay" ? `<div class="relay-privacy">
        <span aria-hidden="true">${ICONS.shield}</span>
        <p>The relay service receives your phone’s public identity and FCM token. Google delivers wake-up messages, not SSH requests. Relay operators can see connection metadata, but SSH requests are end-to-end encrypted and private keys stay on your phone.</p>
      </div>` : ""}
      ${toggleHtml}
      ${stepBodyHtml}
      ${feedbackHtml}
      ${errorHtml}
      ${submitHtml}
      ${number > 1 ? `<button class="md-btn text full" id="btn-relay-cancel" type="button" ${disabled}>${cancelLabel}</button>` : ""}
    </form>
  `;
}

function moveSetup(step: RelayEditor["step"]) {
  if (!relayEditor || relayEditor.saving || requesting) return;
  relayEditor.step = step;
  relayEditor.error = null;
  renderRelayView();
  document.getElementById("relay-title")?.focus();
}

function setupBack() {
  if (!setupRequired()) closeRelayEditor();
  else if (relayEditor?.step === "relay") moveSetup("bluetooth");
  else if (relayEditor?.step === "bluetooth") moveSetup("notifications");
}

async function openSetupLink(page: string) {
  try {
    await invoke("open_setup_link", { page });
  } catch (e) {
    showToast(String(e));
  }
}

async function toggleBluetooth(source: "user" | "resume" = "user") {
  if (requesting) return;
  requesting = "bluetooth";
  permissionQuery++;
  const editor = relayEditor?.step === "bluetooth" ? relayEditor : null;
  if (editor) {
    editor.error = null;
    renderRelayView();
  }
  render();
  const enabled = !bleOn;
  try {
    if (enabled && source === "user") {
      permissions = await invoke<ConnectionPermissions>("connection_permissions", { request: "bluetooth" });
      if (!permissions.bluetooth) throw new Error("Bluetooth is off. You can allow it in Android settings.");
    }
    bleOn = await invoke<boolean>("toggle_ble_server", { enabled });
    settings.bleServerEnabled = bleOn;
  } catch (e) {
    // Disabling commits locally before stopping the native service can fail.
    if (!enabled) {
      settings = await invoke<MobileSettings>("get_settings").catch(() => settings);
      bleOn = settings.bleServerEnabled;
    }
    if (editor) editor.error = String(e);
    else showToast(String(e));
  } finally {
    requesting = null;
    if (editor) renderRelayView();
    render();
    if (editor && source === "user") document.getElementById("setup-toggle")?.focus();
  }
}

async function refreshPermissions() {
  if (requesting) return;
  const query = ++permissionQuery;
  const status = await invoke<ConnectionPermissions>("connection_permissions", { request: null });
  if (query === permissionQuery) applyPermissions(status);
}

function applyPermissions(status: ConnectionPermissions) {
  const bluetoothChanged = permissions.bluetooth !== status.bluetooth;
  permissions = status;
  updateNotificationSwitch();
  if (status.bluetooth && settings.bleServerEnabled && !bleOn) {
    // Android may have rejected the launch-time start before the grant.
    void toggleBluetooth("resume");
    return;
  }
  if (!bluetoothChanged) return;
  if (!status.bluetooth) bleOn = false;
  if (relayEditor?.step === "bluetooth") {
    relayEditor.error = null;
    renderRelayView();
  }
  render();
}

// Keep this surface separate from the app's event-driven renders so a refresh
// cannot replace the input, dismiss the editor, or reset its scroll position.
function renderRelayView() {
  if (startupError !== null) {
    relayView.innerHTML = `
      <main class="relay-welcome">
        <div class="relay-welcome-content">
          <header class="relay-header">
            <div class="relay-emblem" aria-hidden="true">${ICONS.shield}</div>
            <h1>Storage Unavailable</h1>
          </header>
          <div class="relay-feedback error" role="alert">${escapeHtml(startupError)}</div>
        </div>
      </main>`;
    return;
  }
  const editor = relayEditor;
  if (!settingsLoaded) {
    relayView.innerHTML = `
      <main class="relay-welcome">
        <div class="relay-welcome-content">
          <header class="relay-header">
            <div class="relay-emblem" aria-hidden="true">${ICONS.shield}</div>
            <h1>Welcome to Passhkey</h1>
          </header>
          ${settingsLoadError ? `<div class="relay-feedback error" role="alert">Couldn’t load settings: ${escapeHtml(settingsLoadError)}</div>
            <button class="md-btn outlined full" id="btn-retry-settings">Retry</button>` :
            `<div class="relay-feedback" role="status"><span class="relay-spinner" aria-hidden="true"></span>Loading connection settings…</div>`}
        </div>
      </main>`;
    document.getElementById("btn-retry-settings")?.addEventListener("click", () => {
      void loadInitialSettings();
    });
    return;
  }
  if (!editor) {
    relayView.replaceChildren();
    return;
  }

  const welcome = !settings.remoteSetupComplete;
  const editorHtml = renderRelayEditor(editor, welcome);
  relayView.innerHTML = welcome
    ? `<main class="relay-welcome"><div class="relay-welcome-content">${editorHtml}</div></main>`
    : `<div class="md-dialog-backdrop relay-backdrop"><div class="md-dialog relay-dialog" role="dialog" aria-modal="true" aria-labelledby="relay-title">${editorHtml}</div></div>`;

  const urlInput = relayView.querySelector<HTMLInputElement>("#relay-url");
  urlInput?.addEventListener("input", () => { editor.wakeUrl = urlInput.value; });
  relayView.querySelectorAll<HTMLElement>("[data-setup-link]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      const page = link.dataset.setupLink;
      if (page) void openSetupLink(page);
    });
  });
  wireNotificationRow(relayView);
  relayView.querySelector("button.setup-toggle")?.addEventListener("click", () => {
    if (editor.step === "bluetooth") {
      void toggleBluetooth();
      return;
    }
    editor.enabled = !editor.enabled;
    editor.error = null;
    renderRelayView();
    document.getElementById("setup-toggle")?.focus();
  });
  document.getElementById("relay-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (requesting || editor.saving) return;
    if (editor.step === "notifications") {
      moveSetup("bluetooth");
      return;
    }
    if (editor.step === "bluetooth") {
      moveSetup("relay");
      return;
    }
    if (!welcome && (settings.remoteEnabled || editor.wakeUrl.trim() === settings.wakeUrl)) {
      closeRelayEditor();
      return;
    }
    void submitRelaySettings(editor);
  });
  document.getElementById("btn-relay-cancel")?.addEventListener("click", setupBack);
  document.getElementById("relay-feedback")?.scrollIntoView({ block: "nearest" });
}

function closeRelayEditor() {
  if (setupRequired() || relayEditor?.saving) return;
  relayEditor = null;
  renderRelayView();
  render();
  document.getElementById("btn-edit-relay")?.focus();
}

async function submitRelaySettings(editor: RelayEditor) {
  const welcome = setupRequired();
  const enabled = editor.enabled;
  // Skipping the relay during onboarding ignores any unsubmitted URL.
  const wakeUrl = welcome && !enabled ? settings.wakeUrl : editor.wakeUrl.trim();
  editor.error = null;
  if (!welcome) {
    editor.saving = "url";
  } else {
    editor.saving = enabled ? "enable" : "disable";
  }
  renderRelayView();
  try {
    settings = welcome
      ? await invoke<MobileSettings>("configure_relay", { enabled, wakeUrl })
      : await invoke<MobileSettings>("set_relay_url", { wakeUrl });
  } catch (e) {
    editor.saving = null;
    editor.error = `Couldn’t save relay settings: ${e}`;
    renderRelayView();
    return;
  }
  editor.saving = null;
  closeRelayEditor();
  if (welcome) void syncPendingApproval();
}

async function toggleRelay() {
  if (changingRelay || relayEditor || requesting) return;
  if (pairingInFlight) {
    showToast("Finish the current pairing action first");
    return;
  }
  const enabled = !settings.remoteEnabled;
  changingRelay = enabled ? "enable" : "disable";
  relayError = null;
  render();
  try {
    const result = await invoke<MobileSettings>("configure_relay", { enabled, wakeUrl: settings.wakeUrl });
    settings.remoteEnabled = result.remoteEnabled;
    settings.wakeUrl = result.wakeUrl;
  } catch (e) {
    relayError = `Couldn’t turn ${enabled ? "on" : "off"} the relay: ${e}`;
    // Disabling can commit locally before native messaging cleanup fails.
    if (!enabled) settings = await invoke<MobileSettings>("get_settings").catch(() => settings);
  } finally {
    changingRelay = null;
    render();
  }
}

async function checkStartupError(): Promise<boolean> {
  try {
    const err = await invoke<string | null>("get_startup_error");
    if (err !== null) {
      startupError = err || "Unable to load stored state.";
      renderRelayView();
      return true;
    }
    startupError = null;
  } catch (e) {
    console.warn("get_startup_error failed:", e);
  }
  return false;
}

async function loadInitialSettings() {
  settingsLoadError = null;
  renderRelayView();
  const delays = "__TAURI_INTERNALS__" in window ? [0, ...STARTUP_RETRY_DELAYS] : [0];
  for (const delay of delays) {
    if (delay) await sleep(delay);
    try {
      settings = await invoke<MobileSettings>("get_settings");
      permissions = await invoke<ConnectionPermissions>("connection_permissions", { request: null });
      bleOn = settings.bleServerEnabled && permissions.bluetooth;
      settingsLoaded = true;
      if (!settings.remoteSetupComplete) relayEditor = newRelayEditor();
      break;
    } catch (e) {
      if (await checkStartupError()) return;
      settingsLoadError = String(e);
    }
  }
  renderRelayView();
  render();
  if (!setupRequired()) void syncPendingApproval();
}

function renderSwitchRow(
  id: string,
  title: string,
  subtitle: string,
  checked: boolean,
  ariaLabel: string,
): string {
  return `
    <div class="md-pref-row">
      <div class="md-pref-copy">
        <div class="md-card-title">${title}</div>
        <div class="md-card-subtitle">${subtitle}</div>
      </div>
      <button
        class="md-switch ${checked ? "checked" : ""}"
        id="${id}"
        role="switch"
        aria-checked="${checked}"
        aria-label="${ariaLabel}"
      ></button>
    </div>
  `;
}

function renderSettingsPage(): string {
  return `
    <div class="md-section-title">General</div>
    <div class="md-pref-list">
      ${splitPreference("notifications")}
    </div>

    <div class="md-section-title">Connectivity</div>
    <div class="md-pref-list">
      <div class="md-pref-row">
        <div class="md-card-title">Bluetooth</div>
        <button class="md-switch ${bleOn ? "checked" : ""}" id="btn-toggle-ble"
          role="switch" aria-checked="${bleOn}" aria-label="Bluetooth" ${requesting ? "disabled" : ""}></button>
      </div>
      ${splitPreference("relay")}
      ${changingRelay === "enable" ? `<div class="relay-feedback" role="status"><span class="relay-spinner" aria-hidden="true"></span>
        Registering with the relay. This can take about a minute…</div>` : ""}
      ${relayError ? `<div class="relay-feedback error" role="alert">${escapeHtml(relayError)}</div>` : ""}
    </div>

    <div class="md-section-title">Security</div>
    <div class="md-pref-list">
      ${renderSwitchRow(
        "btn-toggle-enroll-inval",
        "Invalidate keys on new biometric enrollment",
        "Applies only to newly generated or imported keys",
        settings.invalidateOnBiometricEnrollment,
        "Toggle biometric enrollment invalidation",
      )}
      ${renderSwitchRow(
        "btn-toggle-allow-unverified",
        "Allow legacy unverified SSH logins",
        "Accept plain publickey logins without host key proof",
        settings.allowUnverifiedPublicKey,
        "Toggle legacy unverified SSH logins",
      )}
      ${renderSwitchRow(
        "btn-toggle-allow-software-keys",
        "Allow software-only keys",
        "New key generation only, without hardware storage or sealing; existing keys and imports unaffected",
        settings.allowSoftwareKeys,
        "Toggle software-only keys",
      )}
    </div>

    <div class="md-section-title">Known SSH Servers (${knownHosts.length})</div>
    <div class="md-pref-list">
    ${
      knownHosts.length === 0
        ? `<div class="md-pref-row muted md-pref-empty">No known servers recorded yet.</div>`
        : knownHosts
              .map(
                (kh) => `
              <div class="md-pref-row">
                <button
                  class="md-host-target"
                  data-ask-rename-host="${escapeHtml(kh.host)}"
                  data-host-fp="${escapeHtml(kh.hostKeyFingerprint)}"
                  data-host-alg="${escapeHtml(kh.hostKeyAlgorithm)}"
                >
                  <div class="md-host-header">
                    <strong>${escapeHtml(kh.host)}</strong>
                    ${kh.hostKeyAlgorithm ? `<span class="md-chip compact">${escapeHtml(kh.hostKeyAlgorithm)}</span>` : ""}
                  </div>
                  <div class="mono muted md-host-fp">${escapeHtml(kh.hostKeyFingerprint)}</div>
                </button>
                <button class="md-btn danger-text" data-forget-host="${escapeHtml(kh.host)}" data-forget-fp="${escapeHtml(kh.hostKeyFingerprint)}">Forget</button>
              </div>
            `,
              )
              .join("")
    }
    </div>
  `;
}

function certificateDate(seconds: string): string {
  const date = new Date(Number(seconds) * 1000);
  return Number.isNaN(date.getTime()) ? `Unix time ${seconds}` : date.toLocaleString();
}

function renderCertificate(cert: CertificateDetails, confirm: boolean, removing: boolean): string {
  const now = BigInt(Math.floor(Date.now() / 1000));
  let status = "Currently valid";
  if (now < BigInt(cert.validAfter)) {
    status = "Not yet valid";
  } else if (now >= BigInt(cert.validBefore)) {
    status = "Expired";
  }
  const until = cert.validBefore === "18446744073709551615" ? "No expiry" : certificateDate(cert.validBefore);
  const row = (name: string, value: string) => `<dt>${name}</dt><dd>${escapeHtml(value)}</dd>`;
  const disabled = removing ? "disabled" : "";
  const actionsHtml = confirm
    ? `<p class="md-dialog-text">Remove this certificate from the phone? The key and its other certificates stay. This does not revoke the certificate on servers.</p>
      <div class="md-dialog-actions">
        <button class="md-btn text" id="btn-keep-cert" ${disabled}>Cancel</button>
        <button class="md-btn danger-filled" id="btn-remove-cert" ${disabled}>Remove certificate</button>
      </div>`
    : `<button class="md-btn text" data-ask-remove-cert="${escapeHtml(cert.fingerprint)}" ${disabled}>Remove…</button>`;
  const principalsHtml = cert.principals.length
    ? `<dt>Principals (${cert.principals.length})</dt><dd><ul class="cert-principals">${cert.principals
        .map((p) => `<li class="mono">${escapeHtml(p)}</li>`)
        .join("")}</ul></dd>`
    : row("Principals", "Unrestricted by certificate");
  const optionList = (label: string, entries: [string, string][]) =>
    entries.length
      ? `<dt>${label} (${entries.length})</dt><dd><ul class="cert-principals">${entries
          .map(
            ([name, value]) =>
              `<li class="mono"><bdi>${escapeHtml(name)}</bdi>${value ? `=<bdi>${escapeHtml(value)}</bdi>` : ""}</li>`,
          )
          .join("")}</ul></dd>`
      : row(label, "None");
  return `<section class="certificate-card">
    <h3>${escapeHtml(cert.keyId || "Unnamed certificate")}</h3>
    <dl>${row("Status", status)}${principalsHtml}
      ${optionList("Critical options", cert.criticalOptions)}${optionList("Extensions", cert.extensions)}
      ${row("Valid from", certificateDate(cert.validAfter))}${row("Valid until", until)}
      ${row("Serial", cert.serial)}${row("Algorithm", cert.algorithm)}${row("Issuing CA", cert.issuer)}
      ${row("Certificate fingerprint", cert.fingerprint)}</dl>
    ${actionsHtml}
  </section>`;
}

function pairingBlocker(preview: PairingPreview): string | null {
  if (preview.expired) {
    return "This pairing link has expired. Generate a fresh QR code with passhkey pair.";
  }
  if (!preview.remote) return bleOn ? null : "Turn on Bluetooth in Settings → Connectivity to pair with this computer.";

  const bleOnlyAdvice = "For Bluetooth-only pairing, run passhkey pair --ble-only on your computer and scan the new QR code.";
  if (!preview.remoteEnabled) {
    return "Remote relay is off. Set it up in Settings → Connectivity, then scan again. " + bleOnlyAdvice;
  }
  if (!preview.remoteAvailable) {
    return "This computer’s relay does not match the phone’s relay. Use the same relay base URL on both devices, then try a fresh QR code. " + bleOnlyAdvice;
  }
  return null;
}

function renderRenameDialog(opts: {
  title: string;
  label: string;
  inputId: string;
  saveId: string;
  value: string;
  subtitleHtml?: string;
}): string {
  return `
    <h2 class="md-dialog-title" id="dlg-title">${opts.title}</h2>
    ${opts.subtitleHtml ?? ""}
    <div class="md-field">
      <label for="${opts.inputId}">${opts.label}</label>
      <input id="${opts.inputId}" class="md-input" value="${escapeHtml(opts.value)}" autocomplete="off" />
    </div>
    <div class="md-dialog-actions">
      <button class="md-btn text" id="btn-dlg-cancel">Cancel</button>
      <button class="md-btn filled" id="${opts.saveId}">Save</button>
    </div>
  `;
}

function renderConfirmDialog(opts: {
  title: string;
  bodyHtml: string;
  cancelLabel?: string;
  confirmId: string;
  confirmLabel: string;
}): string {
  return `
    <h2 class="md-dialog-title" id="dlg-title">${opts.title}</h2>
    <p class="md-dialog-text">${opts.bodyHtml}</p>
    <div class="md-dialog-actions">
      <button class="md-btn text" id="btn-dlg-cancel">${opts.cancelLabel ?? "Cancel"}</button>
      <button class="md-btn danger-filled" id="${opts.confirmId}">${opts.confirmLabel}</button>
    </div>
  `;
}

function updatePairConfirmButton() {
  const btn = document.getElementById("btn-dlg-confirm-pair") as HTMLButtonElement | null;
  if (!btn || activeDialog?.kind !== "confirm-pair") return;
  btn.disabled = pairConfirmLockoutActive || Boolean(pairingBlocker(activeDialog.preview));
}

function clearPairConfirmLockout() {
  if (pairConfirmLockoutTimer !== null) {
    window.clearTimeout(pairConfirmLockoutTimer);
    pairConfirmLockoutTimer = null;
  }
  pairConfirmLockoutActive = false;
  pairConfirmLockoutHandle = null;
}

function armPairConfirmLockout(handle: string) {
  if (pairConfirmLockoutTimer !== null) {
    window.clearTimeout(pairConfirmLockoutTimer);
    pairConfirmLockoutTimer = null;
  }
  pairConfirmLockoutHandle = handle;
  pairConfirmLockoutActive = true;
  updatePairConfirmButton();
  if (document.visibilityState !== "visible" || activeApproval !== null) return;
  pairConfirmLockoutTimer = window.setTimeout(() => {
    pairConfirmLockoutTimer = null;
    if (
      activeDialog?.kind === "confirm-pair" &&
      activeDialog.preview.handle === handle &&
      document.visibilityState === "visible" &&
      activeApproval === null
    ) {
      pairConfirmLockoutActive = false;
      updatePairConfirmButton();
    }
  }, PAIR_CONFIRM_LOCKOUT_MS);
}

function syncPairConfirmLockout(rearm = false) {
  if (activeDialog?.kind !== "confirm-pair") {
    clearPairConfirmLockout();
    return;
  }
  const handle = activeDialog.preview.handle;
  if (document.visibilityState !== "visible" || activeApproval !== null) {
    armPairConfirmLockout(handle);
    return;
  }
  const needsStart =
    rearm ||
    pairConfirmLockoutHandle !== handle ||
    (pairConfirmLockoutActive && pairConfirmLockoutTimer === null);
  if (needsStart) {
    armPairConfirmLockout(handle);
  }
}

function renderDialog(animate: boolean): string {
  syncPairConfirmLockout();
  if (!activeDialog) return "";

  let content: string;
  switch (activeDialog.kind) {
    case "confirm-pair": {
      const p = activeDialog.preview;
      let transportText = "Bluetooth LE only";
      if (p.remote) {
        transportText = bleOn ? "Bluetooth LE + Relay" : "Relay";
      }
      const blockerMsg = pairingBlocker(p);
      content = `
        <h2 class="md-dialog-title" id="dlg-title">Pair New Computer?</h2>
        <p class="md-dialog-text">
          Verify this computer's name and verification code match your terminal before pairing. Pairing will share your SSH public key list with this computer.
        </p>
        ${
          blockerMsg
            ? `<div class="relay-feedback error dialog-block" role="alert">${escapeHtml(blockerMsg)}</div>`
            : ""
        }
        <div class="md-list dialog-block">
          <div class="md-list-item">
            <div class="md-kv-label">Desktop Hostname</div>
            <div class="md-kv-value">${escapeHtml(p.hostname)}</div>
          </div>
          <div class="md-list-item">
            <div class="md-kv-label">Desktop Verification Code</div>
            <div class="md-kv-value mono">${escapeHtml(p.shortFingerprint)}</div>
          </div>
          <div class="md-list-item">
            <div class="md-kv-label">This Phone's Fingerprint</div>
            <div class="md-kv-value mono">${escapeHtml(p.phoneFingerprint)}</div>
          </div>
          <div class="md-list-item">
            <div class="md-kv-label">Transport</div>
            <div class="md-kv-value mono">${transportText}</div>
          </div>
        </div>
        <div class="md-dialog-actions">
          <button class="md-btn text" id="btn-dlg-cancel">Cancel</button>
          <button class="md-btn filled" id="btn-dlg-confirm-pair" ${blockerMsg || pairConfirmLockoutActive ? "disabled" : ""}>Pair Desktop</button>
        </div>
      `;
      break;
    }

    case "paste-link":
      content = `
        <h2 class="md-dialog-title" id="dlg-title">Paste Pairing Link</h2>
        <p class="md-dialog-text">
          Run <code>passhkey pair</code> on your computer and paste the <code>passhkey://pair?...</code> URI below.
        </p>
        <div class="md-field">
          <label for="paste-link-input">Pairing URI</label>
          <textarea id="paste-link-input" class="md-textarea mono" rows="4" placeholder="passhkey://pair?..." autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></textarea>
        </div>
        <div class="md-dialog-actions">
          <button class="md-btn text" id="btn-dlg-cancel">Cancel</button>
          <button class="md-btn filled" id="btn-dlg-pair">Pair</button>
        </div>
      `;
      break;

    case "rename-client":
      content = renderRenameDialog({
        title: "Rename Client",
        label: "Client Name",
        inputId: "rename-client-input",
        saveId: "btn-dlg-save-rename",
        value: activeDialog.currentName,
      });
      break;

    case "rename-key":
      content = renderRenameDialog({
        title: "Rename Key",
        label: "Key Label",
        inputId: "rename-key-input",
        saveId: "btn-dlg-save-key-rename",
        value: activeDialog.currentLabel,
      });
      break;

    case "rename-host":
      content = renderRenameDialog({
        title: "Rename SSH Server",
        label: "Server Name",
        inputId: "rename-host-input",
        saveId: "btn-dlg-save-host-rename",
        value: activeDialog.currentName,
        subtitleHtml: `<div class="mono muted dialog-subtitle-fp">${escapeHtml(activeDialog.hostKeyFingerprint)}</div>`,
      });
      break;

    case "confirm-unpair":
      content = renderConfirmDialog({
        title: `Unpair ${escapeHtml(activeDialog.hostname)}?`,
        bodyHtml:
          "This client will no longer be able to send SSH signing requests to this phone until you pair it again.",
        confirmId: "btn-dlg-confirm-unpair",
        confirmLabel: "Unpair",
      });
      break;

    case "certificates": {
      const { keyId, confirm, removing } = activeDialog;
      const key = keys.find((k) => k.summary.key_id === keyId);
      let certsBody = "<p>No user certificates attached to this key.</p>";
      if (!key) {
        certsBody = "<p>This key no longer exists.</p>";
      } else if (key.certificateDetails.length) {
        certsBody = key.certificateDetails
          .map((c) => renderCertificate(c, c.fingerprint === confirm, removing ?? false))
          .join("");
      }
      content = `
        <h2 class="md-dialog-title" id="dlg-title">Certificates${key ? `: ${escapeHtml(key.summary.label)}` : ""}</h2>
        ${certsBody}
        <div class="md-dialog-actions"><button class="md-btn text" id="btn-dlg-cancel">Done</button></div>
      `;
      break;
    }

    case "confirm-delete-key":
      content = renderConfirmDialog({
        title: `Delete ${escapeHtml(activeDialog.label)}?`,
        bodyHtml:
          "This permanently deletes the key material from Android Keystore. Servers configured with this public key will no longer accept it.",
        confirmId: "btn-dlg-confirm-delete-key",
        confirmLabel: "Delete",
      });
      break;

    case "confirm-enroll-inval":
      content = renderConfirmDialog({
        title: "Invalidate Keys on New Biometric?",
        bodyHtml: `If you later enroll a new fingerprint or face, Android will
          <strong>permanently invalidate</strong> keys you generate or import while this setting
          is on. Existing keys are unaffected.
          <br><br>
          <strong>Import warning:</strong> With this setting on, an Android bug can make newly
          imported keys unusable if both strong face recognition and a fingerprint are enrolled.
          This bug does not affect keys generated on this phone.`,
        cancelLabel: "Keep Off",
        confirmId: "btn-confirm-enroll-inval",
        confirmLabel: "Enable for New Keys",
      });
      break;
  }

  return `
    <div class="md-dialog-backdrop${animate ? " animate-in" : ""}" id="dialog-backdrop">
      <div class="md-dialog" role="dialog" aria-modal="true" aria-labelledby="dlg-title">
        ${content}
      </div>
    </div>
  `;
}

function renderHostVerificationBlock(
  view: PendingApprovalView,
  collision: { name: string; fingerprint: string } | null,
): string {
  if (view.parsedPayload.kind !== "user_auth") return "";
  const hv = view.hostVerification;
  switch (hv.status) {
    case "known_host_match":
      return "";
    case "verified_new_host": {
      const duplicateWarning = collision
        ? `<div class="approval-warning">
             <strong>Warning:</strong> You already have a different server named
             <strong><bdi>${escapeHtml(collision.name)}</bdi></strong>
             (<span class="mono">${escapeHtml(collision.fingerprint)}</span>).
             If you expected the same server, its host key changed; otherwise give this server a distinct name.
           </div>`
        : "";
      return `
        <div class="md-chips approval-host-chips">
          <span class="md-chip ${collision ? "red" : "yellow"}">New Server (first connection)</span>
        </div>
        <div class="mono muted approval-host-fp">${escapeHtml(hv.host_key_fingerprint)}</div>
        ${duplicateWarning}
        <div class="md-field approval-host-field">
          <label for="server-name-input">Name this server (saved by host key)</label>
          <input id="server-name-input" class="md-input" value="${escapeHtml(hv.default_name ?? "")}" placeholder="e.g. prod-bastion or ${escapeHtml(view.pairedDesktopHostname)}-local" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" />
        </div>
      `;
    }
    case "hostbound_without_session_proof": {
      const label = hv.known_host
        ? `Bound to <bdi>${escapeHtml(hv.known_host)}</bdi> — no session proof`
        : "Bound to host key — no session proof";
      const algSuffix = hv.host_key_algorithm
        ? ` (<span class="mono">${escapeHtml(hv.host_key_algorithm)}</span>)`
        : "";
      return `
        <div class="md-chips approval-host-chips">
          <span class="md-chip yellow">${label}</span>
        </div>
        <div class="approval-host-key">
          <div class="muted approval-host-note">Host key${algSuffix}:</div>
          <div class="mono muted">${escapeHtml(hv.host_key_fingerprint)}</div>
        </div>
        <div class="muted approval-host-note">
          Signature is bound to this host key, but no <code>session-bind@openssh.com</code> proof
          confirmed that the server participated in this handshake.
        </div>
      `;
    }
    case "unverified_non_hostbound": {
      const algSuffix = hv.session_bind_host_key_algorithm
        ? ` (<span class="mono">${escapeHtml(hv.session_bind_host_key_algorithm)}</span>)`
        : "";
      return `
        <div class="md-chips approval-host-chips">
          <span class="md-chip red">Legacy Login — NOT cryptographically host-bound</span>
        </div>
        <div class="muted approval-host-note">
          The signed SSH bytes do not include the destination server's host key.
        </div>
        <div class="approval-host-key">
          <div class="muted approval-host-note">Session-bind host key${algSuffix}:</div>
          <div class="mono muted">${escapeHtml(hv.session_bind_host_key_fingerprint)}</div>
        </div>
      `;
    }
    case "unverified_absent_proof":
      return `<div class="md-chips approval-host-chips flush-bottom"><span class="md-chip yellow">Server host key not verified (no session-bind)</span></div>`;
  }
}

function renderApprovalModal(view: PendingApprovalView, animate: boolean): string {
  const now = Math.floor(Date.now() / 1000);
  const remaining = Math.max(0, view.expiresAt - now);

  const hv = view.hostVerification;
  let verifiedBlock = "";
  if (view.parsedPayload.kind === "user_auth") {
    const serverLine =
      hv.status === "known_host_match" && hv.host
        ? `<div><strong>Server:</strong> <bdi class="wrap-anywhere">${escapeHtml(hv.host)}</bdi></div>`
        : "";
    verifiedBlock = `
      <div><strong>Action:</strong> SSH Login</div>
      <div><strong>User:</strong> <bdi class="wrap-anywhere">${escapeHtml(view.parsedPayload.username)}</bdi></div>
      ${serverLine}
    `;
  } else {
    const digest = view.parsedPayload.message_hash.map((byte) => byte.toString(16).padStart(2, "0")).join("");
    verifiedBlock = `
      <div><strong>Action:</strong> SSHSIG Signature</div>
      <div><strong>Namespace:</strong> <bdi class="mono wrap-anywhere">${escapeHtml(view.parsedPayload.namespace)}</bdi></div>
      <div><strong>Hash Algorithm:</strong> <span class="mono wrap-anywhere">${escapeHtml(view.parsedPayload.hash_algorithm)}</span></div>
      <div class="approval-digest">
        <strong>Digest:</strong>
        <span class="mono">${escapeHtml(digest)}</span>
      </div>
    `;
  }

  const collision =
    hv.status === "verified_new_host" &&
    hv.default_name &&
    hv.existing_fingerprint_for_default_name
      ? { name: hv.default_name, fingerprint: hv.existing_fingerprint_for_default_name }
      : null;

  const hostBlock = renderHostVerificationBlock(view, collision);

  const uv = view.unverifiedDesktopContext;
  const unverifiedItems: string[] = [];
  if (view.parsedPayload.kind === "ssh_sig" && view.certificateCaFingerprint) {
    unverifiedItems.push(
      `Requested certificate CA (not bound by SSHSIG): <span class="mono">${escapeHtml(view.certificateCaFingerprint)}</span>`,
    );
  }
  if (
    (hv.status === "known_host_match" || hv.status === "verified_new_host") &&
    hv.is_forwarding_reported_by_client
  ) {
    unverifiedItems.push(
      `<strong>Client reported: Agent forwarding active</strong> (not covered by OpenSSH host signature)`,
    );
  }
  if (uv.peer_process_name) {
    unverifiedItems.push(
      `Local process: <bdi>${escapeHtml(uv.peer_process_name)}</bdi>${uv.peer_pid ? ` (PID ${escapeHtml(String(uv.peer_pid))})` : ""}`,
    );
  }

  const approveLabel =
    hv.status === "verified_new_host" ? "Save Name & Approve" : "Approve with Biometrics";

  const forwardingWarning = view.viaForwardedAgent
    ? `<div class="unverified-box approval-block">
         <strong>Forwarded SSH Agent</strong>${
           view.forwardedViaHosts.length > 0
             ? ` via ${view.forwardedViaHosts.map((h) => `<bdi>${escapeHtml(h)}</bdi>`).join(" → ")}`
             : ""
         }
       </div>`
    : "";

  return `
    <div class="md-dialog-backdrop sheet${animate ? " animate-in" : ""}">
      <div class="md-dialog" role="dialog" aria-modal="true">
        <div class="md-row approval-header">
          <h2 class="md-dialog-title"><bdi>${escapeHtml(view.derivedPromptTitle)}</bdi></h2>
          <span class="md-chip" id="approval-countdown">Expires in ${remaining}s</span>
        </div>
        <div class="md-chips">
          <span class="md-chip green">Client: <bdi>${escapeHtml(view.pairedDesktopHostname)}</bdi> <span class="mono">(${escapeHtml(view.pairedDesktopShortHash)})</span></span>
          <span class="md-chip primary">${escapeHtml(TRANSPORT_LABELS[view.transport])}</span>
        </div>
        ${forwardingWarning}

        <div class="md-section-title">Verified from signed bytes</div>
        <div class="md-card approval-block">
          ${verifiedBlock}
          <div><strong>Key:</strong> <bdi>${escapeHtml(view.keyLabel)}</bdi> (<span class="mono">${escapeHtml(view.keyAlgorithm)}</span>)</div>
          <div><strong>Key Fingerprint:</strong> <span class="mono">${escapeHtml(view.keyFingerprint)}</span></div>
          ${view.parsedPayload.kind === "user_auth" && view.certificateCaFingerprint
            ? `<div><strong>Credential:</strong> CA-signed SSH certificate</div>
               <div><strong>Signing CA:</strong> <span class="mono">${escapeHtml(view.certificateCaFingerprint)}</span></div>`
            : ""}
          ${hostBlock}
        </div>

        ${
          unverifiedItems.length > 0
            ? `<div class="md-section-title">Unverified — reported by client</div>
               <div class="unverified-box">${unverifiedItems.join("<br/>")}</div>`
            : ""
        }

        <div class="md-row approval-actions">
          <button class="md-btn ${collision ? "filled" : "danger-filled"} approval-deny-btn" id="btn-deny">Deny</button>
          <button class="md-btn ${collision ? "danger-filled" : "filled"} approval-approve-btn" id="btn-approve">${approveLabel}</button>
        </div>
      </div>
    </div>
  `;
}

function openDrawer() {
  resetDrawerImmediate();
  openMenu = null;
  drawerOpen = true;
  render();
}

function closeDrawer(nextPage?: Page) {
  if (nextPage !== undefined) {
    activePage = nextPage;
    openMenu = null;
  }
  if (!drawerOpen) {
    if (nextPage !== undefined) render();
    return;
  }
  if (drawerClosing) return;
  drawerClosing = true;
  render();
  drawerCloseTimer = window.setTimeout(() => {
    drawerCloseTimer = null;
    if (!drawerClosing) return;
    resetDrawerImmediate();
    render();
  }, 170);
}

function resetDrawerImmediate() {
  if (drawerCloseTimer !== null) {
    window.clearTimeout(drawerCloseTimer);
    drawerCloseTimer = null;
  }
  drawerClosing = false;
  drawerOpen = false;
}

const appView = document.createElement("div");
const relayView = document.createElement("div");
const appRoot = document.getElementById("app");
if (!appRoot) throw new Error("Missing #app container");
appRoot.append(appView, relayView);

function setupRequired(): boolean {
  return startupError !== null || !settingsLoaded || !settings.remoteSetupComplete;
}

const PAGE_RENDERERS: Record<Page, () => string> = {
  keys: renderKeysPage,
  "generate-key": renderGenerateKeyPage,
  clients: renderClientsPage,
  activity: renderActivityPage,
  settings: renderSettingsPage,
};

function render() {
  if (setupRequired()) return;
  relayView.inert = activeApproval !== null;

  // If another render arrives while the drawer exit animation is already playing,
  // finalize dismissal immediately instead of restarting the slide-out animation.
  if (drawerClosing && prevDrawerClosing) {
    resetDrawerImmediate();
  }

  const currentMenuKey = openMenu ? JSON.stringify(openMenu) : null;
  const currentApprovalHandle = activeApproval?.requestHandle ?? null;

  const animateDrawerIn = drawerOpen && !drawerClosing && !prevDrawerOpen;
  const animateDrawerOut = drawerClosing && !prevDrawerClosing;
  animateMenuInCurrentRender = currentMenuKey !== null && currentMenuKey !== prevOpenMenuKey;
  const newDialog = activeDialog !== null && activeDialog !== prevDialog;
  const newApproval =
    currentApprovalHandle !== null && currentApprovalHandle !== prevApprovalHandle;

  prevDrawerOpen = drawerOpen && !drawerClosing;
  prevDrawerClosing = drawerClosing;
  prevOpenMenuKey = currentMenuKey;
  prevDialog = activeDialog;
  prevApprovalHandle = currentApprovalHandle;

  // Dialogs and sign requests may reuse the same input ID for a different target.
  const drafts = Array.from(appView.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea"))
    .filter((input) => {
      if (input.id === "server-name-input") return !newApproval;
      return input.id === "key-label" || !newDialog;
    })
    .map((input) => ({
      id: input.id,
      value: input.value,
      focused: input === document.activeElement,
      start: input.selectionStart,
      end: input.selectionEnd,
      direction: input.selectionDirection,
      scrollTop: input.scrollTop,
      scrollLeft: input.scrollLeft,
    }));

  appView.innerHTML = `
    <div class="md-app"${relayEditor ? " inert" : ""}>
      ${renderTopBar()}
      <main class="md-main" data-page="${activePage}">
        ${PAGE_RENDERERS[activePage]()}
      </main>
    </div>
    ${openMenu ? `<div class="md-menu-backdrop" id="menu-backdrop"></div>` : ""}
    ${renderDrawer(animateDrawerIn, animateDrawerOut)}
    ${renderDialog(newDialog)}
    ${activeApproval ? renderApprovalModal(activeApproval, newApproval) : ""}
  `;

  for (const draft of drafts) {
    const input = appView.querySelector<HTMLInputElement | HTMLTextAreaElement>(`#${draft.id}`);
    if (!input) continue;
    input.value = draft.value;
    if (draft.focused && !newDialog && !newApproval) {
      input.focus({ preventScroll: true });
      input.setSelectionRange(draft.start, draft.end, draft.direction ?? undefined);
    }
    input.scrollTop = draft.scrollTop;
    input.scrollLeft = draft.scrollLeft;
  }

  wireHandlers();
  processQueuedPairingPreviews();
}

function openGenerateKeyView() {
  openMenu = null;
  resetDrawerImmediate();
  selectedAlgorithm = "ml_dsa44_ed25519";
  activePage = "generate-key";
  render();
  void ensureKeystoreCapabilitiesProbed();
}

function discardPairingPreview(handle: string) {
  void invoke("discard_pairing_preview", { handle }).catch((e) => {
    console.warn("discard_pairing_preview failed:", e);
  });
}

function dismissActiveDialog() {
  if (activeDialog?.kind === "confirm-pair") {
    discardPairingPreview(activeDialog.preview.handle);
  } else if (activeDialog?.kind === "paste-link") {
    const input = appView.querySelector<HTMLTextAreaElement>("#paste-link-input");
    if (input) input.value = "";
  }
  activeDialog = null;
  render();
}

function showPairingPreview(preview: PairingPreview) {
  if (activeDialog?.kind === "confirm-pair" && activeDialog.preview.handle !== preview.handle) {
    discardPairingPreview(activeDialog.preview.handle);
  }
  phoneFingerprint = preview.phoneFingerprint;
  pairingStatus = null;
  activeDialog = { kind: "confirm-pair", preview };
  render();
}

async function previewPairing(uri: string) {
  const trimmed = uri.trim();
  if (!trimmed) {
    pairingStatus = { kind: "error", message: "Please provide a passhkey://pair?... link." };
    render();
    return;
  }
  try {
    const preview = await invoke<PairingPreview>("parse_pairing_qr", {
      uri: trimmed,
    });
    showPairingPreview(preview);
  } catch (e) {
    pairingStatus = { kind: "error", message: String(e) };
    render();
  }
}

async function executeConfirmedPairing(
  handle: string,
  hostname: string,
  fp: string,
) {
  phoneFingerprint = fp;
  try {
    pairingStatus = {
      kind: "info",
      message: `Pairing with ${hostname}…`,
      phoneFingerprint: fp,
    };
    render();

    const res = await invoke<PairedDesktopView>("complete_pairing", { handle });
    if (res.active) {
      pairingStatus = null;
      showToast(`Paired with ${res.hostname}`);
    } else {
      pairingStatus = {
        kind: "info",
        message: `Waiting for ${res.hostname} to confirm pairing…`,
        phoneFingerprint: fp,
        pendingPairingIdHex: res.pairingIdHex,
      };
    }
    await refreshState();
  } catch (e) {
    pairingStatus = { kind: "error", message: String(e) };
    render();
  }
}

async function runPairingAction(action: () => Promise<void>) {
  if (setupRequired() || relayEditor || pairingInFlight) return;
  pairingInFlight = true;
  try {
    await action();
  } finally {
    pairingInFlight = false;
    processQueuedPairingPreviews();
  }
}

async function startQrScanPairing() {
  await runPairingAction(async () => {
    openMenu = null;
    render();
    try {
      const preview = await invoke<PairingPreview | null>("scan_pairing_qr");
      if (!preview) {
        showToast("QR scan cancelled");
        return;
      }
      showPairingPreview(preview);
    } catch (e) {
      pairingStatus = { kind: "error", message: `QR scan failed: ${e}` };
      render();
    }
  });
}

function focusDialogInput(id: string, select = false) {
  const dialog = activeDialog;
  window.setTimeout(() => {
    if (dialog !== activeDialog || activeApproval) return;
    const input = appView.querySelector<HTMLInputElement | HTMLTextAreaElement>(`#${id}`);
    input?.focus();
    if (select) input?.select();
  }, 30);
}

function wireRenameSubmit(inputId: string, buttonId: string, onSubmit: (value: string) => Promise<void>) {
  const submit = () => {
    const value = appView.querySelector<HTMLInputElement>(`#${inputId}`)?.value.trim() ?? "";
    void onSubmit(value);
  };
  document.getElementById(buttonId)?.addEventListener("click", submit);
  document.getElementById(inputId)?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submit();
    }
  });
}

async function updateBooleanSetting(
  command: string,
  field: BooleanSettingKey,
  enabled: boolean,
  successToast?: string,
) {
  try {
    const updated = await invoke<MobileSettings>(command, { enabled });
    settings[field] = updated[field];
    if (successToast) showToast(successToast);
    render();
  } catch (e) {
    showToast(`Setting update failed: ${e}`);
  }
}

function wireHandlers() {
  document.getElementById("btn-open-drawer")?.addEventListener("click", openDrawer);
  document.getElementById("drawer-scrim")?.addEventListener("click", () => closeDrawer());

  document.getElementById("btn-nav-back")?.addEventListener("click", () => {
    activePage = "keys";
    openMenu = null;
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nav = btn.dataset.nav;
      if (isPage(nav)) closeDrawer(nav);
    });
  });

  document.getElementById("menu-backdrop")?.addEventListener("click", () => {
    openMenu = null;
    render();
  });

  document.getElementById("btn-keys-add")?.addEventListener("click", openGenerateKeyView);
  document.getElementById("btn-empty-gen-key")?.addEventListener("click", openGenerateKeyView);

  document.querySelectorAll<HTMLButtonElement>("[data-key-menu]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const keyId = btn.dataset.keyMenu;
      if (!keyId) return;
      openMenu =
        openMenu?.kind === "key-item" && openMenu.keyId === keyId
          ? null
          : { kind: "key-item", keyId };
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-copy-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      openMenu = null;
      render();
      await copyText(btn.dataset.copyKey ?? "");
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-rename-key]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const keyId = btn.dataset.askRenameKey;
      if (!keyId) return;
      openMenu = null;
      activeDialog = {
        kind: "rename-key",
        keyId,
        currentLabel: btn.dataset.keyLabel ?? "",
      };
      render();
      focusDialogInput("rename-key-input", true);
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-certificates]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const keyId = btn.dataset.certificates;
      if (!keyId) return;
      openMenu = null;
      activeDialog = { kind: "certificates", keyId };
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-remove-cert]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (activeDialog?.kind !== "certificates" || activeDialog.removing) return;
      activeDialog.confirm = btn.dataset.askRemoveCert;
      render();
      document.getElementById("btn-keep-cert")?.focus();
    });
  });

  document.getElementById("btn-keep-cert")?.addEventListener("click", () => {
    if (activeDialog?.kind !== "certificates") return;
    delete activeDialog.confirm;
    render();
  });

  document.getElementById("btn-remove-cert")?.addEventListener("click", async () => {
    const dialog = activeDialog;
    if (dialog?.kind !== "certificates" || !dialog.confirm || dialog.removing) return;
    dialog.removing = true;
    render();
    try {
      await invoke("delete_ssh_certificate", { keyId: dialog.keyId, fingerprint: dialog.confirm });
      showToast("Certificate removed");
    } catch (e) {
      showToast(`Certificate not removed: ${e}`);
    } finally {
      delete dialog.removing;
      delete dialog.confirm;
      await refreshState();
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-delete-key]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const keyId = btn.dataset.askDeleteKey;
      if (!keyId) return;
      openMenu = null;
      activeDialog = {
        kind: "confirm-delete-key",
        keyId,
        label: btn.dataset.keyLabel || "SSH Key",
      };
      render();
    });
  });

  document.querySelectorAll<HTMLTableRowElement>("[data-select-alg]").forEach((row) => {
    row.addEventListener("click", () => {
      const alg = row.dataset.selectAlg;
      if (!isAlgorithm(alg)) return;
      selectedAlgorithm = alg;
      render();
    });
  });

  document.getElementById("btn-gen-key")?.addEventListener("click", async () => {
    if (isGeneratingKey) return;
    const label = appView.querySelector<HTMLInputElement>("#key-label")?.value.trim()
      || ALGORITHM_SPECS[selectedAlgorithm].sshName;
    isGeneratingKey = true;
    render();
    try {
      await invoke("generate_ssh_key", { label, algorithm: selectedAlgorithm });
      isGeneratingKey = false;
      activePage = "keys";
      showToast("Generated SSH key");
      await refreshState();
    } catch (e) {
      isGeneratingKey = false;
      render();
      showToast(`Key generation failed: ${e}`);
    }
  });

  document.getElementById("btn-clients-add")?.addEventListener("click", (e) => {
    e.stopPropagation();
    openMenu = openMenu?.kind === "clients-add" ? null : { kind: "clients-add" };
    render();
  });

  document.getElementById("menu-scan-qr")?.addEventListener("click", () => void startQrScanPairing());
  document.getElementById("btn-empty-scan-qr")?.addEventListener("click", () => void startQrScanPairing());

  const openPasteDialog = () => {
    openMenu = null;
    activeDialog = { kind: "paste-link" };
    render();
    focusDialogInput("paste-link-input");
  };
  document.getElementById("menu-paste-link")?.addEventListener("click", openPasteDialog);
  document.getElementById("btn-empty-paste-link")?.addEventListener("click", openPasteDialog);

  document.getElementById("btn-dismiss-pairing-banner")?.addEventListener("click", () => {
    pairingStatus = null;
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-client-menu]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const pairingIdHex = btn.dataset.clientMenu;
      if (!pairingIdHex) return;
      openMenu =
        openMenu?.kind === "client-item" && openMenu.pairingIdHex === pairingIdHex
          ? null
          : { kind: "client-item", pairingIdHex };
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-rename-client]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pairingIdHex = btn.dataset.askRenameClient;
      if (!pairingIdHex) return;
      openMenu = null;
      activeDialog = {
        kind: "rename-client",
        pairingIdHex,
        currentName: btn.dataset.clientName ?? "",
      };
      render();
      focusDialogInput("rename-client-input", true);
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-unpair-client]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pairingIdHex = btn.dataset.askUnpairClient;
      if (!pairingIdHex) return;
      openMenu = null;
      activeDialog = {
        kind: "confirm-unpair",
        pairingIdHex,
        hostname: btn.dataset.clientName || "this client",
      };
      render();
    });
  });

  document.getElementById("btn-clear-activity")?.addEventListener("click", async () => {
    try {
      await invoke("clear_activity");
      activity = [];
      showToast("Activity cleared");
      render();
      void refreshState();
    } catch (e) {
      showToast(`Clear failed: ${e}`);
    }
  });

  wireNotificationRow(appView);
  document.getElementById("btn-toggle-ble")?.addEventListener("click", () => void toggleBluetooth());
  document.getElementById("btn-toggle-relay")?.addEventListener("click", () => void toggleRelay());

  document.getElementById("btn-edit-relay")?.addEventListener("click", () => {
    if (requesting) return;
    relayError = null;
    if (pairingInFlight) {
      showToast("Finish the current pairing action first");
      return;
    }
    relayEditor = newRelayEditor();
    renderRelayView();
    render();
    document.getElementById("relay-title")?.focus();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ask-rename-host]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeDialog = {
        kind: "rename-host",
        currentName: btn.dataset.askRenameHost ?? "",
        hostKeyFingerprint: btn.dataset.hostFp ?? "",
        hostKeyAlgorithm: btn.dataset.hostAlg ?? "",
      };
      render();
      focusDialogInput("rename-host-input", true);
    });
  });

  document.getElementById("btn-toggle-enroll-inval")?.addEventListener("click", () => {
    if (!settings.invalidateOnBiometricEnrollment) {
      activeDialog = { kind: "confirm-enroll-inval" };
      render();
      return;
    }
    void updateBooleanSetting(
      "set_invalidate_on_biometric_enrollment",
      "invalidateOnBiometricEnrollment",
      false,
    );
  });

  document.getElementById("btn-toggle-allow-unverified")?.addEventListener("click", () => {
    void updateBooleanSetting(
      "set_allow_unverified_public_key",
      "allowUnverifiedPublicKey",
      !settings.allowUnverifiedPublicKey,
    );
  });

  document.getElementById("btn-toggle-allow-software-keys")?.addEventListener("click", () => {
    void updateBooleanSetting(
      "set_allow_software_keys",
      "allowSoftwareKeys",
      !settings.allowSoftwareKeys,
    );
  });

  document.querySelectorAll<HTMLButtonElement>("[data-forget-host]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await invoke("forget_known_host", {
          hostKeyFingerprint: btn.dataset.forgetFp,
        });
        showToast(`Forgot server ${btn.dataset.forgetHost}`);
        await refreshState();
      } catch (e) {
        showToast(`Failed to forget server: ${e}`);
      }
    });
  });

  document.getElementById("dialog-backdrop")?.addEventListener("click", (e) => {
    if (e.target === e.currentTarget) {
      dismissActiveDialog();
    }
  });

  document.getElementById("btn-dlg-cancel")?.addEventListener("click", () => {
    dismissActiveDialog();
  });

  document.getElementById("btn-dlg-pair")?.addEventListener("click", async () => {
    const input = appView.querySelector<HTMLTextAreaElement>("#paste-link-input");
    const uri = input?.value.trim() ?? "";
    if (input) input.value = "";
    await runPairingAction(async () => {
      activeDialog = null;
      render();
      await previewPairing(uri);
    });
  });

  document.getElementById("btn-dlg-confirm-pair")?.addEventListener("click", async () => {
    if (
      activeDialog?.kind !== "confirm-pair" ||
      pairConfirmLockoutActive ||
      document.visibilityState !== "visible"
    ) {
      return;
    }
    const { preview } = activeDialog;
    if (pairingBlocker(preview)) return;
    await runPairingAction(async () => {
      activeDialog = null;
      await executeConfirmedPairing(preview.handle, preview.hostname, preview.phoneFingerprint);
    });
  });

  wireRenameSubmit("rename-client-input", "btn-dlg-save-rename", async (name) => {
    if (activeDialog?.kind !== "rename-client") return;
    if (!name) {
      showToast("Client name cannot be empty");
      return;
    }
    const { pairingIdHex } = activeDialog;
    try {
      await invoke("rename_desktop", { pairingIdHex, name });
      activeDialog = null;
      showToast(`Renamed client to ${name}`);
      await refreshState();
    } catch (e) {
      showToast(`Rename failed: ${e}`);
    }
  });

  wireRenameSubmit("rename-key-input", "btn-dlg-save-key-rename", async (label) => {
    if (activeDialog?.kind !== "rename-key") return;
    if (!label) {
      showToast("Key label cannot be empty");
      return;
    }
    const { keyId } = activeDialog;
    try {
      await invoke("rename_ssh_key", { keyId, label });
      activeDialog = null;
      showToast(`Renamed key to ${label}`);
      await refreshState();
    } catch (e) {
      showToast(`Rename failed: ${e}`);
    }
  });

  wireRenameSubmit("rename-host-input", "btn-dlg-save-host-rename", async (name) => {
    if (activeDialog?.kind !== "rename-host") return;
    if (!name) {
      showToast("Server name cannot be empty");
      return;
    }
    const { hostKeyFingerprint, hostKeyAlgorithm } = activeDialog;
    try {
      await invoke("pin_host_key", {
        hostKeyFingerprint,
        friendlyName: name,
        hostKeyAlgorithm: hostKeyAlgorithm || null,
      });
      activeDialog = null;
      showToast(`Renamed server to ${name}`);
      await refreshState();
    } catch (e) {
      showToast(`Rename failed: ${e}`);
    }
  });

  document.getElementById("btn-dlg-confirm-unpair")?.addEventListener("click", async () => {
    if (activeDialog?.kind !== "confirm-unpair") return;
    const { pairingIdHex, hostname } = activeDialog;
    activeDialog = null;
    render();
    try {
      await invoke("unpair_desktop", { pairingIdHex });
      showToast(`Unpaired ${hostname}`);
      await refreshState();
    } catch (e) {
      showToast(`Unpair failed: ${e}`);
    }
  });

  document.getElementById("btn-dlg-confirm-delete-key")?.addEventListener("click", async () => {
    if (activeDialog?.kind !== "confirm-delete-key") return;
    const { keyId, label } = activeDialog;
    activeDialog = null;
    render();
    try {
      await invoke("delete_ssh_key", { keyId });
      showToast(`Deleted key ${label}`);
      await refreshState();
    } catch (e) {
      showToast(`Delete failed: ${e}`);
    }
  });

  document.getElementById("btn-confirm-enroll-inval")?.addEventListener("click", () => {
    activeDialog = null;
    render();
    void updateBooleanSetting(
      "set_invalidate_on_biometric_enrollment",
      "invalidateOnBiometricEnrollment",
      true,
      "New keys will invalidate on biometric enrollment",
    );
  });

  const approveBtn = document.getElementById("btn-approve");
  if (approveBtn && activeApproval) {
    const handle = activeApproval.requestHandle;
    const isNewHost = activeApproval.hostVerification.status === "verified_new_host";
    approveBtn.addEventListener("click", () => {
      const serverName = isNewHost
        ? appView.querySelector<HTMLInputElement>("#server-name-input")?.value.trim() || null
        : null;
      void triggerApprove(handle, serverName);
    });
  }

  const denyBtn = document.getElementById("btn-deny");
  if (denyBtn && activeApproval) {
    const handle = activeApproval.requestHandle;
    denyBtn.addEventListener("click", async () => {
      try {
        await invoke("deny_sign_request", { requestHandle: handle });
        clearActiveApproval();
        showToast("SSH sign-in denied");
        await refreshState();
      } catch (e) {
        showToast(`Deny failed: ${e}`);
      }
    });
  }
}

function handleIncomingPairingPreview(preview: PairingPreview) {
  if (!preview.handle) return;
  if (activeDialog?.kind === "confirm-pair" && activeDialog.preview.handle === preview.handle) return;
  if (queuedPairingPreviews.some((queued) => queued.handle === preview.handle)) return;
  if (queuedPairingPreviews.length >= MAX_QUEUED_PAIRING_PREVIEWS) {
    discardPairingPreview(preview.handle);
    return;
  }
  queuedPairingPreviews.push(preview);
  processQueuedPairingPreviews();
}

function handleIncomingPairingError(message: string) {
  if (!message || startupError !== null || (settingsLoaded && !settings.remoteSetupComplete)) return;
  if (activeDialog || activeApproval || relayEditor || pairingInFlight || pairingStatus?.kind === "info") {
    showToast(message);
    return;
  }
  pairingStatus = { kind: "error", message };
  activePage = "clients";
  resetDrawerImmediate();
  openMenu = null;
  render();
}

function processQueuedPairingPreviews() {
  const preview = queuedPairingPreviews[0];
  if (!preview || setupRequired() || relayEditor || pairingInFlight || activeDialog || activeApproval) {
    return;
  }
  queuedPairingPreviews.shift();
  activePage = "clients";
  resetDrawerImmediate();
  openMenu = null;
  // Preview only. Pairing still requires explicit confirmation, and the
  // link is never used as a source for relay settings.
  showPairingPreview(preview);
}

async function triggerApprove(handle: string, serverName: string | null = null) {
  if (approvingHandle === handle) return;
  approvingHandle = handle;
  try {
    await invoke("approve_sign_request", {
      requestHandle: handle,
      serverName,
    });
    if (activeApproval?.requestHandle === handle) {
      clearActiveApproval();
    }
    showToast("SSH sign-in approved");
    await refreshState();
  } catch (e) {
    showToast(`Approval failed: ${e}`);
  } finally {
    if (approvingHandle === handle) {
      approvingHandle = null;
    }
  }
}

function presentApproval(view: PendingApprovalView) {
  if (setupRequired()) return;
  activeApproval = view;
  scheduleLocalExpiry();
  render();
}

async function syncPendingApproval() {
  if (setupRequired()) return;
  try {
    const pendingApproval = await invoke<PendingApprovalView | null>("get_pending_approval");
    if (pendingApproval) {
      presentApproval(pendingApproval);
    }
  } catch (e) {
    console.error("get_pending_approval failed:", e);
  }
}

function handleSystemBack(): boolean {
  if (startupError !== null) return false;
  if (setupRequired()) {
    setupBack();
    return true;
  }
  if (relayEditor && !activeApproval) {
    closeRelayEditor();
    return true;
  }
  if (openMenu !== null) {
    openMenu = null;
    render();
    return true;
  }
  if (activeDialog !== null) {
    dismissActiveDialog();
    return true;
  }
  if (drawerOpen && !drawerClosing) {
    closeDrawer();
    return true;
  }
  if (activePage === "generate-key") {
    activePage = "keys";
    render();
    return true;
  }
  return false;
}

window.__passhkeyHandleBack = handleSystemBack;

async function bootstrap() {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      handleSystemBack();
    }
  });

  document.addEventListener("contextmenu", (e) => {
    if (!(e.target instanceof Element) || !e.target.closest("input, textarea")) {
      e.preventDefault();
    }
  });

  renderRelayView();
  if (await checkStartupError()) return;

  void loadInitialSettings();
  void subscribeToNativeEvents();

  document.addEventListener("visibilitychange", () => {
    syncPairConfirmLockout(true);
    if (document.visibilityState === "visible" && startupError === null) {
      if (settingsLoaded) {
        void refreshPermissions().catch(console.warn);
        void refreshState();
      }
      void syncPendingApproval();
    }
  });

  window.addEventListener("focus", () => {
    syncPairConfirmLockout(true);
  });

  let loaded = await refreshState();
  if (!loaded && "__TAURI_INTERNALS__" in window) {
    for (const delayMs of STARTUP_RETRY_DELAYS) {
      if (initialStateLoaded || startupError !== null) break;
      await sleep(delayMs);
      if (initialStateLoaded || startupError !== null) break;
      loaded = await refreshState();
      if (loaded) break;
    }
  }
  if (startupError !== null) return;
  if (!initialStateLoaded) {
    initialStateLoaded = true;
    render();
  }
  void ensureKeystoreCapabilitiesProbed();
}

async function subscribeToNativeEvents() {
  try {
    await listen<PairingPreview>("passhkey-pairing-preview", (ev) => {
      handleIncomingPairingPreview(ev.payload);
    });
    await listen<string>("passhkey-pairing-error", (ev) => {
      handleIncomingPairingError(ev.payload);
    });
    await listen<PendingApprovalView>("passhkey-approval-request", (ev) => {
      presentApproval(ev.payload);
    });
    await listen<string>("passhkey-approval-dismiss", (ev) => {
      if (activeApproval?.requestHandle === ev.payload) {
        clearActiveApproval();
        render();
      }
    });
    await listen("passhkey-keys-updated", () => void refreshState());
    await listen("passhkey-pairing-updated", () => void refreshState());
    await listen("passhkey-activity-updated", () => void refreshState());
  } catch (e) {
    console.error("Failed registering Tauri event listeners:", e);
  }

  if (startupError !== null) return;
  try {
    const pendingPreview = await invoke<PairingPreview | null>("take_pending_pairing_preview");
    if (pendingPreview) {
      handleIncomingPairingPreview(pendingPreview);
    }
  } catch (e) {
    console.error("take_pending_pairing_preview failed:", e);
    if ("__TAURI_INTERNALS__" in window) {
      handleIncomingPairingError(String(e));
    }
  }

  if (!activeApproval) await syncPendingApproval();
}

void bootstrap();
