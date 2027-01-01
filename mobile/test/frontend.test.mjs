import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { createServer } from "vite";

const mobileRoot = new URL("..", import.meta.url);
const readMobileFile = (rel) => readFileSync(new URL(rel, mobileRoot), "utf8");

function parseCsp(csp) {
  const directives = new Map();
  for (const part of csp.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length > 0) directives.set(tokens[0], tokens.slice(1));
  }
  return directives;
}

test("tauri.conf.json enforces minSdk 31, strict CSP, freezePrototype, and no desktop bundles", () => {
  const conf = JSON.parse(readMobileFile("src-tauri/tauri.conf.json"));
  assert.equal(conf.bundle.android.minSdkVersion, 31);
  assert.deepEqual(conf.bundle.targets, []);
  assert.equal(conf.app.security.freezePrototype, true);

  const csp = parseCsp(conf.app.security.csp);
  assert.deepEqual(csp.get("default-src"), ["'self'"]);
  assert.deepEqual(csp.get("style-src"), ["'self'"]);
  assert.deepEqual(csp.get("object-src"), ["'none'"]);
  assert.deepEqual(csp.get("base-uri"), ["'none'"]);
  assert.deepEqual(csp.get("frame-src"), ["'none'"]);
  assert.deepEqual(csp.get("frame-ancestors"), ["'none'"]);
  assert.deepEqual(csp.get("form-action"), ["'none'"]);
  assert.equal(conf.app.security.csp.includes("unsafe-inline"), false);
});

test("default capability grants only event listen and unlisten", () => {
  const cap = JSON.parse(readMobileFile("src-tauri/capabilities/default.json"));
  assert.deepEqual(cap.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);
});

test("frontend has no inline styles or legacy raw pairing-URI hooks", () => {
  const html = readMobileFile("index.html");
  const main = readMobileFile("src/main.ts");
  for (const [name, src] of [["index.html", html], ["src/main.ts", main]]) {
    assert.doesNotMatch(src, /\bstyle\s*=/i, `${name} must not contain inline style= attributes`);
    assert.doesNotMatch(src, /<style\b/i, `${name} must not contain inline <style> elements`);
  }
  assert.doesNotMatch(main, /\.style\b/, "src/main.ts must not mutate element.style");
  assert.doesNotMatch(main, /setAttribute\(\s*["']style["']/, "src/main.ts must not set style attributes");
  assert.doesNotMatch(main, /passhkey-pairing-uri/);
  assert.doesNotMatch(main, /take_pending_pairing_uri/);
});

test("algorithm pills wrap instead of clipping in styles.css", () => {
  const css = readMobileFile("src/styles.css");
  const blocks = [...css.matchAll(/([^{}]*\.alg-pill\b[^{}]*)\{([^}]*)\}/g)];
  assert.ok(blocks.length > 0);
  for (const [, selector, body] of blocks) {
    assert.doesNotMatch(body, /overflow\s*:\s*hidden/, `${selector.trim()} must not clip overflow`);
    assert.doesNotMatch(body, /text-overflow\s*:\s*ellipsis/, `${selector.trim()} must not ellipsize`);
    assert.doesNotMatch(body, /white-space\s*:\s*nowrap/, `${selector.trim()} must allow wrapping`);
  }
  assert.match(css, /\.alg-pill\s*\{[^}]*white-space\s*:\s*normal/);
});

const systemChromium = spawnSync("which", ["chromium"], { encoding: "utf8" }).stdout?.trim();
const configuredChromium = process.env.CHROMIUM_PATH || systemChromium;
const hasBrowser = Boolean(configuredChromium) || existsSync(chromium.executablePath());
const skipBrowser = !hasBrowser && !process.env.CI ? "Chromium not installed" : false;

describe("browser", { skip: skipBrowser }, () => {
  let server, browser;

  before(async () => {
    // Fall back to a browser installed by npx playwright-core install chromium.
    browser = await chromium.launch({ executablePath: configuredChromium || undefined });
    server = await createServer({
      root: fileURLToPath(mobileRoot),
      configFile: false,
      server: { port: 0, hmr: false },
    });
    await server.listen();
  });

  after(async () => {
    await server?.close();
    await browser?.close();
  });

  async function openApp(t, opts = {}) {
    const page = await browser.newPage({ viewport: opts.viewport ?? { width: 420, height: 840 } });
    t.after(async () => {
      const errors = await page.pageErrors();
      await page.close();
      assert.deepEqual(errors, []);
    });
    page.setDefaultTimeout(5000);
    const url = server.resolvedUrls.local[0];
    await page.route(url, (route) => route.fulfill({ contentType: "text/html", body: '<div id="app"></div>' }));
    await page.goto(url);
    await page.evaluate(async (initial) => {
      const { mockIPC } = await import("/node_modules/@tauri-apps/api/mocks.js");
      const { emit } = await import("/node_modules/@tauri-apps/api/event.js");
      window.emit = emit;
      window.bluetooth = initial.bluetooth ?? false;
      window.toggles = [];
      window.calls = [];
      window.keys = initial.keys ?? [];
      window.activity = initial.activity ?? [];
      window.scanResult = initial.scanResult ?? null;
      window.parseResult = initial.parseResult ?? null;
      window.pendingPairingPreview = initial.pendingPairingPreview ?? null;
      window.startupError = initial.startupError ?? null;
      window.capabilities = initial.capabilities ?? {
        ecP384SecurityLevel: "software",
        ed25519SecurityLevel: "software",
        aesGcmSecurityLevel: "tee",
        rsa3072SecurityLevel: "software",
        rsa4096SecurityLevel: "software",
      };
      window.deferListKeys = false;
      window.pendingListKeys = [];
      mockIPC((command, args) => {
        window.calls.push({ command, args });
        switch (command) {
          case "get_startup_error": return window.startupError;
          case "get_settings": return {
            remoteSetupComplete: true,
            bleServerEnabled: initial.bleServerEnabled ?? true,
            remoteEnabled: initial.remoteEnabled ?? false,
            wakeUrl: "",
            invalidateOnBiometricEnrollment: false,
            allowUnverifiedPublicKey: false,
            allowSoftwareKeys: false,
          };
          case "set_invalidate_on_biometric_enrollment":
            return { invalidateOnBiometricEnrollment: args.enabled };
          case "connection_permissions": return { bluetooth: window.bluetooth, notifications: true };
          case "toggle_ble_server":
            window.toggles.push(args.enabled);
            return new Promise((resolve, reject) => { window.start = { resolve, reject }; });
          case "get_keystore_capabilities": return window.capabilities;
          case "list_known_hosts":
            return [{ host: "original", hostKeyFingerprint: "SHA256:test", hostKeyAlgorithm: "ssh-ed25519", firstSeenAt: 0 }];
          case "list_keys":
            if (window.deferListKeys) {
              return new Promise((resolve) => { window.pendingListKeys.push(resolve); });
            }
            return window.keys;
          case "list_paired_desktops": return [];
          case "list_activity": return window.activity;
          case "get_phone_fingerprint": return "fingerprint";
          case "probe_key_statuses": return {};
          case "scan_pairing_qr": return window.scanResult;
          case "parse_pairing_qr": return window.parseResult;
          case "take_pending_pairing_preview": return window.pendingPairingPreview;
          case "complete_pairing":
            return {
              pairingIdHex: "aa",
              hostname: "workstation",
              agentPkShortHash: "0123456789abcdef",
              active: true,
              usesRemote: false,
              lastUsedAt: null,
            };
          default: return null;
        }
      }, { shouldMockEvents: true });
      await import("/src/main.ts");
    }, opts);
    if (opts.startupError != null) {
      await page.locator('[role="alert"]').waitFor();
      return page;
    }
    await page.locator("#btn-open-drawer").waitFor();
    await page.waitForFunction(() => window.calls.some((c) => c.command === "take_pending_pairing_preview"));
    return page;
  }

  function makePreview(handle, hostname = `host-${handle}`) {
    return {
      handle,
      hostname,
      shortFingerprint: "ABCD-EF01",
      phoneFingerprint: "1111-2222",
      expiresAt: Math.floor(Date.now() / 1000) + 300,
      expired: false,
      remote: false,
      remoteAvailable: true,
      remoteEnabled: false,
    };
  }

  function makeKey(overrides = {}) {
    return {
      summary: {
        key_id: "k1",
        label: "work",
        algorithm: "ed25519",
        ssh_public_key_blob: "AAAAC3NzaC1lZDI1NTE5AAAA",
        certificates: [],
        fingerprint_sha256: "SHA256:key1",
        protection_tier: "hardware_signing_key",
        security_level: "tee",
        auth_policy: { kind: "per_operation_crypto_object" },
        invalidate_on_biometric_enrollment: false,
        ...overrides.summary,
      },
      certificateDetails: overrides.certificateDetails ?? [],
      authorizedKeyLine: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA work",
    };
  }

  test("granting Nearby devices retries BLE startup without reporting a failed start as on", async (t) => {
    const page = await openApp(t);
    await page.click("#btn-open-drawer");
    await page.click('[data-nav="settings"]');
    const toggle = page.locator("#btn-toggle-ble");
    const resume = () => page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.evaluate(() => { window.bluetooth = true; });
    await resume();
    await page.waitForFunction(() => window.toggles.length === 1);
    assert.equal(await toggle.getAttribute("aria-checked"), "false");
    await page.evaluate(() => window.start.reject("start failed"));
    await page.locator("#btn-toggle-ble:enabled").waitFor();
    assert.equal(await toggle.getAttribute("aria-checked"), "false");
    await resume();
    await page.waitForFunction(() => window.toggles.length === 2);
    await page.evaluate(() => window.start.resolve(true));
    await page.locator('#btn-toggle-ble[aria-checked="true"]').waitFor();
    await resume();
    assert.deepEqual(await page.evaluate(() => window.toggles), [true, true]);

    await toggle.click();
    await page.evaluate(() => window.start.resolve(false));
    await page.locator('#btn-toggle-ble[aria-checked="false"]').waitFor();
    await page.evaluate(() => { window.bluetooth = false; });
    await resume();
    await page.evaluate(() => { window.bluetooth = true; });
    await resume();
    assert.deepEqual(await page.evaluate(() => window.toggles), [true, true, false]);
  });

  test("enrollment invalidation warns about imports only when enabling", async (t) => {
    const page = await openApp(t);
    await page.click("#btn-open-drawer");
    await page.click('[data-nav="settings"]');
    const toggle = page.locator("#btn-toggle-enroll-inval");
    const dialog = page.getByRole("dialog");
    const updates = () => page.evaluate(() => window.calls
      .filter((c) => c.command === "set_invalidate_on_biometric_enrollment")
      .map((c) => c.args.enabled));

    await toggle.click();
    const message = await dialog.innerText();
    assert.match(message, /permanently invalidate keys you generate or import/);
    assert.match(message, /Existing keys are unaffected/);
    assert.match(message, /both strong face recognition and a fingerprint are enrolled/);
    assert.match(message, /Android bug.*imported.*unusable/);
    assert.match(message, /does not affect keys generated on this phone/);
    await dialog.getByRole("button", { name: "Keep Off" }).click();
    assert.deepEqual(await updates(), []);
    assert.equal(await toggle.getAttribute("aria-checked"), "false");

    await toggle.click();
    await dialog.getByRole("button", { name: "Enable for New Keys" }).click();
    assert.equal(await dialog.count(), 0);
    assert.equal(await toggle.getAttribute("aria-checked"), "true");
    await toggle.click();
    assert.equal(await dialog.count(), 0);
    assert.deepEqual(await updates(), [true, false]);
  });

  test("hybrid P-384 has no sealed classical fallback and requires OpenSSH 10.7+", async (t) => {
    const page = await openApp(t);
    await page.click("#btn-keys-add");
    await page.waitForFunction(() => !document.querySelector('[data-select-alg="ml_dsa87_p384"] .alg-pill.muted'));
    const pill = (alg, idx) => page.locator(`[data-select-alg="${alg}"] .alg-pill`).nth(idx);
    assert.equal(await pill("ml_dsa87_p384", 1).textContent(), "Software-only");
    assert.equal(await pill("ml_dsa44_ed25519", 1).textContent(), "CPU (Sealed)");
    assert.equal(await pill("ml_dsa87_p384", 2).textContent(), "OpenSSH 10.7+");
    assert.match(await pill("ml_dsa87_p384", 2).getAttribute("class"), /\byellow\b/);
    assert.equal(await pill("ml_dsa44_ed25519", 2).textContent(), "OpenSSH 10.6+");
  });

  test("hybrid HSM badge matches weakerSecurityLevel and pills do not clip at 360px", async (t) => {
    const mixed = await openApp(t, {
      viewport: { width: 360, height: 740 },
      capabilities: {
        ecP384SecurityLevel: "strong_box",
        ed25519SecurityLevel: "strong_box",
        aesGcmSecurityLevel: "tee",
        rsa3072SecurityLevel: "tee",
        rsa4096SecurityLevel: "tee",
      },
    });
    await mixed.click("#btn-keys-add");
    await mixed.waitForFunction(() => !document.querySelector('[data-select-alg="ml_dsa87_p384"] .alg-pill.muted'));
    const hsm = (p, alg) => p.locator(`[data-select-alg="${alg}"] .alg-pill`).nth(1).textContent();
    assert.equal(await hsm(mixed, "ml_dsa87_p384"), "Trusty + CPU");
    assert.equal(await hsm(mixed, "ml_dsa44_ed25519"), "Trusty + CPU");
    const clipped = await mixed.locator(".alg-pill").evaluateAll((els) =>
      els.some((el) => el.scrollWidth > el.clientWidth + 1 || getComputedStyle(el).overflow === "hidden"),
    );
    assert.equal(clipped, false);

    const swAes = await openApp(t, {
      capabilities: {
        ecP384SecurityLevel: "strong_box",
        ed25519SecurityLevel: "tee",
        aesGcmSecurityLevel: "software",
        rsa3072SecurityLevel: "tee",
        rsa4096SecurityLevel: "tee",
      },
    });
    await swAes.click("#btn-keys-add");
    await swAes.waitForFunction(() => !document.querySelector('[data-select-alg="ml_dsa87_p384"] .alg-pill.muted'));
    assert.equal(await hsm(swAes, "ml_dsa87_p384"), "Software-only");
    assert.equal(await hsm(swAes, "ml_dsa44_ed25519"), "Software-only");
  });

  test("activity updates keep text, focus and selection only for the current editor", async (t) => {
    const page = await openApp(t);
    async function checkDraft(selector) {
      const field = page.locator(selector);
      if (selector !== "#key-label") await page.locator(`${selector}:focus`).waitFor();
      await field.fill("draft <&>");
      await field.evaluate((input) => input.setSelectionRange(1, 4));
      await page.evaluate(() => window.emit("passhkey-activity-updated"));
      assert.deepEqual(await field.evaluate((input) => [
        input.value, document.activeElement === input, input.selectionStart, input.selectionEnd,
      ]), ["draft <&>", true, 1, 4]);
    }

    await page.click("#btn-keys-add");
    await checkDraft("#key-label");
    await page.click("#btn-nav-back");
    await page.click("#btn-open-drawer");
    await page.click('[data-nav="clients"]');
    await page.click("#btn-empty-paste-link");
    assert.deepEqual(
      await page.locator("#paste-link-input").evaluate((el) => [
        el.getAttribute("autocomplete"),
        el.getAttribute("autocorrect"),
        el.getAttribute("autocapitalize"),
        el.getAttribute("spellcheck"),
      ]),
      ["off", "off", "off", "false"],
    );
    await checkDraft("#paste-link-input");
    await page.click("#btn-dlg-cancel");
    await page.click("#btn-open-drawer");
    await page.click('[data-nav="settings"]');
    await page.click("[data-ask-rename-host]");
    await checkDraft("#rename-host-input");
    await page.click("#btn-dlg-cancel");
    await page.click("[data-ask-rename-host]");
    assert.equal(await page.inputValue("#rename-host-input"), "original");
  });

  test("a new approval never inherits another request's server name", async (t) => {
    const page = await openApp(t);
    const request = (handle) => page.evaluate((requestHandle) => window.emit("passhkey-approval-request", {
      requestHandle, expiresAt: Date.now() / 1000 + 90,
      derivedPromptTitle: "SSH login", pairedDesktopHostname: "desktop",
      pairedDesktopShortHash: "0123456789abcdef", transport: "bluetooth_le",
      keyLabel: "test", keyAlgorithm: "ed25519", keyFingerprint: "SHA256:key",
      viaForwardedAgent: false, forwardedViaHosts: [],
      unverifiedDesktopContext: {}, parsedPayload: { kind: "user_auth", username: "user" },
      hostVerification: {
        status: "verified_new_host",
        default_name: requestHandle,
        host_key_fingerprint: "SHA256:host",
        host_key_algorithm: "ssh-ed25519",
      },
    }), handle);
    const input = page.locator("#server-name-input");
    await request("first");
    assert.equal(await input.getAttribute("autocomplete"), "off");
    assert.equal(await input.getAttribute("spellcheck"), "false");
    await input.fill("draft");
    await request("first");
    assert.equal(await input.inputValue(), "draft");
    await request("second");
    assert.equal(await input.inputValue(), "second");
  });

  test("approval modal isolates user/server, shows short hash and host keys, and keeps SSHSIG CA unverified", async (t) => {
    const page = await openApp(t);
    const base = {
      requestHandle: "r1",
      expiresAt: Math.floor(Date.now() / 1000) + 90,
      derivedPromptTitle: "SSH login",
      pairedDesktopHostname: "laptop",
      pairedDesktopShortHash: "deadbeef01234567",
      transport: "relay",
      keyLabel: "work",
      keyAlgorithm: "ssh-ed25519",
      keyFingerprint: "SHA256:key",
      viaForwardedAgent: false,
      forwardedViaHosts: [],
      unverifiedDesktopContext: { peer_process_name: null, peer_pid: null, target_host: null },
    };

    await page.evaluate((view) => window.emit("passhkey-approval-request", view), {
      ...base,
      certificateCaFingerprint: "SHA256:userauth-ca",
      parsedPayload: { kind: "user_auth", username: "alice@staging", session_id: [], service: "ssh-connection", algorithm: "ssh-ed25519", public_key_blob: [] },
      hostVerification: {
        status: "known_host_match",
        host: "prod",
        host_key_fingerprint: "SHA256:prod",
        host_key_algorithm: "ssh-ed25519",
        is_forwarding_reported_by_client: false,
      },
    });
    const verifiedCard = page.locator(".md-dialog-backdrop.sheet .md-card");
    const verifiedText = await verifiedCard.textContent();
    assert.match(verifiedText, /User:\s*alice@staging/);
    assert.match(verifiedText, /Server:\s*prod/);
    assert.doesNotMatch(verifiedText, /alice@staging@prod/);
    assert.match(verifiedText, /SHA256:userauth-ca/);
    assert.deepEqual(
      await verifiedCard.locator("bdi.wrap-anywhere").allTextContents(),
      ["alice@staging", "prod"],
    );
    assert.match(await page.locator(".md-dialog-backdrop.sheet .md-chip.green").textContent(), /deadbeef01234567/);

    await page.evaluate((view) => window.emit("passhkey-approval-request", view), {
      ...base,
      requestHandle: "r2",
      parsedPayload: { kind: "user_auth", username: "alice", session_id: [], service: "ssh-connection", algorithm: "ssh-ed25519", public_key_blob: [] },
      hostVerification: {
        status: "hostbound_without_session_proof",
        known_host: null,
        reported_host: "evil",
        host_key_fingerprint: "SHA256:hb-fp",
        host_key_algorithm: "ecdsa-sha2-nistp384",
      },
    });
    const hbText = await verifiedCard.textContent();
    assert.match(hbText, /SHA256:hb-fp/);
    assert.match(hbText, /ecdsa-sha2-nistp384/);

    await page.evaluate((view) => window.emit("passhkey-approval-request", view), {
      ...base,
      requestHandle: "r3",
      parsedPayload: { kind: "user_auth", username: "alice", session_id: [], service: "ssh-connection", algorithm: "ssh-ed25519", public_key_blob: [] },
      hostVerification: {
        status: "unverified_non_hostbound",
        reported_host: "legacy",
        session_bind_host_key_fingerprint: "SHA256:sb-fp",
        session_bind_host_key_algorithm: "rsa-sha2-512",
      },
    });
    const sbText = await verifiedCard.textContent();
    assert.match(sbText, /SHA256:sb-fp/);
    assert.match(sbText, /rsa-sha2-512/);

    await page.evaluate((view) => window.emit("passhkey-approval-request", view), {
      ...base,
      requestHandle: "r4",
      certificateCaFingerprint: "SHA256:sshsig-ca",
      parsedPayload: { kind: "ssh_sig", namespace: "git", hash_algorithm: "sha512", message_hash: [0xab, 0xcd] },
      hostVerification: { status: "unverified_absent_proof", reported_host: null },
    });
    assert.doesNotMatch(await verifiedCard.textContent(), /SHA256:sshsig-ca/);
    assert.match(await page.locator(".md-dialog-backdrop.sheet .unverified-box").textContent(), /SHA256:sshsig-ca/);
  });

  test("pairing uses opaque handles, caps queue at one, discards on cancel/overflow, and re-arms lockout", async (t) => {
    const page = await openApp(t, {
      bluetooth: true,
      parseResult: makePreview("h-paste", "pasted-host"),
      scanResult: makePreview("h-scan", "scanned-host"),
    });

    await page.evaluate((p) => window.emit("passhkey-pairing-preview", p), makePreview("h1"));
    await page.evaluate((p) => window.emit("passhkey-pairing-preview", p), makePreview("h2"));
    await page.evaluate((p) => window.emit("passhkey-pairing-preview", p), makePreview("h3"));
    assert.match(await page.locator(".md-dialog").textContent(), /host-h1/);

    const confirm = page.locator("#btn-dlg-confirm-pair");
    assert.equal(await confirm.isDisabled(), true);

    // Hiding pauses/locks and returning to visible or window focus re-arms the 600 ms lockout.
    await page.evaluate(() => {
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await page.waitForTimeout(700);
    assert.equal(await confirm.isDisabled(), true);

    await page.evaluate(() => {
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    assert.equal(await confirm.isDisabled(), true);
    await page.locator("#btn-dlg-confirm-pair:enabled").waitFor();

    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    assert.equal(await confirm.isDisabled(), true);

    // Cancelling h1 discards h1 and promotes queued h2 (h3 was already discarded on overflow).
    await page.click("#btn-dlg-cancel");
    assert.match(await page.locator(".md-dialog").textContent(), /host-h2/);
    assert.equal(await confirm.isDisabled(), true);
    await page.locator("#btn-dlg-confirm-pair:enabled").waitFor();
    await page.click("#btn-dlg-confirm-pair");
    await page.waitForFunction(() => window.calls.some((c) => c.command === "complete_pairing"));
    await page.waitForFunction(() => window.calls.some((c) => c.command === "show_toast"));

    // Manual paste clears the textarea immediately and passes only handle to complete/discard.
    await page.click("#btn-empty-paste-link");
    await page.fill("#paste-link-input", "passhkey://pair?secret");
    await page.evaluate(() => { window.lastPasteInput = document.getElementById("paste-link-input"); });
    await page.click("#btn-dlg-pair");
    assert.equal(await page.evaluate(() => window.lastPasteInput.value), "");
    await page.locator("#btn-dlg-confirm-pair").waitFor();
    assert.match(await page.locator(".md-dialog").textContent(), /pasted-host/);
    await page.click("#btn-dlg-cancel");

    // QR scan returns a PairingPreview directly without calling parse_pairing_qr.
    await page.click("#btn-empty-scan-qr");
    await page.locator("#btn-dlg-confirm-pair").waitFor();
    assert.match(await page.locator(".md-dialog").textContent(), /scanned-host/);
    await page.keyboard.press("Escape");
    await page.waitForFunction(
      () => window.calls.filter((c) => c.command === "discard_pairing_preview").length === 4,
    );

    const calls = await page.evaluate(() => window.calls);
    assert.deepEqual(
      calls.filter((c) => c.command === "discard_pairing_preview").map((c) => c.args),
      [{ handle: "h3" }, { handle: "h1" }, { handle: "h-paste" }, { handle: "h-scan" }],
    );
    assert.deepEqual(
      calls.filter((c) => c.command === "complete_pairing").map((c) => c.args),
      [{ handle: "h2" }],
    );
    assert.deepEqual(
      calls.filter((c) => c.command === "parse_pairing_qr").map((c) => c.args),
      [{ uri: "passhkey://pair?secret" }],
    );

    // Pairing error event displays an escaped banner without crashing.
    await page.evaluate(() => window.emit("passhkey-pairing-error", "bad <img src=x> link"));
    assert.match(await page.locator(".pairing-banner.error").textContent(), /bad <img src=x> link/);
    assert.equal(await page.locator(".pairing-banner.error img").count(), 0);
  });

  test("certificate details render critical options and extensions", async (t) => {
    const page = await openApp(t, {
      keys: [
        makeKey({
          summary: { certificates: ["cert"] },
          certificateDetails: [{
            fingerprint: "SHA256:cert",
            issuer: "SHA256:ca",
            algorithm: "ssh-ed25519-cert-v01@openssh.com",
            keyId: "alice-cert",
            principals: ["alice"],
            serial: "42",
            validAfter: "0",
            validBefore: "18446744073709551615",
            criticalOptions: [["force-command", "/bin/echo <b>hi</b>"]],
            extensions: [["permit-pty", ""]],
          }],
        }),
      ],
    });
    await page.click('[data-key-menu="k1"]');
    await page.click('[data-certificates="k1"]');
    const card = page.locator(".certificate-card");
    const text = await card.textContent();
    assert.match(text, /Critical options \(1\)/);
    assert.match(text, /force-command=\/bin\/echo <b>hi<\/b>/);
    assert.match(text, /Extensions \(1\)/);
    assert.match(text, /permit-pty/);
    assert.equal(await card.locator("b").count(), 0);
  });

  test("activity log renders key_renamed, host verification, and protection tier", async (t) => {
    const now = Math.floor(Date.now() / 1000);
    const page = await openApp(t, {
      activity: [
        { id: "1", timestamp: now, kind: "sign_approved", title: "SSH login", subtitle: "", messageHash: null, transport: "relay", hostVerified: false, protectionTier: "software_only" },
        { id: "2", timestamp: now, kind: "sign_approved", title: "SSH login", subtitle: "", messageHash: null, transport: "bluetooth_le", hostVerified: true, protectionTier: "hybrid_hardware_plus_sealed_pqc" },
        { id: "3", timestamp: now, kind: "key_renamed", title: "Renamed key", subtitle: "", messageHash: null, transport: null },
      ],
    });
    await page.click("#btn-open-drawer");
    await page.click('[data-nav="activity"]');
    const items = await page.locator(".activity-item .activity-meta").allTextContents();
    assert.match(items[0], /Unverified host/);
    assert.match(items[0], /Software-only/);
    assert.match(items[1], /Verified host/);
    assert.match(items[1], /Hardware \+ CPU/);
    assert.match(items[2], /Key Renamed/);
  });

  test("passhkey-keys-updated refreshes state and stale refreshState responses are ignored", async (t) => {
    const page = await openApp(t);
    await page.evaluate(() => {
      window.deferListKeys = true;
      window.emit("passhkey-keys-updated");
      window.emit("passhkey-keys-updated");
    });
    await page.waitForFunction(() => window.pendingListKeys.length === 2);
    await page.evaluate((fresh) => window.pendingListKeys[1]([fresh]), makeKey({ summary: { label: "fresh-key" } }));
    await page.locator(".md-card-title", { hasText: "fresh-key" }).waitFor();
    await page.evaluate((stale) => window.pendingListKeys[0]([stale]), makeKey({ summary: { label: "stale-key" } }));
    await page.waitForTimeout(50);
    assert.equal(await page.locator(".md-card-title").textContent(), "fresh-key");

    await page.evaluate((updated) => {
      window.deferListKeys = false;
      window.keys = [updated];
      document.dispatchEvent(new Event("visibilitychange"));
    }, makeKey({ summary: { label: "fresh-key", certificates: ["cert-1"] } }));
    await page.locator(".key-meta-row", { hasText: "User certificates: 1" }).waitFor();
  });

  test("startup error renders a non-crashing error screen without loading state", async (t) => {
    const page = await openApp(t, { startupError: "Keystore unseal failed <script>" });
    assert.match(await page.locator("h1").textContent(), /Storage Unavailable/);
    assert.match(await page.locator('[role="alert"]').textContent(), /Keystore unseal failed <script>/);
    assert.equal(await page.locator('[role="alert"] script').count(), 0);
    assert.equal(await page.locator("#btn-open-drawer").count(), 0);
    const commands = await page.evaluate(() => window.calls.map((c) => c.command));
    assert.deepEqual(commands, ["get_startup_error"]);
    assert.equal(await page.evaluate(() => window.__passhkeyHandleBack()), false);
  });
});
