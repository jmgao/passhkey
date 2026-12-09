import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, verify } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";

const config = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
const baseUrl = config.vars.BASE_URL;
const otherBroker = "https://other.example/api";
const hostBroker = "https://wake.example" + config.vars.API_PREFIX;
const script = readFileSync("dist/index.js", "utf8");
const wasmPath = "dist/" + script.match(/"\.\/(.+?\.wasm)"/)[1];

// Exercise the actual Rust serializers and hybrid signatures on every run.
const build = execFileSync("cargo", [
  "build", "--locked", "-p", "passhkey-protocol", "--example", "wake_fixture", "--message-format=json",
], { encoding: "utf8", maxBuffer: 16 << 20 });
const fixtureBin = build.trim().split("\n").map(line => JSON.parse(line))
  .find(msg => msg.target?.name === "wake_fixture" && msg.executable).executable;
const fixture = (...args) => JSON.parse(execFileSync(fixtureBin, args.map(String)));
const now = () => Math.floor(Date.now() / 1000);
const register = (phone, token, time = now(), minEpoch = 0, broker = baseUrl) =>
  fixture(phone, broker, "register", time, token, minEpoch);
const confirm = (phone, challenge, token, broker = baseUrl) =>
  fixture(phone, broker, "confirm", challenge, token);
const wake = (phone, time = now(), epoch = 0, minEpoch = 0, broker = baseUrl) =>
  fixture(phone, broker, "wake", time, epoch, minEpoch);
const advanceEpoch = (phone, minEpoch, broker = baseUrl) =>
  fixture(phone, broker, "advance_epoch", minEpoch);

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const bindings = {
  FCM_PRIVATE_KEY: privateKey.export({ type: "pkcs8", format: "pem" }),
  FCM_CLIENT_EMAIL: "sender@example.invalid",
  FCM_PROJECT_ID: "fake-project",
};

function findSqliteFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...findSqliteFiles(full));
    else if (entry.name.endsWith(".sqlite")) found.push(full);
  }
  return found;
}

function findRegistryDatabase(files) {
  for (const file of files) {
    const db = new DatabaseSync(file);
    try {
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='phones'").get()) {
        return file;
      }
    } finally {
      db.close();
    }
  }
  throw new Error("registry database not found");
}

function dropRegistryObjects(db) {
  const objects = db
    .prepare("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')")
    .all()
    .filter(({ name }) => !name.startsWith("sqlite_") && !name.startsWith("_cf_"))
    .sort((a, b) => (a.type === b.type ? 0 : a.type === "view" ? -1 : 1));
  for (const { name, type } of objects) {
    db.exec(`DROP ${type} "${name.replaceAll('"', '""')}"`);
  }
}

class Harness {
  messages = [];
  failures = [];
  auth = 0;
  status = 200;
  fcmBody = "sensitive upstream body";
  oauthBody = undefined;
  dir = mkdtempSync(join(tmpdir(), "passhkey-test-"));

  constructor(t, { vars = {} } = {}) {
    this.vars = vars;
    t.after(async () => {
      await this.mf?.dispose();
      rmSync(this.dir, { recursive: true, force: true });
      assert.deepEqual(this.failures, []);
    });
    this.start();
  }

  start(clock) {
    this.mf = new Miniflare(convertV4MiniflareOptions({
      cf: false,
      modules: [
        {
          type: "ESModule", path: "dist/index.js",
          contents: clock === undefined ? script : `Date.now = () => ${clock * 1000};\n${script}`,
        },
        { type: "CompiledWasm", path: wasmPath },
      ],
      compatibilityDate: config.compatibility_date,
      resourcePersistencePath: this.dir,
      durableObjects: { REGISTRY: {
        className: config.durable_objects.bindings.find(b => b.name === "REGISTRY").class_name,
        useSQLite: config.exports.WakeRegistry.storage === "sqlite",
      } },
      ratelimits: Object.fromEntries(config.ratelimits.map(r => [r.name, r])),
      bindings: { ...config.vars, ...this.vars, ...bindings },
      // No outbound traffic goes to the network, including OAuth.
      outboundService: async req => {
        try {
          assert.equal(req.method, "POST");
          if (req.url === "https://oauth2.googleapis.com/token") {
            const form = new URLSearchParams(await req.text());
            assert.equal(form.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
            const [head, payload, sig] = form.get("assertion").split(".");
            assert.ok(verify("RSA-SHA256", Buffer.from(head + "." + payload), publicKey, Buffer.from(sig, "base64url")));
            const claims = JSON.parse(Buffer.from(payload, "base64url"));
            assert.equal(claims.iss, bindings.FCM_CLIENT_EMAIL);
            assert.equal(claims.aud, req.url);
            assert.equal(claims.scope, "https://www.googleapis.com/auth/firebase.messaging");
            assert.equal(claims.exp - claims.iat, 3600);
            const id = ++this.auth;
            if (this.onAuth) await this.onAuth(id);
            if (this.oauthBody !== undefined) {
              return new Response(this.oauthBody, { status: 200, headers: { "content-type": "application/json" } });
            }
            return Response.json({ access_token: `stub-${id}`, expires_in: 3600 });
          }
          assert.equal(req.url, "https://fcm.googleapis.com/v1/projects/fake-project/messages:send");
          assert.equal(req.headers.get("authorization"), `Bearer stub-${this.auth}`);
          const { message } = await req.json();
          this.messages.push(message);
          const status = this.onSend ? await this.onSend(message) : this.status;
          return new Response(this.fcmBody, { status });
        } catch (e) {
          this.failures.push(e);
          return new Response(null, { status: 500 });
        }
      },
    }));
  }

  async restart(clock) {
    await this.mf.dispose();
    this.start(clock);
  }

  async request(path, data, headers = {}, { scheme = "https" } = {}) {
    // Intentionally dispatch to a different Host than BASE_URL to confirm
    // audience binding never derives from the incoming Host header.
    const res = await this.mf.dispatchFetch(`${scheme}://wake.example` + config.vars.API_PREFIX + path, data === undefined ? { headers } : {
      method: "POST", headers: { "content-type": "application/json", ...headers },
      body: typeof data === "string" ? data : JSON.stringify(data),
    });
    assert.equal(await res.text(), "");
    assert.equal(res.headers.get("cache-control"), "no-store");
    return res.status;
  }

  async challenge(reg, headers = {}) {
    assert.equal(await this.request("/register", reg.registration, headers), 202);
    const { token, data, android } = this.messages.at(-1);
    assert.equal(token, reg.registration.token);
    assert.equal(android.priority, "NORMAL");
    assert.ok(parseInt(android.ttl) <= 120);
    assert.match(data.passhkey_challenge, /^[0-9a-f]{64}$/);
    return data.passhkey_challenge;
  }

  async enroll(phone, token, time = now(), headers = {}, minEpoch = 0) {
    const reg = register(phone, token, time, minEpoch);
    const proof = confirm(phone, await this.challenge(reg, headers), token);
    assert.equal(await this.request(reg.path, undefined, headers), 404);
    assert.equal(await this.request("/confirm", proof, headers), 204);
    assert.equal(await this.request(reg.path, undefined, headers), 204);
    return reg;
  }
}

test("wake endpoints are only reachable below the configured mount point", async t => {
  const h = new Harness(t);
  const prefix = config.vars.API_PREFIX;
  const status = async path => (await h.mf.dispatchFetch("https://wake.example" + path)).status;
  assert.equal(await status(prefix + "/register"), 405);
  for (const outside of ["", prefix + "x", prefix + "/", prefix + prefix]) {
    if (outside !== prefix) assert.equal(await status(outside + "/register"), 404);
  }
  assert.equal(await h.request("/register?foo=bar", register(1, "q").registration), 404);
  assert.equal(await h.request("/wake?foo=bar", wake(1).requests[0]), 404);
  assert.equal(await h.request("/ready/" + "0".repeat(64) + "/" + "0".repeat(64) + "?x=1"), 404);
  assert.equal(await h.request("/ready/" + "0".repeat(64) + "/" + "0".repeat(64), undefined, {}, { scheme: "http" }), 403);
  assert.equal(await h.request("/register", register(1, "q").registration, { origin: "https://evil.example" }), 403);
  assert.equal(await h.request("/register", register(1, "q").registration, { "sec-fetch-site": "cross-site" }), 403);
});

test("Rust registration, grant and wake; FCM data only tells the phone to reconnect", async t => {
  const h = new Harness(t);
  const reg = await h.enroll(1, "token");
  assert.equal(await h.request("/register", reg.registration), 204);
  const { requests, revoke } = wake(1);
  for (const req of requests.slice(0, 2)) {
    assert.equal(await h.request("/wake", req), 202);
    const message = h.messages.at(-1);
    const ttl = parseInt(message.android.ttl);
    assert.ok(ttl > 0 && ttl <= 30);
    assert.deepEqual(message, {
      token: "token", data: { passhkey_wake: "reconnect" },
      android: { priority: req.interactive ? "HIGH" : "NORMAL", ttl: ttl + "s" },
    });
  }
  assert.equal(h.auth, 1);
  assert.equal(h.messages.length, 3);
  assert.equal(await h.request("/revoke", revoke), 204);
  await h.restart();
  assert.equal(await h.request("/wake", requests[2]), 403);
  assert.equal(await h.request("/wake", wake(1).requests[0]), 202);
});

test("broker audience binding uses canonical BASE_URL and ignores Host", async t => {
  const canonical = new URL(baseUrl);
  const unnormalized = `https://${canonical.hostname.toUpperCase()}:443${canonical.pathname}/`;
  const h = new Harness(t, { vars: { BASE_URL: unnormalized } });
  const at = now();

  for (const wrong of [otherBroker, hostBroker]) {
    assert.equal(await h.request("/register", register(1, "tok", at, 0, wrong).registration), 403);
  }
  const reg = register(1, "tok", at);
  const challenge = await h.challenge(reg);
  for (const wrong of [otherBroker, hostBroker]) {
    assert.equal(await h.request("/confirm", confirm(1, challenge, "tok", wrong)), 403);
  }
  // Wrong token_hash is rejected without consuming the pending challenge.
  assert.equal(await h.request("/confirm", confirm(1, challenge, "other-token")), 403);
  assert.equal(await h.request("/confirm", confirm(1, challenge, "tok")), 204);

  for (const wrong of [otherBroker, hostBroker]) {
    const w = wake(1, at, 0, 0, wrong);
    assert.equal(await h.request("/wake", w.requests[0]), 403);
    assert.equal(await h.request("/revoke", w.revoke), 403);
    assert.equal(await h.request("/revoke", advanceEpoch(1, 1, wrong)), 403);
  }

  // WakeRegistry itself enforces broker binding and checks replays before
  // verifying signatures (without inserting unverified nonces into replays).
  const ns = await h.mf.getDurableObjectNamespace("REGISTRY");
  const stub = ns.get(ns.idFromName("registry"));
  const directPost = body => stub.fetch("https://registry.internal/wake", {
    method: "POST",
    body: JSON.stringify(body),
  });
  assert.equal((await directPost(wake(1, at, 0, 0, otherBroker).requests[0])).status, 403);
  const valid = wake(1, at).requests[0];
  const badSig = { ...valid, signature: corrupt(valid.signature, -1) };
  assert.equal((await directPost(badSig)).status, 403);
  assert.equal(await h.request("/wake", valid), 202);
  assert.equal((await directPost(badSig)).status, 409);
});

test("only the latest challenge can rotate a token; competing claims never revive", async t => {
  const h = new Harness(t);
  const at = now();
  const first = await h.enroll(1, "original", at - 1);
  const other = register(2, "next", at);
  const competitor = confirm(2, await h.challenge(other), "next");
  const stale = confirm(1, await h.challenge(register(1, "old", at)), "old");
  const next = register(1, "next", at + 1);
  const challenge = await h.challenge(next);
  assert.equal(await h.request("/register", register(1, "older", at).registration), 409);
  assert.equal(await h.request("/confirm", stale), 403);
  assert.equal(await h.request("/confirm", confirm(2, challenge, "next")), 403);
  assert.equal(await h.request(first.path), 204);
  const proof = confirm(1, challenge, "next");
  assert.equal(await h.request("/confirm", proof), 204);
  assert.equal(await h.request("/confirm", proof), 403);
  assert.equal(await h.request(first.path), 404);
  assert.equal(await h.request(next.path), 204);
  assert.equal(await h.request("/register", other.registration), 403);
  assert.equal(await h.request("/wake", wake(1).requests[0]), 202);
  assert.equal(h.messages.at(-1).token, "next");
  await h.enroll(1, "final", at + 2);
  assert.equal(await h.request("/confirm", competitor), 403);
  assert.equal(await h.request(other.path), 404);
});

test("same-second registration replays cannot supersede pending or confirmed bindings", async t => {
  const h = new Harness(t);
  const at = now();
  const first = await h.enroll(1, "confirmed-token", at - 1);
  // Same-second distinct token cannot supersede a confirmed binding; same token returns 204.
  assert.equal(await h.request("/register", register(1, "same-sec-confirmed", at - 1).registration), 409);
  assert.equal(await h.request("/register", first.registration), 204);

  // Same-second retry for the same pending token succeeds; distinct token at the same second is 409.
  const pending = register(1, "pending-token", at);
  await h.challenge(pending);
  assert.equal(await h.request("/register", register(1, "same-sec-pending", at).registration), 409);
  assert.equal(await h.request("/register", pending.registration), 202);
});

test("an FCM 401 refreshes OAuth and retries the same wake without reopening the nonce", async t => {
  const h = new Harness(t);
  await h.enroll(1, "token");
  const [req] = wake(1).requests;
  h.onSend = () => h.auth === 1 ? 401 : 200;
  assert.equal(await h.request("/wake", req), 202);
  assert.equal(h.auth, 2);
  assert.equal(h.messages.length, 3);
  const [, first, retry] = h.messages;
  assert.equal(retry.token, first.token);
  assert.deepEqual(retry.data, first.data);
  assert.equal(retry.android.priority, first.android.priority);
  assert.ok(parseInt(retry.android.ttl) <= parseInt(first.android.ttl));
  assert.equal(await h.request("/wake", req), 409);
});

test("concurrent OAuth refreshes coalesce and oversized OAuth responses fail closed", async t => {
  const h = new Harness(t);
  const at = now();
  await h.enroll(1, "token-1", at);
  await h.restart(at);
  const authBefore = h.auth;
  h.onAuth = () => new Promise(resolve => setTimeout(resolve, 150));
  const { requests } = wake(1, at);
  const statuses = await Promise.all(requests.slice(0, 3).map(req => h.request("/wake", req)));
  assert.deepEqual(statuses, [202, 202, 202]);
  assert.equal(h.auth - authBefore, 1);

  h.onAuth = undefined;
  h.oauthBody = JSON.stringify({ access_token: "huge", expires_in: 3600 }) + " ".repeat(17 * 1024);
  await h.restart(at);
  assert.equal(await h.request("/wake", requests[3]), 502);
});

test("atomic replay and wake quotas survive failure and restart without starving rotation", async t => {
  const h = new Harness(t);
  const at = now();
  await h.enroll(1, "a", at - 1);
  const { requests } = wake(1, at);
  const statuses = await Promise.all([0, 1, 2].map(() => h.request("/wake", requests[0])));
  assert.deepEqual(statuses.sort(), [202, 409, 409]);
  h.status = 401;
  assert.equal(await h.request("/wake", requests[1]), 502);
  assert.equal(h.auth, 2);
  assert.equal(h.messages.length, 4);
  h.status = 200;
  await h.enroll(1, "b", at);
  assert.equal(h.auth, 3);
  await h.restart();
  assert.equal(await h.request("/wake", requests[1]), 409);
  // Challenge pushes have a separate budget, so all 4 remaining wake slots (of 6) succeed.
  for (const req of requests.slice(2, 6)) {
    assert.equal(await h.request("/wake", req), 202);
  }
  assert.equal(await h.request("/wake", requests[6]), 429);
  assert.equal(h.messages.length, 9);
  // Exhausting the 6/min wake quota must not starve FCM token rotation.
  await h.enroll(1, "c", at + 1);
  assert.equal(h.messages.length, 10);
  await h.restart(now() + 65);
  assert.equal(await h.request("/wake", requests[6]), 403);
  assert.equal(await h.request("/wake", wake(1, now() + 65).requests[0]), 202);
});

test("failed sends preserve the delivered proof and do not reserve a newer timestamp", async t => {
  const h = new Harness(t);
  const at = now();
  const valid = confirm(1, await h.challenge(register(1, "delivered", at - 1)), "delivered");
  h.status = 500;
  assert.equal(await h.request("/register", register(1, "failed", at).registration), 502);
  const failed = confirm(1, h.messages.at(-1).data.passhkey_challenge, "failed");
  assert.equal(await h.request("/confirm", failed), 403);
  assert.equal(await h.request("/confirm", valid), 204);
  h.status = 200;
  await h.enroll(1, "replacement", at);
});

test("a delayed FCM acceptance cannot supersede a later challenge", async t => {
  const h = new Harness(t);
  const at = now();
  const latest = register(1, "latest", at + 1);
  h.onSend = async message => {
    if (message.token === "delayed") await h.challenge(latest);
    return 200;
  };
  assert.equal(await h.request("/register", register(1, "delayed", at).registration), 202);
  const [old, current] = h.messages.map(message =>
    confirm(1, message.data.passhkey_challenge, message.token),
  );
  assert.equal(await h.request("/confirm", old), 403);
  assert.equal(await h.request("/confirm", current), 204);
});

test("a phone may confirm before FCM returns without reviving the proof", async t => {
  const h = new Harness(t);
  let early;
  h.onSend = async message => {
    early = confirm(1, message.data.passhkey_challenge, "fast");
    assert.equal(await h.request("/confirm", early), 204);
    return 200;
  };
  const reg = register(1, "fast");
  await h.challenge(reg);
  assert.equal(await h.request(reg.path), 204);
  assert.equal(await h.request("/confirm", early), 403);
});

test("failed challenges share the per-token quota across phone identities", async t => {
  const h = new Harness(t);
  h.status = 500;
  for (let id = 1; id <= 7; id++) {
    const reg = register(id, "shared");
    const ip = { "cf-connecting-ip": `198.51.100.${id}` };
    assert.equal(await h.request("/register", reg.registration, ip), id <= 6 ? 502 : 429);
  }
  assert.equal(h.messages.length, 6);
});

test("register ingress and global challenge quota cannot starve wake pushes", async t => {
  const h = new Harness(t);
  const start = now();
  await h.enroll(1, "victim", start);
  await h.restart(start + 65);
  const at = start + 65;

  // Per-IP REGISTER_INGRESS caps /register at 10/min; IPv6 /128 rotation in the same /64 shares it.
  for (let i = 0; i < 10; i++) {
    const { registration } = register(10 + i, "spam-0-" + i, at);
    assert.equal(
      await h.request("/register", registration, { "cf-connecting-ip": `2001:db8:abcd:1::${i + 1}` }),
      202,
    );
  }
  assert.equal(
    await h.request("/register", register(20, "spam-over", at).registration, {
      "cf-connecting-ip": "2001:db8:abcd:1::ffff",
    }),
    429,
  );

  // Five additional /64s are needed to consume the remaining 50 global slots (60/min total).
  for (let net = 2; net <= 6; net++) {
    for (let i = 0; i < 10; i++) {
      const id = 10 + (net - 1) * 10 + i + 1;
      const { registration } = register(id, `spam-${net}-${i}`, at);
      assert.equal(
        await h.request("/register", registration, { "cf-connecting-ip": `2001:db8:abcd:${net}::${i + 1}` }),
        202,
      );
    }
  }
  await h.restart(at);
  assert.equal(
    await h.request("/register", register(90, "spam-global", at).registration, {
      "cf-connecting-ip": "203.0.113.9",
    }),
    429,
  );
  // Exhausting /register challenges never starves authenticated /wake pushes.
  assert.equal(await h.request("/wake", wake(1, at).requests[0]), 202);
  assert.equal(h.messages.length, 62);
});

test("the registry-wide wake limit holds across ingress limiter resets", async t => {
  const h = new Harness(t);
  let clock = now();
  await h.restart(clock);
  for (let id = 1; id <= 21; id++) {
    await h.enroll(id, "token-" + id, clock, { "cf-connecting-ip": `198.51.100.${id}` });
  }
  clock += 65;
  await h.restart(clock);
  const before = h.messages.length;
  for (let id = 1; id <= 20; id++) {
    const { requests } = wake(id, clock);
    for (let n = 0; n < 6; n++) {
      assert.equal(
        await h.request("/wake", requests[n], { "cf-connecting-ip": `198.51.100.${id}` }),
        202,
      );
    }
  }
  await h.restart(clock);
  assert.equal(await h.request("/wake", wake(21, clock).requests[0]), 429);
  assert.equal(h.messages.length - before, 120);
});

test("expired challenges and stale registrations are denied", async t => {
  const h = new Harness(t);
  const reg = register(1, "phone");
  const proof = confirm(1, await h.challenge(reg), "phone");
  await h.restart(now() + 121);
  assert.equal(await h.request("/confirm", proof), 403);
  assert.equal(await h.request("/register", reg.registration), 403);
  assert.equal(await h.request(reg.path), 404);
});

function corrupt(signature, index) {
  const bytes = Buffer.from(signature, "base64url");
  bytes[index < 0 ? bytes.length + index : index] ^= 1;
  return bytes.toString("base64url");
}

test("reject malformed bodies and tampering with signatures, identities, priority, nonce or expiry", async t => {
  const h = new Harness(t);
  assert.equal(await h.request("/register", "x".repeat(65537)), 413);
  assert.equal(await h.request("/register", "private data"), 400);
  assert.equal(await h.request("/ready/invalid"), 404);
  assert.equal(await h.request("/wake"), 405);
  const { registration } = register(1, "a");
  const otherPhone = register(2, "b").registration.phone;
  assert.equal(await h.request("/register", { ...registration, token: "b" }), 403);
  assert.equal(await h.request("/register", { ...registration, extra: "x" }), 400);
  await h.enroll(1, "a");
  const { requests, revoke } = wake(1);
  const [req] = requests;
  for (const index of [40, -1]) {
    assert.equal(await h.request("/wake", { ...req, signature: corrupt(req.signature, index) }), 403);
    const grant = { ...req.grant, signature: corrupt(req.grant.signature, index) };
    assert.equal(await h.request("/wake", { ...req, grant }), 403);
  }
  const nonce = [...req.nonce];
  nonce[0] ^= 1;
  assert.equal(await h.request("/wake", { ...req, nonce }), 403);
  assert.equal(await h.request("/wake", { ...req, expires: req.expires + 1 }), 403);
  assert.equal(await h.request("/wake", { ...req, interactive: false }), 403);
  assert.equal(await h.request("/wake", { ...req, hint: "legacy hint" }), 400);
  assert.equal(await h.request("/wake", { ...req, desktop: registration.phone }), 403);
  assert.equal(await h.request("/wake", { ...req, phone: otherPhone }), 403);
  assert.equal(await h.request("/revoke", { ...revoke, expires: revoke.expires + 1 }), 403);
  assert.equal(h.messages.length, 1);
  assert.equal(await h.request("/wake", req), 202);
});

test("revoke enforces expiry bound, free idempotency, rate limit, 507 cap, and min_epoch compaction", async t => {
  const h = new Harness(t);
  let clock = now();
  await h.restart(clock);
  await h.enroll(1, "phone-1", clock);

  // Unknown phone: expired min_epoch=0 revocation is a no-op; min_epoch>0 or standalone advance is 403.
  assert.equal(await h.request("/revoke", wake(99, clock - 365 * 86400 - 10).revoke), 204);
  assert.equal(await h.request("/revoke", wake(99, clock - 365 * 86400 - 10, 0, 1).revoke), 403);
  assert.equal(await h.request("/revoke", advanceEpoch(99, 1)), 403);

  // Matches Grant's max accepted expiry (now + 365d + 60s clock skew).
  assert.equal(await h.request("/revoke", wake(1, clock + 61, 2).revoke), 400);
  const firstRevoke = wake(1, clock + 60, 2).revoke;
  assert.equal(await h.request("/revoke", firstRevoke), 204);

  // Already-expired revocations and replays of existing revocations are free no-ops.
  const expired = wake(1, clock - 365 * 86400 - 10, 2).revoke;
  assert.equal(await h.request("/revoke", expired), 204);
  for (let i = 0; i < 20; i++) {
    assert.equal(await h.request("/revoke", firstRevoke), 204);
  }

  // Fill 128 active epoch-2 revocations across sliding-minute batches (16/min per phone).
  for (let batch = 0; batch < 8; batch++) {
    const ip = { "cf-connecting-ip": `198.51.100.${batch + 1}` };
    const count = batch === 0 ? 15 : 16;
    for (let i = 0; i < count; i++) {
      assert.equal(await h.request("/revoke", wake(1, clock, 2).revoke, ip), 204);
    }
    if (batch === 0) {
      assert.equal(await h.request("/revoke", wake(1, clock, 2).revoke, ip), 429);
      // Idempotent replay still succeeds while the 16/min write limit is exhausted.
      assert.equal(await h.request("/revoke", firstRevoke, ip), 204);
    }
    clock += 65;
    await h.restart(clock);
  }

  const ip = { "cf-connecting-ip": "198.51.100.99" };
  // At 128 active epoch-2 rows, a new epoch-2 grant carrying min_epoch=1 returns 507
  // (distinct from 429) while still committing the min_epoch=1 advance.
  const overflow = wake(1, clock, 2, 1).revoke;
  assert.equal(await h.request("/revoke", overflow, ip), 507);
  assert.equal(await h.request("/wake", wake(1, clock, 0).requests[0], ip), 403);
  assert.equal(await h.request("/wake", wake(1, clock, 1).requests[0], ip), 202);
  // Existing (phone, grant_id) remains a free idempotent 204 at cap.
  assert.equal(await h.request("/revoke", firstRevoke, ip), 204);

  // Advancing min_epoch past 2 prunes all 128 rows and restores revocation capacity.
  assert.equal(await h.request("/revoke", advanceEpoch(1, 3), ip), 204);
  assert.equal(await h.request("/wake", wake(1, clock, 2).requests[0], ip), 403);
  assert.equal(await h.request("/wake", wake(1, clock, 3).requests[0], ip), 202);
  assert.equal(await h.request("/revoke", overflow, ip), 204);
  assert.equal(await h.request("/revoke", wake(1, clock, 3, 3).revoke, ip), 204);
});

test("min_epoch is monotonic across registration, expired revoke, and clock rollback", async t => {
  const h = new Harness(t);
  const start = now();
  await h.restart(start);

  // Initial enrollment with min_epoch=5 restores the floor (e.g. after a DB reset).
  await h.enroll(1, "tok", start, {}, 5);
  assert.equal(await h.request("/wake", wake(1, start, 4).requests[0]), 403);
  assert.equal(await h.request("/wake", wake(1, start, 5).requests[0]), 202);

  // Re-registering the same token never lowers min_epoch, and does advance it.
  assert.equal(await h.request("/register", register(1, "tok", start + 1, 2).registration), 204);
  assert.equal(await h.request("/wake", wake(1, start, 4).requests[0]), 403);
  assert.equal(await h.request("/register", register(1, "tok", start + 2, 7).registration), 204);
  assert.equal(await h.request("/wake", wake(1, start, 6).requests[0]), 403);
  assert.equal(await h.request("/wake", wake(1, start, 7).requests[0]), 202);

  // An expired revocation still advances min_epoch.
  const expiredAdvance = wake(1, start - 365 * 86400 - 10, 0, 9).revoke;
  assert.equal(await h.request("/revoke", expiredAdvance), 204);
  assert.equal(await h.request("/wake", wake(1, start, 8).requests[0]), 403);
  assert.equal(await h.request("/wake", wake(1, start, 9).requests[0]), 202);

  // Epochs beyond JS MAX_SAFE_INTEGER are rejected with 400.
  assert.equal(await h.request("/revoke", advanceEpoch(1, "9007199254740992")), 400);

  // An expired revocation advances the persisted monotonic clock floor.
  await h.restart(start + 500);
  assert.equal(await h.request("/revoke", wake(1, start + 500 - 365 * 86400 - 10, 0, 0).revoke), 204);
  await h.restart(start + 100);
  assert.equal(await h.request("/wake", wake(1, start + 100, 9).requests[0]), 403);
});

test("stateless edge rejects invalid PQ signatures and wrong broker before contacting WakeRegistry DO", async t => {
  const mf = new Miniflare(convertV4MiniflareOptions({
    cf: false,
    modules: [
      { type: "ESModule", path: "dist/index.js", contents: script },
      { type: "CompiledWasm", path: wasmPath },
    ],
    compatibilityDate: config.compatibility_date,
    bindings: { ...config.vars },
    ratelimits: Object.fromEntries(config.ratelimits.map(r => [r.name, r])),
    // Deliberately omit REGISTRY DO binding: reaching DO dispatch returns 500.
    outboundService: () => { assert.fail("unexpected outbound fetch"); },
  }));
  t.after(() => mf.dispose());
  const post = async (path, body) => {
    const res = await mf.dispatchFetch("https://wake.example" + config.vars.API_PREFIX + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    assert.equal(await res.text(), "");
    return res.status;
  };

  const { registration } = register(1, "tok");
  const otherPhone = register(2, "tok").registration.phone;
  assert.equal(await post("/register", { ...registration, token: "tampered" }), 403);
  assert.equal(await post("/register", { ...registration, token: "" }), 400);
  assert.equal(await post("/register", register(1, "tok", now(), 0, otherBroker).registration), 403);

  const confirmation = confirm(1, "a".repeat(64), "tok");
  assert.equal(await post("/confirm", { ...confirmation, challenge: "b".repeat(64) }), 403);
  assert.equal(await post("/confirm", confirm(1, "a".repeat(64), "tok", otherBroker)), 403);

  const { requests, revoke } = wake(1);
  const [req] = requests;
  assert.equal(await post("/revoke", { ...revoke, expires: revoke.expires + 1 }), 403);
  assert.equal(await post("/revoke", wake(1, now(), 0, 0, otherBroker).revoke), 403);
  assert.equal(await post("/wake", { ...req, signature: corrupt(req.signature, -1) }), 403);
  assert.equal(await post("/wake", { ...req, grant: { ...req.grant, signature: corrupt(req.grant.signature, -1) } }), 403);
  assert.equal(await post("/wake", { ...req, phone: otherPhone }), 403);
  const { phone: _omit, ...withoutPhone } = req;
  assert.equal(await post("/wake", withoutPhone), 400);
  assert.equal(await post("/wake", { ...req, desktop: registration.phone }), 403);
  assert.equal(await post("/wake", { ...req, interactive: false }), 403);
  assert.equal(await post("/wake", wake(1, now(), 0, 0, otherBroker).requests[0]), 403);
  assert.equal(await post("/wake", wake(1, now() + 120).requests[0]), 403);

  // A valid self-contained signature passes edge verification and attempts DO lookup (500 without binding).
  assert.equal(await post("/register", registration), 500);
  assert.equal(await post("/wake", req), 500);
});

test("FCM 404 UNREGISTERED clears dead token and prunes expired tombstones", async t => {
  const h = new Harness(t);
  const at = now();
  await h.restart(at);
  const initial = await h.enroll(1, "dead-token", at);
  const { requests, revoke } = wake(1, at);

  // A generic 404 without UNREGISTERED leaves the registration intact.
  h.status = 404;
  h.fcmBody = JSON.stringify({ error: { code: 404, status: "NOT_FOUND", details: [] } });
  assert.equal(await h.request("/wake", requests[0]), 502);
  assert.equal(await h.request(initial.path), 204);

  // Permanent 404 UNREGISTERED clears the dead token while preserving key and signed_at.
  const unregisteredBody = JSON.stringify({
    error: {
      code: 404,
      status: "NOT_FOUND",
      details: [{ "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", errorCode: "UNREGISTERED" }],
    },
  });
  h.fcmBody = unregisteredBody;
  assert.equal(await h.request("/wake", requests[1]), 502);
  const sentBefore = h.messages.length;
  assert.equal(await h.request(initial.path), 404);

  // Subsequent wakes are rejected before contacting FCM.
  h.status = 200;
  h.fcmBody = "ok";
  assert.equal(await h.request("/wake", requests[2]), 403);
  assert.equal(h.messages.length, sentBefore);

  // signed_at monotonicity still blocks replays at <= initial timestamp, and /revoke still works.
  assert.equal(await h.request("/register", register(1, "replayed", at).registration), 409);
  assert.equal(await h.request("/revoke", revoke), 204);

  // Re-registering with a strictly newer timestamp restores wake delivery.
  const renewed = await h.enroll(1, "fresh-token", at + 1);
  assert.equal(await h.request(renewed.path), 204);
  assert.equal(await h.request("/wake", wake(1, at).requests[0]), 202);
  assert.equal(h.messages.at(-1).token, "fresh-token");

  // Unregister again and verify the tombstone is pruned after 365d + 60s with no active revocations.
  h.status = 404;
  h.fcmBody = unregisteredBody;
  assert.equal(await h.request("/wake", wake(1, at).requests[0]), 502);
  h.status = 200;
  h.fcmBody = "ok";
  const later = at + 365 * 86400 + 120;
  await h.restart(later);
  await h.enroll(2, "other-phone", later);
  assert.equal(await h.request("/revoke", wake(1, later).revoke), 403);
});

test("WakeRegistry records schema_version and fails closed on mismatch or unversioned DB", async t => {
  const h = new Harness(t);
  const reg = await h.enroll(1, "schema-tok");
  await h.mf.dispose();

  const files = findSqliteFiles(h.dir);
  const dbFile = findRegistryDatabase(files);
  const db = new DatabaseSync(dbFile);
  assert.equal(db.prepare("SELECT value FROM meta WHERE key='schema_version'").get()?.value, 1);
  db.exec("UPDATE meta SET value = 99 WHERE key = 'schema_version'");
  db.close();

  h.start();
  assert.equal(await h.request(reg.path), 500);
  await h.mf.dispose();

  const db2 = new DatabaseSync(dbFile);
  db2.exec("DROP TABLE meta");
  db2.close();

  h.start();
  assert.equal(await h.request(reg.path), 500);
});

test("WakeRegistry rejects incomplete and unexpected schemas", async t => {
  async function statusAfter(mutate) {
    const h = new Harness(t);
    const reg = await h.enroll(1, "schema-tok");
    await h.mf.dispose();
    const dbFile = findRegistryDatabase(findSqliteFiles(h.dir));
    const db = new DatabaseSync(dbFile);
    mutate(db);
    db.close();
    h.start();
    const status = await h.request(reg.path);
    await h.mf.dispose();
    return status;
  }

  assert.equal(
    await statusAfter((db) => db.exec("DROP TABLE phones")),
    500,
    "missing required table must fail closed",
  );
  assert.equal(
    await statusAfter((db) => db.exec("DROP VIEW claims")),
    500,
    "missing claims view must fail closed",
  );
  assert.equal(
    await statusAfter((db) => db.exec("CREATE TABLE unexpected (value TEXT)")),
    500,
    "unexpected object must fail closed",
  );
  assert.equal(
    await statusAfter((db) => {
      dropRegistryObjects(db);
      db.exec("CREATE TABLE unrelated (value TEXT)");
    }),
    500,
    "unrelated storage without metadata must fail closed",
  );
});
