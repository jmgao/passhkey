import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { connect as tlsConnect } from "node:tls";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import WebSocket from "ws";

const config = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
const script = readFileSync("dist/index.js", "utf8");
const wasmPath = "dist/" + script.match(/"\.\/(.+?\.wasm)"/)[1];
const relayClass = config.durable_objects.bindings.find(b => b.name === "RELAY").class_name;
const sha256 = bytes => createHash("sha256").update(bytes).digest();
const stream = n => Buffer.alloc(16, n).toString("hex");
const maxMessage = 65_792;
const frame = (id, marker, length = 17) => {
  const data = Buffer.alloc(length, marker);
  Buffer.from(id, "hex").copy(data);
  return data;
};

function room() {
  const desktop = randomBytes(32);
  const phone = sha256(desktop);
  return {
    name: sha256(phone).toString("hex"),
    desktop: { role: "desktop", bearer: desktop.toString("hex") },
    phone: id => ({ role: "phone", bearer: phone.toString("hex"), id }),
  };
}

function findSqliteFiles(dir) {
  if (!existsSync(dir)) return [];
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...findSqliteFiles(full));
    else if (entry.name.endsWith(".sqlite")) found.push(full);
  }
  return found;
}

function relayTables(file) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    return db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('meta', 'closed_usage') ORDER BY name")
      .all()
      .map(row => row.name);
  } finally {
    db.close();
  }
}

function dropRelayObjects(db) {
  const objects = db
    .prepare("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')")
    .all()
    .filter(({ name }) => !name.startsWith("sqlite_") && !name.startsWith("_cf_"))
    .sort((a, b) => (a.type === b.type ? 0 : a.type === "view" ? -1 : 1));
  for (const { name, type } of objects) {
    db.exec(`DROP ${type} "${name.replaceAll('"', '""')}"`);
  }
}

const signal = () => ({ signal: AbortSignal.timeout(5000) });

class Peer {
  frames = [];

  constructor(ws) {
    this.ws = ws;
    ws.on("message", (data, binary) => this.frames.push({ data, binary }));
    ws.on("close", code => { this.closeCode = code; });
  }

  send(data) {
    this.ws.send(data);
  }

  async expect(expected) {
    if (this.frames.length === 0) {
      await once(this.ws, "message", signal()).catch(cause => {
        throw new Error("expected a relay frame", { cause });
      });
    }
    const actual = this.frames.shift();
    assert.equal(actual.binary, true);
    assert.ok(actual.data.equals(expected), "unexpected relay frame");
  }

  async closed(code) {
    const actual = this.closeCode ?? (await once(this.ws, "close", signal()).catch(cause => {
      throw new Error("expected WebSocket close", { cause });
    }))[0];
    assert.equal(actual, code);
  }

  async ping() {
    const pong = once(this.ws, "pong", signal());
    this.ws.ping("health");
    assert.equal((await pong)[0].toString(), "health");
  }
}

async function harness(t, {
  ingress = config.ratelimits.find(r => r.name === "INGRESS").simple.limit,
  clock,
  prefix = config.vars.API_PREFIX,
  persistDir,
} = {}) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    name: config.name,
    https: true,
    bindings: { API_PREFIX: prefix, BASE_URL: config.vars.BASE_URL },
    compatibilityDate: config.compatibility_date,
    ...(persistDir !== undefined && { resourcePersistencePath: persistDir }),
    modules: [
      {
        type: "ESModule", path: "dist/index.js",
        contents: clock === undefined ? script : `Date.now = () => ${clock};\n${script}`,
      },
      { type: "CompiledWasm", path: wasmPath },
    ],
    durableObjects: Object.fromEntries(config.durable_objects.bindings.map(({ name, class_name }) => [
      name, { className: class_name, useSQLite: config.exports[class_name].storage === "sqlite" },
    ])),
    ratelimits: Object.fromEntries(config.ratelimits.map(r => [
      r.name,
      r.name === "INGRESS" ? { ...r, simple: { limit: ingress, period: 60 } } : r,
    ])),
    outboundService: () => { throw new Error("unexpected outbound fetch"); },
  }));
  const sockets = new Set();
  let disposed = false;
  const dispose = async () => {
    if (disposed) return;
    disposed = true;
    for (const ws of sockets) ws.terminate();
    await mf.dispose();
  };
  t.after(dispose);
  const origin = await mf.ready;
  return {
    mf,
    origin,
    dispose,
    async dial({ role, bearer, id, path = prefix + "/relay", authorization, extraHeaders = {} }, expected = 101) {
      const url = new URL(path, origin);
      url.protocol = "wss:";
      const headers = {
        ...(role !== undefined && { "X-Passhkey-Role": role }),
        ...(id !== undefined && { "X-Passhkey-Stream": id }),
        ...(bearer !== undefined && { Authorization: `Bearer ${bearer}` }),
        ...(authorization !== undefined && { Authorization: authorization }),
        ...extraHeaders,
      };
      // Check the peer's Close code without depending on how fast the local
      // proxy tears down TCP after both Close frames have been exchanged.
      // Miniflare's local `https: true` uses a self-signed certificate.
      const ws = new WebSocket(url, {
        headers,
        rejectUnauthorized: false,
        handshakeTimeout: 5000,
        closeTimeout: 1000,
      });
      sockets.add(ws);
      ws.once("close", () => sockets.delete(ws));
      const peer = new Peer(ws);
      const result = await new Promise((resolve, reject) => {
        ws.once("open", () => resolve(101));
        // Don't expose the ws Request or headers in errors, even with throwaway bearers.
        ws.on("error", () => reject(new Error("WebSocket handshake or connection error")));
        ws.once("unexpected-response", (_, res) => {
          res.resume();
          resolve(res.statusCode);
          ws.terminate();
        });
      });
      assert.equal(result, expected);
      return result === 101 ? peer : undefined;
    },
    hibernate(name) {
      return mf.unsafeEvictDurableObject(config.name, relayClass, { name, webSockets: "hibernate" });
    },
  };
}

test("root and nested deployments only upgrade at their own mount point", async t => {
  for (const prefix of ["", "/custom/v2"]) {
    const h = await harness(t, { prefix });
    const r = room();
    await h.dial(r.desktop);
    await h.dial({ ...r.desktop, path: (prefix ? "" : "/custom/v2") + "/relay" }, 404);
    await h.dial({ ...r.desktop, path: prefix + "x/relay" }, 404);
  }
});

test("only the exact relay route upgrades; validates HTTPS, browser headers, credentials, roles and streams", async t => {
  const h = await harness(t);
  const r = room();
  const path = config.vars.API_PREFIX + "/relay";
  const url = "https://passhkey.example" + path;
  const insecure = await h.mf.dispatchFetch("http://passhkey.example" + path);
  assert.equal(insecure.status, 403);
  const plain = await h.mf.dispatchFetch(url);
  assert.equal(plain.status, 426);
  assert.equal(plain.headers.get("cache-control"), "no-store");
  assert.equal(await plain.text(), "");
  const post = await h.mf.dispatchFetch(url, { method: "POST" });
  assert.equal(post.status, 405);
  await h.dial({ ...r.desktop, extraHeaders: { Origin: "https://evil.example" } }, 403);
  await h.dial({ ...r.desktop, extraHeaders: { "Sec-Fetch-Site": "cross-site" } }, 403);
  await h.dial({ ...r.desktop, extraHeaders: { "Sec-Fetch-Site": "same-origin" } }, 403);
  await h.dial({ ...r.desktop, path: path + "/" }, 404);
  await h.dial({ ...r.desktop, path: path + "?query=not-supported" }, 404);
  await h.dial({ role: "desktop" }, 401);
  await h.dial({ ...r.desktop, bearer: "A".repeat(64) }, 401);
  await h.dial({ ...r.desktop, bearer: "a".repeat(63) }, 401);
  await h.dial({ ...r.desktop, bearer: "g".repeat(64) }, 401);
  await h.dial({ ...r.desktop, authorization: "Basic invalid" }, 401);
  await h.dial({ ...r.desktop, role: "tablet" }, 400);
  await h.dial({ ...r.desktop, id: stream(1) }, 400);
  await h.dial(r.phone(), 400);
  await h.dial(r.phone("A".repeat(32)), 400);
  await h.dial(r.phone("0".repeat(33)), 400);
  await h.dial(r.phone(stream(1)), 409);
});

test("byte-for-byte routing, protocol ping/pong and independent replacement after hibernation", async t => {
  const h = await harness(t);
  const r = room();
  const id = stream(1);
  const oldDesktop = await h.dial(r.desktop);
  const oldPhone = await h.dial(r.phone(id));
  const secondPhone = await h.dial(r.phone(stream(2)));
  oldPhone.send(frame(id, 1));
  await oldDesktop.expect(frame(id, 1));
  await h.hibernate(r.name);
  await oldPhone.ping();
  oldDesktop.send(frame(id, 2, maxMessage));
  await oldPhone.expect(frame(id, 2, maxMessage));

  // Withhold the close reply until the replacement is live. Neither traffic
  // nor close handling from the displaced socket may touch its replacement.
  oldPhone.ws.pause();
  const phone = await h.dial(r.phone(id));
  oldPhone.send(frame(id, 3));
  oldPhone.ws.resume();
  await oldPhone.closed(1000);
  phone.send(frame(id, 4));
  await oldDesktop.expect(frame(id, 4));
  oldDesktop.send(frame(id, 5));
  await phone.expect(frame(id, 5));

  oldDesktop.ws.pause();
  const desktop = await h.dial(r.desktop);
  oldDesktop.send(frame(id, 6));
  oldDesktop.ws.resume();
  await oldDesktop.closed(1000);
  desktop.send(frame(id, 7));
  await phone.expect(frame(id, 7));
  secondPhone.send(frame(stream(2), 8));
  await desktop.expect(frame(stream(2), 8));
  phone.send(frame(id, 9));
  await desktop.expect(frame(id, 9));
});

test("rooms and addressed streams isolate traffic; a phone bearer cannot take over a desktop", async t => {
  const h = await harness(t);
  const a = room();
  const b = room();
  const id = stream(1);
  const da = await h.dial(a.desktop);
  const pa = await h.dial(a.phone(id));
  const otherStream = await h.dial(a.phone(stream(2)));
  const db = await h.dial(b.desktop);
  const pb = await h.dial(b.phone(id));
  const wrongDesktop = await h.dial({ ...a.desktop, bearer: a.phone(id).bearer });
  wrongDesktop.send(frame(id, 1));
  db.send(frame(id, 2));
  await pb.expect(frame(id, 2));
  da.send(frame(id, 3));
  await pa.expect(frame(id, 3));
  da.send(frame(stream(2), 4));
  await otherStream.expect(frame(stream(2), 4));
  pa.send(frame(stream(2), 5));
  await pa.closed(1008);
  otherStream.send(frame(stream(2), 6));
  await da.expect(frame(stream(2), 6));
  pb.send(frame(id, 7));
  await db.expect(frame(id, 7));
});

test("disconnect and reconnect do not buffer traffic or disconnect the other side", async t => {
  const h = await harness(t);
  const r = room();
  const id = stream(1);
  const desktop = await h.dial(r.desktop);
  const phone = await h.dial(r.phone(id));
  const otherId = stream(2);
  const other = await h.dial(r.phone(otherId));
  phone.ws.close(1000);
  await phone.closed(1000);
  desktop.send(frame(id, 1));
  desktop.send(frame(otherId, 2));
  await other.expect(frame(otherId, 2));
  const newPhone = await h.dial(r.phone(id));
  desktop.send(frame(id, 3));
  await newPhone.expect(frame(id, 3));

  desktop.ws.close(1000);
  await desktop.closed(1000);
  newPhone.send(frame(id, 4));
  await h.dial(r.phone(stream(3)), 409);
  const newDesktop = await h.dial(r.desktop);
  newPhone.send(frame(id, 5));
  await newDesktop.expect(frame(id, 5));
  newDesktop.send(frame(otherId, 6));
  await other.expect(frame(otherId, 6));
});

test("reserved stream joins phone-first and forwards opaque frames across desktop reconnects", async t => {
  const h = await harness(t);
  const r = room();
  const id = stream(0);
  const phone = await h.dial(r.phone(id));
  phone.send(frame(id, 1, 33));
  await phone.ping();
  await h.dial(r.phone(stream(1)), 409);

  const desktop = await h.dial(r.desktop);
  const opaque = length => Buffer.concat([Buffer.alloc(16), randomBytes(length - 16)]);
  const frames = [opaque(33), opaque(65), opaque(129)];
  const replies = [opaque(47), opaque(111), opaque(maxMessage)];
  for (const data of frames) phone.send(data);
  for (const data of replies) desktop.send(data);
  for (const data of frames) await desktop.expect(data);
  for (const data of replies) await phone.expect(data);

  desktop.ws.close(1000);
  await desktop.closed(1000);
  phone.send(frame(id, 8, 33));
  await phone.ping();
  await h.dial(r.phone(stream(1)), 409);

  const reconnected = await h.dial(r.desktop);
  // The live phone resumes both directions on the same socket, with no backlog.
  reconnected.send(frame(id, 9, 65));
  phone.send(frame(id, 10, 33));
  await phone.expect(frame(id, 9, 65));
  await reconnected.expect(frame(id, 10, 33));
});

test("phone capacity is 16 streams, including after hibernation, with replacement at capacity", async t => {
  const h = await harness(t);
  const r = room();
  const desktop = await h.dial(r.desktop);
  const phones = [];
  for (let i = 1; i <= 16; ++i) phones.push(await h.dial(r.phone(stream(i))));
  await h.hibernate(r.name);
  await h.dial(r.phone(stream(17)), 429);
  const replacement = await h.dial(r.phone(stream(1)));
  await phones[0].closed(1000);
  replacement.send(frame(stream(1), 1));
  await desktop.expect(frame(stream(1), 1));
  desktop.ws.close(1000);
  await desktop.closed(1000);
  await h.dial(r.phone(stream(0)), 429);
  phones[8].ws.close(1000);
  await phones[8].closed(1000);
  const newcomer = await h.dial(r.phone(stream(0)));
  const reconnected = await h.dial(r.desktop);
  newcomer.send(frame(stream(0), 2));
  await reconnected.expect(frame(stream(0), 2));
  await h.dial(r.phone(stream(17)), 429);
});

test("bad message type, size and prefix close only the offending socket", async t => {
  const h = await harness(t);
  const r = room();
  const id = stream(1);
  const desktop = await h.dial(r.desktop);
  for (const [data, code] of [
    ["not binary", 1003], [Buffer.alloc(0), 1002], [frame(id, 1, 16), 1002],
    [frame(id, 2, maxMessage + 1), 1009], [frame(stream(2), 3), 1008],
  ]) {
    const phone = await h.dial(r.phone(id));
    phone.send(data);
    await phone.closed(code);
  }
  const phone = await h.dial(r.phone(id));
  const large = frame(id, 4, maxMessage);
  phone.send(large);
  await desktop.expect(large);
  desktop.send("not binary");
  await desktop.closed(1003);
  const freshDesktop = await h.dial(r.desktop);
  phone.send(frame(id, 5));
  await freshDesktop.expect(frame(id, 5));
});

test("per-role rolling frame and byte budgets persist through hibernation, reconnects and count drops", async t => {
  // Keep the frozen clock slightly in the future so scheduled cleanup alarms do not fire early.
  const h = await harness(t, { clock: Date.now() + 60_000 });
  const r = room();
  const id = stream(1);
  const desktop = await h.dial(r.desktop);
  const phone = await h.dial(r.phone(id));
  for (let i = 0; i < 256; ++i) phone.send(frame(id, i));
  for (let i = 0; i < 256; ++i) await desktop.expect(frame(id, i));
  await h.hibernate(r.name);
  phone.send(frame(id, 0));
  await phone.closed(1008);

  // Reconnecting the same or another phone stream shares the phone-role budget.
  await h.hibernate(r.name);
  const reconnectedPhone = await h.dial(r.phone(id));
  reconnectedPhone.send(frame(id, 1));
  await reconnectedPhone.closed(1008);

  const otherId = stream(2);
  const blockedPhone = await h.dial(r.phone(otherId));
  blockedPhone.send(frame(otherId, 1));
  await blockedPhone.closed(1008);

  // Phone exhaustion does not block desktop from spending its own full 2 MiB budget.
  const receiver = await h.dial(r.phone(otherId));
  const volume = 2 * 1024 * 1024;
  const missing = stream(99);
  // No peer for the addressed stream, but the desktop still spends its quota.
  for (let i = 0; i < Math.floor(volume / maxMessage); ++i) desktop.send(frame(missing, i, maxMessage));
  desktop.send(frame(otherId, 2, volume % maxMessage));
  await receiver.expect(frame(otherId, 2, volume % maxMessage));
  desktop.send(frame(otherId, 3));
  await desktop.closed(1008);
  assert.equal(receiver.frames.length, 0);

  // Reconnecting the desktop within the same rolling window also preserves its byte quota.
  const reconnectedDesktop = await h.dial(r.desktop);
  reconnectedDesktop.send(frame(otherId, 4));
  await reconnectedDesktop.closed(1008);
});

test("live eviction and 32+ closed phone streams cannot reset desktop quota or starve desktop", async t => {
  const persistDir = mkdtempSync(join(tmpdir(), "passhkey-relay-quota-"));
  t.after(() => rmSync(persistDir, { recursive: true, force: true }));
  const clock = Date.now() + 60_000;
  const h = await harness(t, { clock, persistDir });
  const r = room();
  const desktop = await h.dial(r.desktop);

  // Close 35 distinct phone streams with 1 frame each (past the old 32-tag cap).
  for (let i = 1; i <= 35; ++i) {
    const id = stream(i);
    const p = await h.dial(r.phone(id));
    p.send(frame(id, i));
    await desktop.expect(frame(id, i));
    p.ws.close(1000);
    await p.closed(1000);
  }

  // Live eviction carries forward usage; remaining phone-role budget is 256 - 35 = 221.
  const s = stream(36);
  const first = await h.dial(r.phone(s));
  for (let i = 0; i < 100; ++i) first.send(frame(s, i));
  for (let i = 0; i < 100; ++i) await desktop.expect(frame(s, i));
  const second = await h.dial(r.phone(s));
  await first.closed(1000);
  for (let i = 0; i < 121; ++i) second.send(frame(s, i));
  for (let i = 0; i < 121; ++i) await desktop.expect(frame(s, i));
  second.send(frame(s, 0));
  await second.closed(1008);

  // Desktop still gets its full 256-frame quota even though phone streams exhausted theirs.
  const sink = stream(37);
  const receiver = await h.dial(r.phone(sink));
  for (let i = 0; i < 256; ++i) desktop.send(frame(sink, i));
  for (let i = 0; i < 256; ++i) await receiver.expect(frame(sink, i));
  desktop.ws.close(1000);
  await desktop.closed(1000);

  // Restart the runtime to verify persisted per-role usage was not dropped or merged.
  await h.dispose();
  const h2 = await harness(t, { clock, persistDir });
  const reconnectedDesktop = await h2.dial(r.desktop);
  reconnectedDesktop.send(frame(sink, 1));
  await reconnectedDesktop.closed(1008);
});

test("RelayRoom creates SQLite lazily, checks schema_version, and cleans up via alarm", async t => {
  const persistDir = mkdtempSync(join(tmpdir(), "passhkey-relay-lazy-"));
  t.after(() => rmSync(persistDir, { recursive: true, force: true }));

  // Rejected 409 upgrades and idle sockets that send no frames must not create tables.
  const h1 = await harness(t, { persistDir });
  await h1.dial(room().phone(stream(1)), 409);
  const idle = await h1.dial(room().desktop);
  idle.ws.close(1000);
  await idle.closed(1000);
  await h1.dispose();
  for (const file of findSqliteFiles(persistDir)) {
    assert.deepEqual(relayTables(file), []);
  }

  // Closing a socket with active usage lazily creates meta + closed_usage and
  // schedules the 11-second cleanup alarm.
  const waitFor = async (predicate, timeoutMs, message) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const value = predicate();
      if (value) return value;
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    assert.fail(message);
  };
  const readTags = file => {
    const db = new DatabaseSync(file, { readOnly: true });
    try {
      return {
        version: db.prepare("SELECT value FROM meta WHERE key='schema_version'").get()?.value,
        tags: db.prepare("SELECT tag FROM closed_usage ORDER BY tag").all().map(r => r.tag),
      };
    } finally {
      db.close();
    }
  };

  const h2 = await harness(t, { persistDir });
  const activeRoom = room();
  const activeDesktop = await h2.dial(activeRoom.desktop);
  activeDesktop.send(frame(stream(1), 7));
  activeDesktop.ws.close(1000);
  await activeDesktop.closed(1000);

  const heldRoom = room();
  const heldDesktop = await h2.dial(heldRoom.desktop);
  const heldPhone = await h2.dial(heldRoom.phone(stream(1)));
  heldPhone.send(frame(stream(1), 8));
  await heldDesktop.expect(frame(stream(1), 8));
  heldPhone.ws.close(1000);
  await heldPhone.closed(1000);

  const populated = await waitFor(() => {
    const files = findSqliteFiles(persistDir).filter(file => relayTables(file).length === 2);
    return files.length === 2 ? files : null;
  }, 3_000, "expected lazy meta + closed_usage tables for both active rooms");
  const activeFile = populated.find(file => readTags(file).tags.includes("desktop"));
  const heldFile = populated.find(file => readTags(file).tags.includes("phone"));
  assert.ok(activeFile && heldFile);
  assert.deepEqual(readTags(activeFile), { version: 1, tags: ["desktop"] });
  assert.deepEqual(readTags(heldFile), { version: 1, tags: ["phone"] });

  // After the 11s alarm, the empty room is wiped via deleteAll(), while the
  // room with an open desktop socket drops its expired row without wiping yet.
  await waitFor(
    () => (!existsSync(activeFile) || relayTables(activeFile).length === 0)
      && relayTables(heldFile).length === 2
      && readTags(heldFile).tags.length === 0,
    16_000,
    "alarm did not wipe idle room and prune open room",
  );

  // Closing the last live socket (even with no active usage) schedules cleanup.
  heldDesktop.ws.close(1000);
  await heldDesktop.closed(1000);
  await waitFor(
    () => !existsSync(heldFile) || relayTables(heldFile).length === 0,
    16_000,
    "alarm did not wipe RelayRoom storage after last socket closed",
  );
  await h2.dispose();

  // Schema version mismatch and unversioned closed_usage fail closed with 500.
  const badRoom = room();
  const h4 = await harness(t, { persistDir, clock: Date.now() + 60_000 });
  const d4 = await h4.dial(badRoom.desktop);
  d4.send(frame(stream(1), 9));
  d4.ws.close(1000);
  await d4.closed(1000);
  await h4.dispose();

  const [badFile] = findSqliteFiles(persistDir).filter(file => relayTables(file).length > 0);
  assert.ok(badFile);
  {
    const db = new DatabaseSync(badFile);
    db.exec("UPDATE meta SET value = 99 WHERE key = 'schema_version'");
    db.close();
  }
  const h5 = await harness(t, { persistDir, clock: Date.now() + 60_000 });
  await h5.dial(badRoom.desktop, 500);
  await h5.dispose();

  {
    const db = new DatabaseSync(badFile);
    db.exec("DROP TABLE meta");
    db.close();
  }
  const h6 = await harness(t, { persistDir, clock: Date.now() + 60_000 });
  await h6.dial(badRoom.desktop, 500);
});

test("RelayRoom rejects incomplete and unexpected schemas", async t => {
  async function assertRejected(mutate) {
    const persistDir = mkdtempSync(join(tmpdir(), "passhkey-relay-schema-"));
    t.after(() => rmSync(persistDir, { recursive: true, force: true }));
    const h = await harness(t, { persistDir });
    const r = room();
    const desktop = await h.dial(r.desktop);
    desktop.send(frame(stream(1), 1));
    desktop.ws.close(1000);
    await desktop.closed(1000);
    await h.dispose();

    let file;
    for (let attempt = 0; attempt < 20 && !file; attempt++) {
      file = findSqliteFiles(persistDir).find((candidate) =>
        relayTables(candidate).includes("closed_usage"),
      );
      if (!file) await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.ok(file, "expected relay schema to be initialized");
    const db = new DatabaseSync(file);
    mutate(db);
    db.close();

    const restarted = await harness(t, { persistDir });
    await restarted.dial(r.desktop, 500);
    await restarted.dispose();
  }

  await assertRejected((db) => db.exec("DROP TABLE closed_usage"));
  await assertRejected((db) => db.exec("CREATE TABLE unexpected (value TEXT)"));
  await assertRejected((db) => {
    dropRelayObjects(db);
    db.exec("CREATE TABLE unrelated (value TEXT)");
  });
});

test("relay room creation uses INGRESS only after header validation", async t => {
  const h = await harness(t, { ingress: 3 });
  const r = room();
  await h.dial({ role: "desktop" }, 401);
  await h.dial({ ...r.desktop, role: "tablet" }, 400);
  await h.dial({ ...r.desktop, extraHeaders: { Origin: "https://evil.example" } }, 403);
  for (let i = 0; i < 3; ++i) await h.dial(room().desktop);
  await h.dial(room().desktop, 429);
});

test("Rust client resumes and continues pages through the workerd relay", async t => {
  const { origin } = await harness(t);
  // passhkey-protocol's test-only loopback Broker uses plain ws://127.0.0.1
  // (its HTTPS client only trusts Mozilla roots), while the Worker requires
  // HTTPS. Bridge loopback TCP into Miniflare's local TLS listener.
  const conns = new Set();
  const proxy = createServer(client => {
    const upstream = tlsConnect({
      host: "127.0.0.1",
      port: Number(origin.port),
      rejectUnauthorized: false,
    });
    conns.add(client);
    conns.add(upstream);
    const cleanup = () => {
      client.destroy();
      upstream.destroy();
      conns.delete(client);
      conns.delete(upstream);
    };
    client.on("error", cleanup);
    upstream.on("error", cleanup);
    client.on("close", cleanup);
    upstream.on("close", cleanup);
    client.pipe(upstream).pipe(client);
  });
  await new Promise(resolve => proxy.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    for (const sock of conns) sock.destroy();
    proxy.close();
  });
  const { port } = proxy.address();
  // The Node event loop must stay available to Miniflare while Cargo runs.
  const child = spawn("cargo", [
    "test", "--locked", "-p", "passhkey-protocol", "--features", "relay", "--lib",
    "worker_resume_and_page_continuation", "--", "--ignored", "--nocapture",
  ], {
    env: { ...process.env, PASSHKEY_TEST_RELAY_PORT: String(port), PASSHKEY_TEST_API_PREFIX: config.vars.API_PREFIX },
    stdio: "inherit",
    signal: t.signal,
  });
  const [code, killedBy] = await once(child, "close");
  assert.equal(code, 0, `Rust relay integration test failed (${killedBy ?? `exit ${code}`})`);
});
