import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const config = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
const script = readFileSync("dist/index.js", "utf8");
const wasmPath = "dist/" + script.match(/"\.\/(.+?\.wasm)"/)[1];
const prefix = config.vars.API_PREFIX;
const endpoint = "/google-services.json";
const bindings = {
  FCM_PROJECT_ID: "fake-project",
  FCM_PROJECT_NUMBER: "123456789012",
  FCM_APP_ID: "1:123456789012:android:0123456789abcdeffedcba",
  FCM_API_KEY: "AIza" + "x_-".repeat(11) + "99",
};

const ingressLimit = config.ratelimits.find(r => r.name === "INGRESS");
const registerLimit = config.ratelimits.find(r => r.name === "REGISTER_INGRESS");

function harness(t, secrets, {
  apiPrefix = prefix,
  omitPrefix = false,
  baseUrl = config.vars.BASE_URL,
  omitBaseUrl = false,
  limit = ingressLimit.simple.limit,
  regLimit = registerLimit.simple.limit,
} = {}) {
  const vars = { ...config.vars, ...secrets, API_PREFIX: apiPrefix, BASE_URL: baseUrl };
  if (omitPrefix) delete vars.API_PREFIX;
  if (omitBaseUrl) delete vars.BASE_URL;
  const mf = new Miniflare(convertV4MiniflareOptions({
    cf: false,
    modules: [
      { type: "ESModule", path: "dist/index.js", contents: script },
      { type: "CompiledWasm", path: wasmPath },
    ],
    compatibilityDate: config.compatibility_date,
    bindings: vars,
    ratelimits: {
      INGRESS: { ...ingressLimit, simple: { limit, period: 60 } },
      REGISTER_INGRESS: { ...registerLimit, simple: { limit: regLimit, period: 60 } },
    },
    // Deliberately no Durable Object bindings or real outbound traffic.
    outboundService: () => { assert.fail("unexpected outbound fetch"); },
  }));
  t.after(() => mf.dispose());
  return (path = apiPrefix + endpoint, method = "GET", headers = {}, { scheme = "https", body } = {}) =>
    mf.dispatchFetch(`${scheme}://wake.example` + path, { method, headers, body });
}

async function empty(res, status) {
  assert.equal(res.status, status);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(await res.text(), "");
}

test("the mounted Android config endpoint serves only the minimal public JSON", async t => {
  const request = harness(t, {
    ...bindings,
    FCM_CLIENT_EMAIL: "private-sender@example.invalid",
    FCM_PRIVATE_KEY: "test-only private value",
    GOOGLE_SERVICES_JSON: '{"additional_field":"test-only unfiltered config"}',
  });
  const res = await request();
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^application\/json\b/);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.deepEqual(await res.json(), {
    project_info: { project_number: bindings.FCM_PROJECT_NUMBER, project_id: bindings.FCM_PROJECT_ID },
    client: [{
      client_info: {
        mobilesdk_app_id: bindings.FCM_APP_ID,
        android_client_info: { package_name: "dev.jmgao.passhkey" },
      },
      api_key: [{ current_key: bindings.FCM_API_KEY }],
    }],
  });

  for (const path of [
    endpoint,
    prefix + "x" + endpoint,
    prefix + prefix + endpoint,
    prefix + endpoint + "/",
    prefix + endpoint + "?unexpected=1",
    prefix + endpoint + "?",
  ]) {
    await empty(await request(path), 404);
  }
  for (const method of ["POST", "HEAD", "OPTIONS"]) {
    await empty(await request(prefix + endpoint, method), 405);
  }
});

test("public config follows a custom or empty API_PREFIX", async t => {
  for (const apiPrefix of ["", "/custom/v2"]) {
    const request = harness(t, bindings, { apiPrefix });
    const res = await request();
    assert.equal(res.status, 200);
    await res.arrayBuffer();
    if (apiPrefix !== prefix) await empty(await request(prefix + endpoint), 404);
  }
});

test("missing or invalid Android config returns only an empty 503", async t => {
  for (const name of Object.keys(bindings)) {
    await t.test(`missing ${name}`, async t => {
      const secrets = { ...bindings };
      delete secrets[name];
      await empty(await harness(t, secrets)(), 503);
    });
  }
  for (const [label, overrides] of Object.entries({
    "invalid project ID": { FCM_PROJECT_ID: "fake/project" },
    "invalid project number": { FCM_PROJECT_NUMBER: "not-a-number" },
    "non-Android app ID": { FCM_APP_ID: "1:123456789012:ios:0123456789abcdef" },
    "mismatched sender": { FCM_APP_ID: "1:223456789012:android:0123456789abcdef" },
    "invalid API key": { FCM_API_KEY: "AIza" + "x".repeat(34) + "!" },
  })) {
    await t.test(label, async t => {
      await empty(await harness(t, { ...bindings, ...overrides })(), 503);
    });
  }
});

test("rejects cleartext HTTP and browser-originated requests", async t => {
  const request = harness(t, bindings);
  await empty(await request(prefix + endpoint, "GET", {}, { scheme: "http" }), 403);
  await empty(await request(prefix + endpoint, "GET", { origin: "https://evil.example" }), 403);
  await empty(await request(prefix + endpoint, "GET", { origin: "https://passhkey.jmgao.dev" }), 403);
  await empty(await request(prefix + endpoint, "GET", { origin: "" }), 403);
  for (const site of ["cross-site", "same-site", "same-origin"]) {
    await empty(await request(prefix + endpoint, "GET", { "sec-fetch-site": site }), 403);
  }
  const direct = await request(prefix + endpoint, "GET", { "sec-fetch-site": "none" });
  assert.equal(direct.status, 200);
  await direct.arrayBuffer();
});

test("public config shares INGRESS without being drained by /register or rejected headers", async t => {
  const request = harness(t, bindings, { limit: 2, regLimit: 1 });
  const res = await request();
  assert.equal(res.status, 200);
  await res.arrayBuffer();

  // Rejected scheme, browser headers, and non-JSON Content-Type do not charge either limiter.
  await empty(await request(prefix + endpoint, "GET", {}, { scheme: "http" }), 403);
  await empty(await request(prefix + endpoint, "GET", { origin: "https://evil.example" }), 403);
  await empty(await request(prefix + endpoint, "GET", { "sec-fetch-site": "cross-site" }), 403);
  await empty(await request(prefix + "/register", "POST"), 415);
  await empty(await request(prefix + "/wake", "POST", { "content-type": "text/plain" }, { body: "{}" }), 415);

  // /register uses REGISTER_INGRESS exclusively and cannot drain INGRESS.
  const json = { "content-type": "application/json" };
  await empty(await request(prefix + "/register", "POST", json, { body: "{}" }), 400);
  await empty(await request(prefix + "/register", "POST", json, { body: "{}" }), 429);

  // Other endpoints share INGRESS with /google-services.json.
  await empty(await request(prefix + "/wake", "POST", json, { body: "{}" }), 400);
  await empty(await request(), 429);
});

test("missing or invalid API_PREFIX returns 503 and BASE_URL returns 500", async t => {
  await empty(await harness(t, bindings, { omitPrefix: true })(prefix + endpoint), 503);
  await empty(await harness(t, bindings, { apiPrefix: "/bad/../prefix" })("/bad/../prefix" + endpoint), 503);

  await empty(await harness(t, bindings, { omitBaseUrl: true })(prefix + endpoint), 500);
  for (const baseUrl of [
    "http://passhkey.jmgao.dev/api",
    "https://user@passhkey.jmgao.dev/api",
    "https://passhkey.jmgao.dev/api?x=1",
    "https://passhkey.jmgao.dev/api/../other",
    "",
  ]) {
    await empty(await harness(t, bindings, { baseUrl })(prefix + endpoint), 500);
  }
});

test("IPv6 ingress limits share a /64 prefix while distinct /64 prefixes stay isolated", async t => {
  const request = harness(t, bindings, { limit: 2 });
  for (const ip of ["2001:db8:1:2::1", "2001:db8:1:2:dead:beef::99"]) {
    const res = await request(prefix + endpoint, "GET", { "cf-connecting-ip": ip });
    assert.equal(res.status, 200);
    await res.arrayBuffer();
  }
  await empty(await request(prefix + endpoint, "GET", { "cf-connecting-ip": "2001:db8:1:2:ffff::1" }), 429);
  const other = await request(prefix + endpoint, "GET", { "cf-connecting-ip": "2001:db8:1:3::1" });
  assert.equal(other.status, 200);
  await other.arrayBuffer();
});
