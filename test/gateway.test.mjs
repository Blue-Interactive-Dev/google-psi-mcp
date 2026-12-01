// End-to-end check of the Blue MCP Gateway gate: starts the built server (dist/) against a stand-in
// gateway that only serves /jwks.json, then calls /mcp as different users. Also checks that with
// GATEWAY_URL unset the old MCP_AUTH_TOKEN gate is unchanged.
// Run: npm run build && npm test

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, test } from "node:test";

const SLUG = "blue-psi";
const GW_PORT = 47501;
const MCP_PORT = 47502;
const OFF_PORT = 47503;
const GW = `http://localhost:${GW_PORT}`;
const RES = `http://localhost:${MCP_PORT}/mcp`;
const LEGACY = "legacy-secret";

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwks = { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" }] };

function sign(claims) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const head = enc({ alg: "RS256", typ: "JWT", kid: "k1" });
  const body = enc(claims);
  const sig = crypto.sign("RSA-SHA256", Buffer.from(`${head}.${body}`), privateKey).toString("base64url");
  return `${head}.${body}.${sig}`;
}
const now = () => Math.floor(Date.now() / 1000);
const token = (perms, extra = {}) => sign({
  iss: `${GW}/m/${SLUG}`, aud: RES, sub: "a@example.com", email: "a@example.com", mcp: SLUG,
  role: "member", company: "blue", perms, iat: now(), exp: now() + 900, ...extra,
});

function start(port, env) {
  return spawn(process.execPath, ["dist/server.js"], {
    env: { ...process.env, PORT: String(port), GOOGLE_PSI_API_KEY: "x", MCP_AUTH_TOKEN: LEGACY, GATEWAY_URL: "", MCP_PUBLIC_URL: "", ...env },
    stdio: "ignore",
  });
}
async function waitUp(port) {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`http://localhost:${port}/health`)).ok) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not start");
}

let gw, on, off;
before(async () => {
  gw = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(jwks));
  }).listen(GW_PORT);
  on = start(MCP_PORT, { GATEWAY_URL: GW, MCP_PUBLIC_URL: RES });
  off = start(OFF_PORT, {});
  await waitUp(MCP_PORT);
  await waitUp(OFF_PORT);
});
after(() => { on?.kill(); off?.kill(); gw?.close(); });

async function rpc(method, params, { bearer, query = "", base = RES, headers = {} } = {}) {
  const r = await fetch(`${base}${query}`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream",
      ...(bearer ? { authorization: `Bearer ${bearer}` } : {}), ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await r.text();
  const data = text.startsWith("event:") || text.includes("\ndata:")
    ? JSON.parse(text.split("\n").find((l) => l.startsWith("data:")).slice(5)) : (text ? JSON.parse(text) : null);
  return { status: r.status, headers: r.headers, data };
}
const toolNames = async (opts) => (await rpc("tools/list", {}, opts)).data.result.tools.map((t) => t.name);

test("no sign-in: 401 pointing at the gateway; metadata served", async () => {
  const r = await rpc("tools/list", {});
  assert.equal(r.status, 401);
  assert.match(r.headers.get("www-authenticate"), /oauth-protected-resource\/mcp/);
  for (const p of ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]) {
    const meta = await (await fetch(`http://localhost:${MCP_PORT}${p}`)).json();
    assert.deepEqual(meta.authorization_servers, [`${GW}/m/${SLUG}`]);
    assert.equal(meta.resource, RES);
    assert.equal(meta.resource_name, "Blue Google Page Speed Insights");
  }
  assert.equal((await fetch(`http://localhost:${MCP_PORT}/.well-known/oauth-authorization-server`)).status, 404);
  assert.equal((await fetch(`http://localhost:${MCP_PORT}/register`, { method: "POST" })).status, 404);
  assert.equal((await fetch(`http://localhost:${MCP_PORT}/health`)).status, 200);
});

test("old token does nothing once the gateway is on", async () => {
  for (const opts of [{ query: `?token=${LEGACY}` }, { bearer: LEGACY }]) {
    const r = await rpc("tools/list", {}, opts);
    assert.equal(r.status, 401);
  }
});

test("read grant sees every tool (the server only reads)", async () => {
  const names = await toolNames({ bearer: token([{ tools: "*", level: "read" }]) });
  assert.deepEqual(names.sort(), ["analyze_page", "analyze_pages"]);
});

test("a grant for one tool hides and refuses the other", async () => {
  const t = token([{ tools: "analyze_page", level: "read" }]);
  assert.deepEqual(await toolNames({ bearer: t }), ["analyze_page"]);
  const call = await rpc("tools/call", { name: "analyze_pages", arguments: { urls: [] } }, { bearer: t });
  assert.equal(call.data.result.isError, true);
  assert.match(call.data.result.content[0].text, /doesn't have read access/);
  assert.deepEqual(await toolNames({ bearer: token([]) }), []);
});

test("token for another MCP is refused", async () => {
  const r = await rpc("tools/list", {}, { bearer: token([{ tools: "*", level: "destructive" }], { mcp: "blue-gbp" }) });
  assert.equal(r.status, 401);
});

test("gateway off: the old token gate is unchanged", async () => {
  const base = `http://localhost:${OFF_PORT}/mcp`;
  assert.equal((await rpc("tools/list", {}, { base })).status, 401);
  assert.equal((await rpc("tools/list", {}, { base, query: "?token=wrong" })).status, 401);
  const ok = await rpc("tools/list", {}, { base, query: `?token=${LEGACY}` });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.result.tools.length, 2);
  assert.equal((await rpc("tools/list", {}, { base, bearer: LEGACY })).status, 200);
  assert.equal((await fetch(`http://localhost:${OFF_PORT}/.well-known/oauth-protected-resource`)).status, 404);
});

test("current and newer Claude protocol versions are accepted, gateway on and off", async () => {
  const t = token([{ tools: "*", level: "read" }]);
  for (const v of ["2025-11-25", "2025-06-18", "2099-01-01"]) {
    const headers = { "mcp-protocol-version": v };
    const r = await rpc("tools/list", {}, { bearer: t, headers });
    assert.equal(r.status, 200, `gateway on, ${v}`);
    assert.ok(r.data.result.tools.length > 0);
    const base = `http://localhost:${OFF_PORT}/mcp`;
    assert.equal((await rpc("tools/list", {}, { base, query: `?token=${LEGACY}`, headers })).status, 200, `gateway off, ${v}`);
  }
});
