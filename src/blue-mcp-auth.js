// blue-mcp-auth.js: verify Blue MCP Gateway tokens inside a Node MCP server.
// Copy this one file into an MCP repo. No dependencies (Node >= 20, ES modules).
//
//   import { createGatewayAuth, AuthError } from './blue-mcp-auth.js';
//   const auth = createGatewayAuth({ slug: 'blue-teams' });   // GATEWAY_URL + MCP_PUBLIC_URL from env
//
//   // in your HTTP handler:
//   if (auth.isMetadataPath(url.pathname)) return sendJson(res, 200, auth.protectedResourceMetadata());
//   let ctx;
//   try { ctx = await auth.authenticate(req.headers, url.searchParams); }
//   catch (e) { if (e instanceof AuthError) return sendJson(res, e.status, e.body(), e.headers); throw e; }
//   // tools/list -> ctx.filterTools(TOOLS); tools/call -> if (!ctx.can(name)) return a JSON-RPC error
//
// Env:
//   GATEWAY_URL     https://<gateway host>  (unset = gateway off; falls back to MCP_TOKEN or no gate)
//   MCP_PUBLIC_URL  this MCP's public /mcp URL, exactly as registered in the gateway
//   MCP_TOKEN       optional legacy ?token= secret. Only used while GATEWAY_URL is unset: once the gateway
//                   is on, the old secret does nothing (sign-in required), unless
//                   LEGACY_TOKEN_WITH_GATEWAY=true (rollback switch).
//
// Expired tokens get a 401 with WWW-Authenticate error="invalid_token"; Claude then uses its
// refresh token at the gateway and retries, so users don't have to sign in again.

import crypto from 'node:crypto';

export const LEVELS = ['read', 'write', 'destructive'];
const RANK = Object.fromEntries(LEVELS.map((l, i) => [l, i]));

export class AuthError extends Error {
  constructor(status, error, description, wwwAuthenticate) {
    super(description);
    this.status = status;
    this.error = error;
    this.description = description;
    this.headers = wwwAuthenticate ? { 'WWW-Authenticate': wwwAuthenticate } : {};
  }
  body() { return { error: this.error, error_description: this.description }; }
}

function globToRegExp(glob) {
  const esc = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${esc}$`);
}

function b64urlJson(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export function createGatewayAuth(opts = {}) {
  const slug = opts.slug;
  if (!slug) throw new Error('slug is required');
  const gatewayUrl = (opts.gatewayUrl ?? process.env.GATEWAY_URL ?? '').replace(/\/+$/, '');
  const resourceUrl = (opts.resourceUrl ?? process.env.MCP_PUBLIC_URL ?? '').replace(/\/+$/, '');
  // With the gateway on, the old static secret is ignored: everyone signs in, gets their own levels
  // and shows up in the audit log. LEGACY_TOKEN_WITH_GATEWAY=true brings the old behavior back.
  const legacyWithGateway = opts.allowLegacyWithGateway ?? process.env.LEGACY_TOKEN_WITH_GATEWAY === 'true';
  const legacyToken = gatewayUrl && !legacyWithGateway ? '' : (opts.legacyToken ?? process.env.MCP_TOKEN ?? '');
  const toolLevels = { ...(opts.toolLevels || {}) };
  const defaultLevel = opts.defaultLevel || 'write';
  const leeway = opts.leeway ?? 30;
  const issuer = `${gatewayUrl}/m/${slug}`;
  const learned = {};
  let keys = new Map();
  let keysAt = 0;

  if (!gatewayUrl) {
    console.warn(`[blue-mcp-auth] GATEWAY_URL is not set: ${legacyToken ? 'legacy MCP_TOKEN gate only' : 'NO AUTH GATE'}`);
  } else if (!resourceUrl) {
    throw new Error('MCP_PUBLIC_URL (resourceUrl) is required when GATEWAY_URL is set');
  }

  const resourcePath = gatewayUrl ? new URL(resourceUrl).pathname.replace(/\/+$/, '') : '';
  const metadataPaths = ['/.well-known/oauth-protected-resource',
    ...(resourcePath ? [`/.well-known/oauth-protected-resource${resourcePath}`] : [])];

  function wwwAuthenticate(error, description) {
    const u = new URL(resourceUrl);
    let v = `Bearer resource_metadata="${u.origin}${metadataPaths[metadataPaths.length - 1]}"`;
    if (error) v += `, error="${error}"`;
    if (description) v += `, error_description="${description}"`;
    return v;
  }

  async function loadKeys(force = false) {
    const age = Date.now() - keysAt;
    if (keys.size && !force && age < 600_000) return;
    if (force && age < 30_000) return;
    const data = opts.jwks || await (await fetch(`${gatewayUrl}/jwks.json`)).json();
    keys = new Map((data.keys || []).map((k) => [k.kid, crypto.createPublicKey({ key: k, format: 'jwk' })]));
    keysAt = Date.now();
  }

  async function verify(token) {
    const bad = (d) => new AuthError(401, 'invalid_token', d, wwwAuthenticate('invalid_token', d));
    const parts = token.split('.');
    if (parts.length !== 3) throw bad('Malformed token');
    let header, claims;
    try { header = b64urlJson(parts[0]); claims = b64urlJson(parts[1]); } catch { throw bad('Malformed token'); }
    if (header.alg !== 'RS256') throw bad('Unsupported algorithm');
    await loadKeys();
    if (!keys.has(header.kid)) await loadKeys(true);
    const key = keys.get(header.kid);
    if (!key) throw bad('Unknown signing key');
    const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], 'base64url'));
    if (!ok) throw bad('Bad signature');
    const now = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || claims.exp + leeway < now) throw bad('Token expired');
    if (claims.iss !== issuer) throw bad('Wrong issuer');
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(resourceUrl)) throw bad('Wrong audience');
    if (claims.mcp !== slug) throw bad('Token is for a different MCP');
    return claims;
  }

  function learn(tool) {
    const ann = tool?.annotations || {};
    if (!tool?.name || toolLevels[tool.name]) return;
    if (ann.destructiveHint) learned[tool.name] = 'destructive';
    else if (ann.readOnlyHint) learned[tool.name] = 'read';
  }

  // Exact names first, then glob patterns ("delete_*") in the order given, then annotations.
  const levelPatterns = Object.entries(toolLevels)
    .filter(([k]) => /[*?]/.test(k)).map(([k, v]) => [globToRegExp(k), v]);
  function levelOf(tool) {
    if (Object.prototype.hasOwnProperty.call(toolLevels, tool)) return toolLevels[tool];
    for (const [re, v] of levelPatterns) if (re.test(tool)) return v;
    return learned[tool] || defaultLevel;
  }

  function makeContext(claims, via) {
    const perms = (claims.perms || []).map((p) => ({ ...p, re: globToRegExp(p.tools) }));
    const fullAccess = via === 'legacy' || via === 'disabled';
    const ctx = {
      via, claims, email: claims.email || '', name: claims.name || '', company: claims.company || '',
      role: claims.role || '', perms: claims.perms || [], fullAccess,
      can(tool, level) {
        if (fullAccess) return true;
        const need = RANK[level || levelOf(tool)];
        return perms.some((p) => p.re.test(tool) && (RANK[p.level] ?? -1) >= need);
      },
      filterTools(tools) {
        return tools.filter((t) => { learn(t); return ctx.can(t.name); });
      },
      deniedMessage(tool) {
        return `${ctx.email || 'You'} doesn't have ${levelOf(tool)} access to '${tool}' on ${slug}. Ask a super admin to grant it.`;
      },
    };
    return ctx;
  }

  return {
    slug, issuer, resourceUrl, gatewayUrl, metadataPaths, wwwAuthenticate, levelOf, learn,
    enabled: Boolean(gatewayUrl),
    isMetadataPath(pathname) { return Boolean(gatewayUrl) && metadataPaths.includes(pathname); },
    protectedResourceMetadata() {
      return { resource: resourceUrl, authorization_servers: [issuer], bearer_methods_supported: ['header'],
        resource_name: opts.resourceName || slug };
    },
    verify,
    async authenticate(headers = {}, query) {
      const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v[0] : v]));
      const q = query instanceof URLSearchParams ? query : new URLSearchParams(query || {});
      const auth = h.authorization || '';
      const bearer = /^bearer\s+/i.test(auth) ? auth.replace(/^bearer\s+/i, '').trim() : '';

      if (legacyToken) {
        const supplied = q.get('token') || q.get('secret') || h['x-auth-token'] || h['x-mcp-token'] || bearer;
        if (supplied && safeEqual(supplied, legacyToken)) return makeContext({}, 'legacy');
      }
      if (!gatewayUrl) {
        if (legacyToken) throw new AuthError(401, 'unauthorized', 'Missing or wrong token');
        return makeContext({}, 'disabled');
      }
      if (!bearer) throw new AuthError(401, 'invalid_token', 'Sign in required', wwwAuthenticate());
      return makeContext(await verify(bearer), 'gateway');
    },
  };
}
