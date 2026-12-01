# Google PageSpeed Insights MCP

MCP server for Google PageSpeed Insights (`analyze_page`, `analyze_pages`). HTTP endpoint: `/mcp`. Needs `GOOGLE_PSI_API_KEY`.

## Sign-in (Blue MCP Gateway)

Without `GATEWAY_URL` the server keeps the old gate: `MCP_AUTH_TOKEN` as `?token=` or `Authorization: Bearer`.

To switch to Microsoft sign-in with per-tool permissions, set:

- `GATEWAY_URL` – the Blue MCP Gateway base URL (turns the gateway on)
- `MCP_PUBLIC_URL` – `https://google-psi-mcp-production.up.railway.app/mcp` (required with the gateway)
- `GATEWAY_SLUG` – optional, default `blue-psi`

With the gateway on, the old token does nothing. Every tool is read-only (level `read`).
Rollback: unset `GATEWAY_URL`, or set `LEGACY_TOKEN_WITH_GATEWAY=true` to accept the old token as well.

Tests: `npm run build && npm test`.
