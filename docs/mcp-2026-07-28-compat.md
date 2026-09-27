# MCP 2026-07-28 compatibility audit

**Date:** 2026-09-27.
**Sources (fetched 2026-09-27):** the 2026-07-28 changelog
(https://modelcontextprotocol.io/specification/2026-07-28/changelog), the
versioning page
(https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning),
the Streamable HTTP transport page
(https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http),
and the client-registration page
(https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration).
Every spec claim below was re-read from those pages, not recalled.

**Scope:** doc-only audit. No code changed for this feature.

## What 2026-07-28 changes, in one paragraph

The 2026-07-28 revision (current as of fetch date) makes the protocol core
**stateless**: the `initialize`/`notifications/initialized` handshake and the
`Mcp-Session-Id` header are gone; protocol version and client capabilities
travel per-request in `_meta` under `io.modelcontextprotocol/` keys (client
info travels there too and is SHOULD, not required), and `server/discover` is
the discovery call (servers **MUST** implement
it; clients **MAY** call it). On Streamable
HTTP, `Mcp-Method` (every request) and `Mcp-Name` (tools/resources/prompts
calls) become **required** headers that the server must validate against the
body (mismatch → HTTP 400 + JSON-RPC `-32020 HeaderMismatch`). Server-initiated
requests are replaced by the Multi-Turn (MRTR) `input_required` result pattern;
`resultType` is added to all results; list results gain required `ttlMs` /
`cacheScope`. OAuth Dynamic Client Registration is **deprecated** in favor of
Client ID Metadata Documents (client_id = HTTPS URL to a metadata document).
Roots/Sampling/Logging and the legacy HTTP+SSE transport (GET SSE stream +
POST message endpoint, `Last-Event-ID` resumability) are all reclassified
**Deprecated**.

## How vedis sits in the flow (the frame for every verdict below)

vedis is a **method-agnostic JSON-RPC passthrough proxy**. Both transports
forward every message to the upstream verbatim unless it is a `tools/call`
request or a `tools/list` / `tools/call` response:

- stdio: `src/proxy/stdio-proxy.ts` — `handleClientMessage` gates only
  `req.method === 'tools/call'` (line 180); everything else falls through to
  `this.upstream.stdin.write(serializeMessage(msg))` (line 403). Response side
  inspects `pending.method === 'tools/list'` (line 417) and
  `tools/call` (line 428); all other responses are written back untouched.
- SSE: `src/proxy/sse-server.ts` — same shape (`tools/call` at line 489,
  `tools/list` response at 739, `tools/call` response at 749).
- Message framing: `src/proxy/message.ts` — newline-delimited JSON; `isRequest`
  is `'method' in msg && 'id' in msg` (line 38).

Consequences that matter for this audit:

1. **vedis never parses the protocol handshake.** `grep -riE
   "initialize|protocolVersion|negotiat" src/` returns nothing outside
   `src/landing.ts` (marketing copy). An `initialize` request, a
   `server/discover` request, or a per-request `_meta` block simply passes
   through — vedis neither breaks them nor enforces anything about them.
2. **vedis never reads or writes MCP HTTP headers.** `grep -rn
   "Mcp-Session-Id|Mcp-Method|Mcp-Name|Last-Event-ID" src/` → zero hits.
3. **vedis's own SSE server implements the legacy HTTP+SSE transport** —
   `GET /sse` (line 170) + `POST /message?sessionId=` (line 176), session id
   delivered as an `endpoint` event (line 407), `text/event-stream` (line 399).
   That is exactly the transport 2026-07-28 marks Deprecated (SEP-2596).
4. **vedis's error codes are safe.** vedis uses `-32000` (rate), `-32001`
   (policy), `-32002` (scanner), `-32003` (brain), `-32004` (pinning),
   `-32005` (canary), `-32006` (classifier). The new spec reserves `-32020` to
   `-32099` for itself and grandfathers `-32000` to `-32019` as
   implementation-defined. No collision.

## Per-change verdicts

Verdict key: **PASS** = passes through vedis untouched, nothing to do ·
**N/A** = vedis is not the role the change applies to · **GAP** = vedis does
not (yet) do something a security proxy on this transport should ·
**OK** = already correct by construction.

### Major changes

| # | Spec change | Verdict | Evidence / what a fix takes |
|---|---|---|---|
| 1 | `Mcp-Session-Id` removed; sessions gone from Streamable HTTP (SEP-2567) | PASS (client side) / GAP (server side) | vedis never used `Mcp-Session-Id` (grep: zero hits), so client-side it is free. But vedis's *own* SSE server is session-stateful (`sessionId` → `sessions` Map, `sse-server.ts:388,459-461`): a 2026-07-28-only client that doesn't speak legacy HTTP+SSE cannot connect at all. Fix = implement the Streamable HTTP transport (single MCP endpoint, POST-only) as an alternative `serve` mode: ~1 new file + route table in `sse-server.ts`, medium. |
| 2 | Stateless core: handshake removed; version/capabilities/info in per-request `_meta`; `UnsupportedProtocolVersionError` (SEP-2575) | PASS | `_meta` rides inside the JSON-RPC body, which vedis forwards byte-for-byte for non-`tools/call` methods (`stdio-proxy.ts:403`). vedis never inspects `protocolVersion` (grep), so per-request versioning passes through. Nothing to do for passthrough; see GAP row 4 for the header half. |
| 3 | `server/discover` (servers MUST implement, clients MAY call); `ping`, `logging/setLevel`, `notifications/roots/list_changed` removed | PASS | Unknown-to-vedis methods are not special: they skip the `tools/call` branch and are forwarded (`stdio-proxy.ts:180,403`). A `server/discover` request traverses vedis untouched. Note: vedis's *own* server answers unknown paths with HTTP 404 JSON (`sse-server.ts:236-238`) only on the legacy HTTP surface; JSON-RPC-level `server/discover` would reach the upstream, which is correct proxy behavior. |
| 4 | `Mcp-Method` + `Mcp-Name` required HTTP headers, server MUST validate vs body (SEP-2243) | GAP (server side) / PASS (passthrough) | vedis reads none of these headers (grep: zero hits). As a *passthrough in front of a 2026-07-28 Streamable-HTTP upstream*, vedis would strip nothing but also send nothing: it POSTs JSON-RPC to `upstream.url` without MCP headers, so a strict upstream would 400 every request. As a *server*, its legacy `/message` surface has no such headers by design. Fix = header injection + validation in the (not yet existing) Streamable-HTTP client/server mode; ~1 day, and it lands together with fix 1. |
| 5 | `GET /sse` + `Last-Event-ID` resumability removed; `resources subscribe/unsubscribe` → `subscriptions/listen` | PASS (passthrough) / GAP (server side) | stdio has no SSE; the SSE server ignores `Last-Event-ID` entirely (grep: zero hits) — fine while clients are legacy, fatal for clients that only speak the new transport (same root gap as row 1). |
| 6 | Tasks → `io.modelcontextprotocol/tasks` extension; polling `tasks/get` | PASS | Method-agnostic forwarding; vedis never special-cased tasks (they postdate it). |
| 7 | MRTR replaces server-initiated requests; `InputRequiredResult` (SEP-2322) | PASS | MRTR results are ordinary responses with `resultType: "input_required"`; vedis's response pipeline only rewrites `tools/call` results it deliberately blocks (`stdio-proxy.ts:428+`), and a blocked result is replaced with a JSON-RPC *error*, not a mutated result — so no risk of clobbering `resultType`. One caution for the future: any response rewrite must preserve unknown result fields (current rewrites `delete resp.result` then set `resp.error`, which is compatible). |
| 8 | `resultType` required on all results | PASS | vedis never constructs MCP results (only errors), so it cannot omit it. |

### Minor changes

| # | Spec change | Verdict | Evidence / fix |
|---|---|---|---|
| 1 | `extensions` capability declaration | PASS | Inside `initialize`/`server/discover` bodies — passthrough. |
| 2 | W3C Trace Context in `_meta` | PASS | `_meta` passthrough; vedis adds nothing (could later set `traceparent` for correlation — nice-to-have, not compat). |
| 3 | `tools/list` ordering guidance | PASS | The changelog lists this clarification without a SEP number. Pinning hashes per-tool definitions and re-emits the same array order (`pinning.ts` `inspectToolList` ← `stdio-proxy.ts:417`); it never re-sorts, so it can't introduce nondeterminism. |
| 4 | `Mcp-Param-{Name}` headers from `x-mcp-header` annotations, Base64 sentinel encoding | GAP (only if/when vedis gains Streamable HTTP) | Same file as fix 1. vedis's argument-inspection gates (canary/classifier) read the JSON body, so they are unaffected; only header *emission* is missing. |
| 5 | Cacheable Result: `ttlMs`, `cacheScope` required on list/read results (SEP-2549) | PASS | Fields live in upstream results; vedis's `tools/list` rewrite spreads the original result object and replaces only the `tools` array (`pinning.ts:514`), so sibling fields survive. A *caching* proxy would have to honor `ttlMs`; vedis doesn't cache, so nothing to do. |
| 6 | Resource-not-found error code unified to `-32602` | PASS | vedis never synthesizes that error. |
| 7 | RFC 9207 `iss` validation; `application_type` in DCR; credentials keyed by issuer | N/A | vedis performs no OAuth — it is not an MCP client in the authorization sense. If vedis ever gains OAuth upstream auth, note the new issuer-binding rule. |
| 8 | JSON Schema 2020-12 dialect for `inputSchema`/`outputSchema`; `structuredContent` allows any JSON value (SEP-2106) | PASS | The 2020-12 keywords apply to the schema fields, not to `structuredContent` itself, which is unconstrained JSON. vedis treats `inputSchema` as opaque JSON inside `tools/list`; pinning hashes its canonical form (`pinning.ts` `toolDefinitionHash` over `canonicalJson`), which is dialect-agnostic. `$ref` bodies still hash correctly because hashing is over the serialized definition as served. |
| 9 | Error-code partition (`-32000..-32019` implementation-defined, `-32020..-32099` spec-reserved) | OK | vedis's `-32000..-32006` all sit in the grandfathered band (see frame §4). Keep future codes ≤ `-32019`. |
| 10 | `HeaderMismatch` `-32020`, `MissingRequiredClientCapability` `-32021`, `UnsupportedProtocolVersion` `-32022` | PASS | Spec-side codes; vedis never emits them. If vedis gains Streamable HTTP it should *detect* upstream `-32020` and surface it (today it would just forward it — acceptable). |
| 11 | `IncludeContext` deprecation | N/A | Client-side SDK concept. |
| 12 | Elicitation `notifications/elicitation/complete` removed | PASS | Notification passthrough (`message.ts` `isNotification`); vedis never intercepted it. |

### Deprecations

| # | Spec change | Verdict | Evidence |
|---|---|---|---|
| 1 | Roots, Sampling, Logging deprecated (SEP-2577) | PASS | vedis never implemented them; passthrough keeps them working until upstreams drop them. |
| 2 | HTTP+SSE transport deprecated (SEP-2596) | **GAP — the headline finding** | vedis `serve` *is* the deprecated transport: `GET /sse` (`sse-server.ts:170`), `POST /message?sessionId=` (176), `endpoint` event (407). It keeps working (deprecated ≠ removed) but every new client will implement Streamable HTTP first and legacy HTTP+SSE only "for backwards compatibility with older servers" — vedis is now one of those older servers. |
| 3 | Streamable HTTP clarifications: client `Accept` must list `application/json` and `text/event-stream` ("Sending Messages"); notification → `202 Accepted`; unimplemented method → `404` + JSON-RPC `-32601` ("Request Metadata → Protocol Version Header"); `405 Method Not Allowed` for GET/DELETE on the MCP endpoint ("Backward Compatibility → Earlier Streamable HTTP Revisions") | GAP (server side) | All four re-derived from the Streamable HTTP page sections named in the left column. vedis's server returns HTTP 404 + `{"error":"Not found"}` for unknown paths (`sse-server.ts:236-238`) and 404 "Session not found" for unknown sessions (459-461) — plain HTTP errors, not JSON-RPC `-32601`/`-32020` envelopes. Only matters once vedis claims Streamable HTTP compliance. |
| 4 | **Dynamic Client Registration deprecated → Client ID Metadata Documents** (tracked as PR #2858) | N/A (today) | vedis has no OAuth client role at all (no authorization code anywhere in `src/`). The research note's CIMDS claim is **confirmed**: the client-registration page carries an explicit warning — "Dynamic Client Registration is deprecated. New implementations should use Client ID Metadata Documents instead" — and CIMDS is the default path (`client_id_metadata_document_supported` advertisement). When vedis ever authenticates to remote MCP servers, it must present an HTTPS-URL client_id with a hosted metadata document, not DCR. |

## What vedis does *for* a 2026-07-28 world, already

The security features are all **method-body** features, which is exactly the
layer the stateless core preserves:

- Gates fire on `tools/call` bodies (`stdio-proxy.ts:180-352`,
  `sse-server.ts:489+`): pinning `-32004`, canary `-32005`, classifier
  `-32006`, policy `-32001`, scanner `-32002`, brain `-32003`.
- Response inspection on `tools/call` / `tools/list` results
  (`stdio-proxy.ts:417-508`, `sse-server.ts:739-830`).
- Per-request `_meta` (new version/capabilities/info location) flows through
  untouched, so a 2026-07-28 client + 2026-07-28 upstream behind vedis on
  **stdio** work today with zero vedis changes.

## Priority fix list (if we want "MCP 2026-07-28 ready" on the roadmap)

1. **Streamable HTTP server mode for `serve`** (rows 1/2/3-deprecations):
   single MCP endpoint, POST-only, JSON-RPC error envelopes, `Accept`
   handling, `MCP-Protocol-Version` ↔ `_meta` consistency check. This is the
   only change that affects whether new clients can connect at all. Estimate:
   one focused PR; `sse-server.ts` grows a second route family, or a new
   `src/proxy/streamable-server.ts` reusing the same gate pipeline (the gates
   are already transport-independent — they operate on parsed messages).
2. **Streamable HTTP *client* mode for `upstream.url`** (rows 4 + `Mcp-Param-`):
   emit `Mcp-Method`/`Mcp-Name`/`MCP-Protocol-Version` headers, validate
   upstream responses. Needed before vedis can front a strict 2026-07-28
   remote server.
3. **`_meta` awareness in the audit layer** (cheap, high security value):
   record `io.modelcontextprotocol/protocolVersion` and `clientInfo` per call
   in the ingest record (`src/proxy/ingest-record.ts`) — with the handshake
   gone, per-request client identity is the attribution signal a security
   proxy gets when the client sends it (`clientInfo` is SHOULD, not MUST), and
   today vedis attributes nothing.
4. **Keep new error codes ≤ `-32019`** (row 9-minor) — a one-line convention
   note, already true.

## Non-goals of this audit

- Live behavioural baselining (unusual tool-call patterns, response-size
  anomalies) — explicitly out of scope per the brief.
- OAuth/CIMDS implementation — vedis has no client-side OAuth to migrate.
