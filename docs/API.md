# API and telemetry contract

The HTTP base is `/api/v1`, with WebSocket `/ws/alerts`. [Offline OpenAPI](openapi.json) is generated without opening the runtime documentation endpoints. The HTTP schema covers request validation; the response conventions, authorization and streaming behavior below are part of the contract too. `GET /healthz`, `GET /readyz` and `GET /metrics` are management endpoints outside the public API; restrict them with network policy.

## Identity and authorization

- **Bearer clients:** set `Authorization: Bearer …`. The gateway verifies RS256 signature, issuer and audience. It requires `sub`, `iat`, `exp`, `iss`, `aud`, `email_verified: true` and an `amr` list containing `mfa`. Lifetime must be positive and at most one hour. The **server** maps `oidc:<sub>` to a role. Token-supplied roles are ignored. This is token validation, not an OIDC authorization-code redirect or a local password service.
- **Kubernetes clients:** use short-lived projected tokens with the configured audience (`kubeshield` by default). The API calls TokenReview, checks authentication, returned audience and `system:serviceaccount:…` subject, and requires an explicit server binding. The reviewed token expiry can shorten a local 60-second ceiling. Legacy non-expiring SA credentials are not supported. Removal of an SA is checked on the next bearer review, not by continuously revalidating a cached cookie.
- **Browser:** POST the bearer credential once to `/session` with `Origin` equal to the configured HTTPS origin and `X-KubeShield: console`. The server sets an opaque `__Host-ks` cookie (Secure, HttpOnly, SameSite=Strict, Path=/). Its random value is not returned in JSON; only the digest is used for the Redis lookup. Expiry is at most 15 minutes and no later than the verified token deadline. `GET /session` checks the cookie and returns authentication status, effective role, subject, expiry and environment; it does not exchange an Authorization header. `DELETE /session` revokes the record and expires the cookie. Server bindings are re-evaluated on access. The browser never needs a refresh token or a saved password.
- **Demo:** grants a synthetic admin principal on loopback. Every action remains a simulation. It does not test authorization. Use the isolated lab or the auth integration tests for that purpose.

All cookie mutations require the exact origin and console header. For authenticated API mutations other than login/logout, send a UUID `Idempotency-Key` per logical request. Retry with the **same key and same body** after checking status. Reusing it for a different request returns 409. Acknowledging an alert and requesting a response are distinct operations. Do not put tokens, notes or secrets in URLs.

## Endpoints

Roles are cumulative: viewer → analyst → admin. Reads require viewer except the session-state and management routes. Body examples are JSON.

| Method + path | Minimum | Input and result |
|---|---|---|
| `GET /session` | public | Mode, authentication, role, subject, expiry, enforcement and model flags. |
| `POST /session` | valid bearer | Browser exchange as described above. `200` plus Set-Cookie. |
| `DELETE /session` | viewer | Revoke current browser session. |
| `GET /threats` | viewer | `{total, items, page, size}`. Pages start at 1; size 1–100, default 25. |
| `GET /threats/{id}` | viewer | Full threat by UUID, metadata, technique, all signals, event context, mitigation hints, analyst notes and last 50 response records. |
| `GET /threats/{id}/impact` | viewer | Recent scope estimate for an existing threat. No writes or Kubernetes API calls. Returns `404` for an unknown UUID and `422` for invalid syntax. |
| `POST /threats/{id}/ack` | analyst | `{"notes":"Reviewed deployment change"}`. Body optional. Does not reverse a response. |
| `POST /threats/bulk` | analyst | `ids` (1–100 UUIDs), `action`, `notes`. All IDs must exist. Actions: `ack`, `escalate`, `false_positive`, `whitelist`. `whitelist` is **admin only**; all non-ack actions require a reason of at least three characters. |
| `GET /profiles` | viewer | Optional `namespace`, `limit` (1–500, default 150), `offset` (0–100000). Returns summary list. |
| `GET /profiles/{name}` | viewer | Exact `ap-…` name or workload name; optional `namespace` and `version`. An ambiguous workload returns 409. |
| `GET /profiles/{name}/compare` | viewer | Baseline vs current; `other=<name>` compares two baselines. Optional namespace. |
| `GET /attack-matrix` | viewer | Version, tactics, catalogue, `covered`, `total` and per-technique counts. A covered technique is a mapping, not proof of detection efficacy. |
| `GET /analytics` | viewer | Volume, trend buckets, severity, pod posture, targets, health, MTTD/MTTR and reviewed false-positive rate. |
| `GET /cluster/health` | viewer | Health, inventory, density, severity and posture subset. Empty inventory yields `health: null`. |
| `GET /reports/{fmt}` | analyst | `pdf` or `csv` attachment. Limit reports to a suitable time range. CSV cells are guarded against spreadsheet formulas. |
| `GET /rules` | viewer | Bundled file rules plus API and projected CR rules; includes `source` and `version`. |
| `POST /rules` | admin | Validated rule, `201` with ID/version. File names and `cr-` IDs are protected. |
| `PUT /rules/{id}` | admin | Full rule body with matching ID plus numeric `If-Match: 1` etc. Only API rules are editable here. |
| `DELETE /rules/{id}` | admin | Current numeric `If-Match` header. `409` if stale/read-only. |
| `POST /response/override` | admin | `threat_id` UUID, `action` (`alert`, `restrict`, `quarantine`, `terminate`) and `reason` (8–500 characters). `202` queues work subject to policy; does not certify completion. |

Use `hours=1..720` (default 24) and optional `namespace` on analytics, health, matrix, reports and threats. Additional threat filters: `pod`, `severity=Critical|High|Medium|Low`, `status=active|open|acknowledged|escalated|whitelisted|false_positive`, `technique`, `action`, `q` (≤100 characters, escaped substring), `sort=timestamp|severity|title` and `asc=true|false`. `active` includes `open` and `escalated`. Results use UUID tie-breaking. Concurrent changes can move rows between offset pages. Times are UTC epoch seconds; reports present UTC text.

### Try the demo without credentials

```bash
base=http://127.0.0.1:8090/api/v1
curl -fsS "$base/session"
curl -fsS "$base/threats?size=3&hours=24&severity=High"
curl -fsS "$base/profiles?limit=3"
curl -fsS "$base/cluster/health"
```

PowerShell:

```powershell
$base = 'http://127.0.0.1:8090/api/v1'
Invoke-RestMethod "$base/session"
(Invoke-RestMethod "$base/threats?size=3&hours=24&severity=High").items
Invoke-RestMethod "$base/cluster/health"
```

### Read-only response impact

`GET /api/v1/threats/{id}/impact` takes only a threat UUID. Identity fields (`namespace`, `workload`, `pod`, `node`, `source`) come from that threat, not from a caller-specified inventory search. `as_of` is UTC epoch seconds. Only UIDs last seen in the inclusive interval `[as_of − 300, as_of]` count. A late event must not overwrite newer inventory metadata. Agent and fixture neighborhoods are separated by the reserved fixture namespace.

- `workload_pods` counts recently observed UIDs sharing **both** namespace and workload name; `workload_nodes` counts distinct nodes for those UIDs and `workload_here` counts those on the original node. These are observations, not an authoritative list of controller-owned or ready replicas.
- `other_pods` counts UIDs for other workloads on that node. `other_workloads` counts their distinct namespace/workload pairs. No identities, images or labels for those neighbors are returned.
- `target_state` is `matched` only when the original pod UID, name, node, namespace and workload agree, `identity_changed` for a conflicting recent UID, or `not_seen` when that UID is absent in the window. Reusing the pod name does not restore a match. `alert_fresh` checks the alert timestamp independently; a current pod can have an old alert.

A stale or empty estimate is **not** proof of safety. The endpoint does not fetch a live Deployment, test reachability, enumerate image users, calculate traffic loss or approve action. The UI refreshes an open comparison periodically. Interaction does not post an override. To inspect a local training record from PowerShell:

```powershell
$base = 'http://127.0.0.1:8090/api/v1'
$item = (Invoke-RestMethod "$base/threats?size=1").items[0]
Invoke-RestMethod "$base/threats/$($item.id)/impact"
```

### Metrics and limits

Health is `max(0, round(100 − 5 × sum(max_active_severity_per_affected_pod ^ 1.3) / observed_pods))`. It is a workload alert heuristic, **not** a cluster compliance score. The posture categories use the worst open score per observed pod. MTTD is mean seconds from event to detection. MTTR here means mean seconds from detection to the **recorded response**, including simulations, notifications and logged decisions; it is not time to independently verified remediation. The false-positive rate is the fraction of reviewed rows explicitly marked false positive, not a population-level false-alarm probability. Summary queries cap at 20,000 threats and 20,000 pods with a `partial` indicator. Reports refuse partial data and PDFs over 2,000 rows. A summary can be cached for three seconds.

Limits: 64 KiB mutation body, eight-second body receive budget, 240 API requests/minute per apparent client outside demo (480 in demo), five login attempts per 15 minutes per apparent client, eight reports/minute per subject and 40 socket connects/minute per subject/client. Login attempts include successful ones. In production the limiter uses Redis, not a memory fallback. Proxy addresses require site-specific review. Typical errors: `400` malformed key or reason, `401` expired/unbound, `403` role/origin, `404` missing, `409` conflict, `413` too large, `422` invalid fields/condition, `429` throttled, `503` dependency unavailable or outcome unknown. After a `503` or timeout, read the resource before considering an idempotent retry. The gateway does not report internal tracebacks to clients.

## WebSocket

Connect to `wss://<same-origin>/ws/alerts` with the existing cookie. Credentials do not belong in the query string. The first packet is `{"type":"ready","cursor":123}`. Later packets contain `type`, `cursor`, `id` and optionally severity, technique, title or status. Kinds include `alert`, `triage`, `response` and `rules`. The endpoint is server-to-client only. It checks the session while polling, has bounded sends, and closes for policy/expiry (`1008`) or server failure (`1011`). On reconnect, fetch current REST state rather than assuming events from before the new cursor were delivered. The web client coalesces invalidations and reconnects with bounded exponential backoff plus jitter.

## Telemetry and admission

[telemetry.proto](../proto/telemetry.proto) defines `kubeshield.v1.Telemetry/Stream`. Each `Batch` has a UUID `id`, up to 128 UTF-8 event JSON byte strings (≤16 KiB each), and optional W3C `traceparent`. The server applies a 1 MiB frame limit. Event timestamps must fall between 300 seconds behind and 20 seconds ahead of the receiver clock. A `Receipt` echoes the batch ID and accepted count after enqueue. Repeat IDs unchanged on transport failure. A retry cannot recover an agent queue overflow. The typed event contract is in [events.py](../kscore/events.py). The simulator client is only accepted with explicit fixture mode and the reserved `ks-fixtures` namespace; the agent cannot report that namespace.

`POST /validate` is a **separate controller-only** AdmissionReview endpoint, not a console API. With opt-in TLS admission, it checks exact image references in regular, init and ephemeral containers against the persisted block list. Excluded system namespaces are listed in the chart. A fail-closed webhook can prevent pod startup when dependencies are unavailable; review and rehearse the availability impact first.
