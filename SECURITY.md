# Security policy and deployment gates

**This project is not a guarantee against compromise.** It is a source implementation for qualification. Do not treat its example infrastructure, training scores or UI health indicator as proof that a cluster is safe. Default responses cannot change workloads. A local demo intentionally bypasses login and must remain isolated on loopback.

## Report a concern

Use your repository owner's private vulnerability reporting channel or internal security contact. Do not post kubeconfigs, keys, tokens, real telemetry, confidential screenshots or customer identifiers in a public issue. Include the version/commit, operating mode, affected component, expected versus observed behavior and an inert reproducer if possible. If credentials may have leaked, revoke/rotate first, preserve a protected audit record, and review issuer, Kubernetes and storage logs. Deleting a file in a later commit is not sufficient remediation.

## Trust boundaries and controls

| Boundary | Implemented control | Remaining work / assumption |
|---|---|---|
| Login | Verified RS256 issuer/audience/MFA/email or reviewed audience-bound service account, short sessions, rate limit | Provision real MFA/SSO and user lifecycle. No local signup, password database, password recovery or plaintext session token storage is supplied. Public-key configuration is static, not rotating JWKS discovery. |
| Browser | Secure HttpOnly SameSite cookie, strict origin and mutation header, no localStorage secrets, role checks on server, CSP, no-store API responses | Serve only over approved HTTPS origins. No bearer tokens in URLs or logging proxies. Guard trusted forwarded headers and session revocation. |
| gRPC | Mutual TLS, explicit common names, bounded batches and timestamps, separate fixture identity | Shared sensor certificates are not per-node attestation. A compromised sensor can lie about telemetry. Rotate keys, restrict issuer and network reach, and verify node/workload bindings independently. |
| Data | Typed events, SQLAlchemy bound values, application-owned schema, non-owner runtime, TTL caches and SQL receipts | Lab DB/cache links are local-network defaults without end-to-end encryption. Require encrypted transport, storage, backups, isolated roles, secrets-at-rest encryption and tested recovery in real installations. |
| Rules and models | Restricted parser, bounded correlation, known technique checks, synthetic-model gate, checksums and non-pickle arrays | Privileged rule authors influence response. Unreviewed models or training data can bias detection. Sign and attest models separately; allow only reviewed artifacts. |
| Controller | Dry-run default; environment cap AND CR policy; protected namespaces, object identity, opt-in labels, resource versions, evidence checks and uncertain-state hold | Enabling it can cause outages. Authorize changes separately. No automatic rollback of external state. CNI, autoscalers, admission availability and other controllers can change outcomes. |
| Evidence | Bounded metadata and optional redacted logs; write-once-by-name local file and optional encrypted S3 put | Redaction is best effort. Keep logs off unless approved. Use independent retention locks, signing, tightly controlled export and protected PVCs. |
| Supply chain | Hash-locked Python serving dependencies, npm/Go lock data, digest-pinned public base images, pinned workflow actions, secret-scanning hook and CI | Continuously refresh pins and advisories. Verify the actual release images and SBOMs, restrict publishing, protect branches/tags, require review and image provenance. |

## Before production

1. Review [validation gaps](docs/VALIDATION.md). Rebuild on trusted runners, execute browser, integration and Kind tests, then qualify live probes and CPU overhead under representative workloads and kernels. Test overload, storage pressure, certificate rotation, loss/replay and recovery in a disposable environment. No test is authorized to mutate production.
2. Disable fixtures. Never route the demo through public ingress. Enroll only named subjects in `KS_IDENTITIES`; use the fewest admins. Restrict `/metrics`, readiness, admission, gRPC, database and cache services to approved paths. Do not treat encryption and private routing as interchangeable.
3. Review every permission in `templates/rbac.yaml` and pod security exceptions in the Helm chart. Non-sensor workloads use non-root users, dropped capabilities, read-only roots and RuntimeDefault. The **agent is an exception**: hostPID, hostNetwork, read-only host mounts, specialized capabilities and a default Unconfined seccomp choice. Supply a narrowly reviewed Localhost seccomp profile on accredited nodes. Legacy SYS_ADMIN is very broad. Do not grant broad cluster-admin, host write mounts, runtime sockets or privileged mode to solve probe failures.
4. Replace local test secrets with managed secrets and identities. Separate the schema owner, data plane, session store, responders and notification credentials. The included shared runtime database role and Redis password are a baseline, not strict inter-service isolation. Use TLS with verified identities and HA data services. The separately provisioned Kafka quorum has internal plaintext listeners and no event integration; disable it unless an independently secured use is planned.
5. Estimate storage from observed event size, EPS, replicas and retention. Use quotas, backups, external immutable audit logs and alerting for stale profiles, drops, queue growth, blocked writes, unavailable dependencies and uncertain decisions. Configure a dedicated incident webhook that honors the idempotency key. Test egress controls and evidence access separately.
6. Start with the chart's `response.enforce: false`, `response.admission: false`, `maxTier: 1`. Keep changes off until measured false positives, approved scopes, independent response approval and rollback drills satisfy your operational policy. Treat all namespace and object opt-in labels as privileged state protected from workload owners. A malicious label alone must not enroll an untrusted workload.

## Reading an impact estimate

The Impact panel is a decision aid, not an authorization source. Sampling, late delivery, clock differences, replacement pods and sensor failure can all make the result incomplete. Check live UIDs, deployment ownership and ready replicas, service dependencies, scheduling headroom, image reuse, rollback options and controller policy independently. A viewer can compare plans without submitting one. The separate override operation requires admin credentials and all controller-side gates still apply.

## Response recovery

If a disruptive job has an unknown outcome, pause further scheduling through your change-control process. Record the threat ID, job ID, timestamps, affected object UIDs, trace ID, before/after configuration and evidence digests. Check API audit history, current labels and NetworkPolicies, Deployment generation and replica count, node scheduling, blocked image record, admission readiness, and the incident endpoint's delivery history. Reconcile with other owners before restoring a prior state. A prior cordon may predate the incident. Never undo another operator's restriction, blindly scale a workload, or delete evidence to unblock a retry. Acknowledgement does not perform rollback. Uncertain jobs require out-of-band operator reconciliation; the API intentionally refuses to repeat them.

## Secret hygiene

Generated lab material belongs under `.secrets/` and ephemeral results under `.runtime/` or `artifacts/`. Do not paste tokens into remotes, build arguments or Helm command lines. `make hooks` is opt-in after a fresh `git init` and requires Gitleaks. Check `git status`, the staged diff and `gitleaks git --pre-commit --staged --redact --no-banner` before the first push. Scan distribution archives independently; ignore rules alone do not remove already tracked data.
