# Data model, recovery and retention

The executable definitions are [kscore/schema.py](../kscore/schema.py), [migrate.py](../kscore/migrate.py) and [store.py](../kscore/store.py). The SQLAlchemy schema is version **1**. Application times are epoch seconds; PostgreSQL stores actual UTC-aware timestamps and JSONB. SQLite is only for the isolated demo and tests. There is no SQLite fallback for a failing production database.

## Storage layout

| Data | Key and purpose |
|---|---|
| `ks_schema` | Migration marker. Runtime requires a supported version, not just a successful TCP connection. |
| `event_receipts` | Globally unique event ID and arrival time, independent of the time partition. |
| `events` | Hypertable, `(id,timestamp)`; node, namespace, pod, container, type, source and validated `raw_data`. One-hour chunks. Raw does not mean arbitrary packet data. |
| `threat_samples` | Append-time analytical sample with technique, namespace and severity. One-day chunks. Mutable alert status is not stored here. |
| `pod_inventory` | Pod UID, node, namespace, workload and maximum last seen time. This is an observed inventory, not a full Kubernetes inventory. |
| `profiles` | Name hash, family, revision, per-family version, created/updated values and bounded baseline/current data. Family + version unique. |
| `runtime` | Instance hash → sequence windows, distinct counts, rule digest, last update. Not shared across container restarts. |
| `threats` | Unique event → finding UUID, severity, technique, source, pod identity, notes, triage status, chosen action and outcome. `finding` contains signal/chain/mitigation context. |
| `alert_dedup`, `suppression` | Short-lived fingerprints by pod and 30-second event-time bucket, or explicit workload/image/finding suppressions with owner and expiry. |
| `rules` | API and projected CRD rule bodies by ID, version and source. File defaults stay on the read-only rule mount. |
| `mutation_log` | `(actor,key)` → operation, request digest, target, timestamp and result. Duplicate matching requests reuse the result. A mismatch is a conflict. |
| `alert_changes` | Ordered WebSocket notification cursor, kind and bounded summary. A transaction-scoped lock serializes cursor allocation through commit. |
| `response_jobs`, `responses` | Leased work, progress, trace context, manual request and final status. One result per job, including `success` and `rollback_info`. |
| `pod_state`, `blocked_images` | Decaying escalation/cooldown per pod; explicit exact image reference blocks with originating threat and time. |

## Schema lifecycle

`deploy/database/10-runtime.sh` runs once during initialization of a fresh database volume. It creates `ks_runtime` without superuser, database-creation or role-creation rights. The migration Job uses `ks_owner` for extension, schema, hypertables and grants. It serializes migration with a PostgreSQL advisory transaction lock. The runtime role can read the schema marker and use the application tables and change sequence; it does not own the schema. The bundled product shares that role across backends. A high-assurance deployment needs service-specific roles, monitoring of privileged changes and independent immutable audit storage.

The demo initializes a single-writer SQLite database. The default isolated adapter tests use ordinary PostgreSQL. Set `KS_TEST_TIMESCALE=yes` on a test host with a compatible extension to repeat that integration with actual hypertables, chunk checks, normal fsync and Redis AOF. This is a fresh initialization, not an upgrade trial. Before version changes, create an encrypted backup with the matching extension versions, restore it separately, run migration twice, check role grants, compare row counts and rehearse a compatible rollback. A Helm rollback is not a schema rollback. Do not assume `create_all` migrates existing columns. Add an explicit migration for any incompatible change.

## Transactions and replay

1. Claim event IDs in sorted order with `ON CONFLICT DO NOTHING RETURNING`. Ignore already claimed IDs. An ID is immutable; retries must preserve both ID and content.
2. In one transaction insert fresh event rows, update inventory, acquire family locks in stable order and read/modify/save the profile and instance state. A new profile version is allocated only under that family lock.
3. Check suppression and SQL dedup, then insert alerts, samples, durable jobs and change records. On exception the receipt is rolled back with the data. A Redis fingerprint is a hint, checked against SQL, not a second authority.
4. ACK/delete the Redis entry after the worker returns. A lost receipt can cause replay; the retained SQL receipt prevents a second logical application. Do not truncate receipts separately. A stale claim in an external workflow is not equivalent to an unprocessed stream frame.

Redis keys are scoped under `ks:`: shard streams/leases and error counts, `dead`, short-lived `seen:` hints (90 s), `summary:` snapshots (3 s), expiring `rate:` counters and hashed opaque `session:` IDs. Redis is security-sensitive state: restrict clients, use encryption and prohibit arbitrary writes. This implementation requires a single logical Redis primary, not arbitrary hash-slot distribution. A node loss can invalidate sessions and lose unreplicated AOF writes. Monitor persistence and restore/replay procedures.

## Retention and operational controls

An hourly maintenance pass uses an advisory lock. Raw event retention defaults to seven days (`RETENTION_DAYS` 1–365); receipts remain one extra day. Stale runtime, escalation state, alert changes and dedup markers age out after a day, suppressions at their own expiry and inventory after 31 days. Changing runtime retention changes which retries remain idempotent. Threats, threat samples, rule and mutation history, profile versions, jobs, evidence and blocked images need separate operator retention and legal-hold policies; they are **not** automatically deleted with raw events. Large SQL deletes need monitoring and a site-specific chunk/partition policy. Back up the ledger and evidence consistently. Do not delete response or blocklist rows to clear dashboard badges.

Snapshots are size-bounded event metadata with optional redacted log text. A secure temporary file is flushed then linked without overwriting an existing file; an identical retry is accepted by checksum. An optional encrypted conditional S3 write compares existing SHA-256 metadata on ambiguous outcomes. A stored checksum is not a signed chain of custody. Use least-privilege credentials, encrypted volumes, write-once retention, independent audit logs and controlled export. Protect evidence and backups as sensitive data.
