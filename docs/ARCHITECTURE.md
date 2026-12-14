# Architecture and delivery guarantees

Read the [system diagram](../README.md#how-it-works) and [data model](DATABASE.md) together. A sensor event, an alert, a response request, and confirmation of real-world containment are **different facts**. The API never interprets receiving the first as proof of the last.

## Boundaries

1. **Node.** The agent is the only workload needing host PID/network, BPF capabilities or host directories. Its service account can list pods. It queries only its own node using a paged field selector; RBAC does not restrict that permission to one node. It never runs an executable in another pod or opens a container runtime socket.
2. **Collection.** mTLS authenticates a sensor or a separate test client. The receiver checks timestamps, IDs, counts, bytes, typed fields and the reserved fixture namespace before touching the queue. The bundled sensor certificate is shared; it does **not** attest individual nodes. Add per-node identity and server-side workload attestation before treating host data as trustworthy in a multi-tenant deployment.
3. **Decision.** Redis Streams distributes work. PostgreSQL is authoritative for receipts, baseline and temporal state, rules published through the API, detections, triage and response jobs. Changes reach the dashboard via a durable SQL change feed. No process-local queue is the sole record of a committed action.
4. **Control.** The API has TokenReview permission, not permission to change workloads. Only the response service account can be enrolled for workload write access. The controller applies a second set of gates independently of the dashboard. A compromised storage identity remains high impact; split runtime roles and isolate data services for your environment.
5. **Presentation.** The same static React bundle runs under Nginx in the lab and Kubernetes, or the gateway in the isolated demo. Client state cannot grant privileges. The server decides what each request may do.

## Collection pipeline

`agent/pkg/ebpf/syscall_monitor.bpf.c` includes the process, network and file programs in a single object; shared maps correlate socket descriptors and syscall exits. The `sched` tracepoints cover fork, successful exec and exit. The syscall entry path covers process launches, file and network operations, tracing, privilege and namespace events. `cap_capable` reports a **check** rather than a grant. Calls observed at entry are attempts, not necessarily successful accesses. `openat` with create flags is classified as creation. Socket metadata and address visibility depend on which operation supplied the peer. DNS extraction is limited to recognized question prefixes, uncompressed labels and at most three suffix labels. No TLS payload inspection or DNS-over-HTTPS decoding is claimed.

The user-space bridge uses an 8 MiB ring on 5.8+ and a perf map on 5.4–5.7, with a distinct legacy helper build. Sampled read/write and capability paths default to 1/64. Per-node inventory refreshes about every 10 seconds and fails closed after a minute without a usable inventory. Unknown cgroups are dropped. Cgroup v2 maps kernel IDs to workload directories and emits CPU cores, memory bytes and IO bytes/s from counters. Cgroup v1 uses a more expensive `/proc` identity fallback without equivalent resource metrics. Remote peers are named only when the node-local inventory can map their IP. Descriptor-to-path resolution is best effort, race-prone and subject to permissions. Labels are bounded and token/secret-like keys are omitted, but metadata can still contain sensitive information.

Batches contain at most 128 records. The exporter drains a 16,384-record queue at a 100 ms cadence or on size/record limits. Four bounded attempts reuse batch and event IDs, with backoff. A receipt must contain the correct ID and count. Overflow, invalid records, exhausted delivery and agent restarts can lose samples: the queue is not a disk spool. An mTLS gRPC receipt acknowledges **Redis enqueue**, not SQL commit or storage on multiple nodes. Redis AOF `everysec` and a single-node deployment have a nonzero loss window.

```mermaid
sequenceDiagram
    participant A as Agent
    participant R as Receiver
    participant Q as Redis Streams
    participant W as Detection worker
    participant D as PostgreSQL
    participant C as Controller
    participant K as Kubernetes
    A->>R: Batch with stable event UUIDs + traceparent
    R->>Q: Validate, shard by workload family, enqueue
    Q-->>R: Batch added
    R-->>A: Receipt with ID and count
    Q->>W: Pending entries first, otherwise new entries
    W->>D: Begin, claim new event receipts, lock profile families
    W->>D: Store event, profile, window, alerts, changes, response jobs
    D-->>W: Commit or roll back all
    W->>Q: ACK and delete only after commit
    C->>D: Claim one queued job and update cooldown
    D-->>C: Commit claim
    alt eligible live action
      C->>K: Resolve live target and validate opt-ins
      C->>D: Evidence and progress checkpoints
      C->>K: Request preconditioned changes
    else demo, fixture, held or cooldown
      C->>C: No workload mutation
    end
    C->>D: Record result or mark uncertain
```

## Queue, ordering and profile state

`kscore/streams.py` uses 16 shards by default. A BLAKE2s hash of `namespace/workload/container` selects a shard. All replicas use consumer group `detectors-v1`. A 90-second lease allows one logical consumer per shard; pending messages are drained first. At most four messages are pulled per read. The receiver refuses a shard at the configured backlog limit rather than trimming unprocessed data. The deployment uses one Redis primary; the multi-key enqueue script is not a Redis Cluster cross-slot protocol. Do not change shard count without draining the old streams. Horizontally scaling the detector cannot parallelize a single hot workload family.

Failed deliveries are retried with bounded exponential delay. On the eighth failure the original payload is copied to `ks:dead` for review. Never replay it blindly. A worker crash between SQL commit and ACK causes redelivery, not a second profile update while the receipt is retained. A failed lease check prevents a stale ACK. This is at-least-once processing within the persistence and retry boundaries, not a universal exactly-once guarantee. A valid but chronologically late event can affect correlations; no global event-time sort is promised.

A profile name hashes workload family, revision and image. A new combination receives the next SQL version under a transaction-scoped family lock. Runtime identity additionally hashes pod UID and container ID, so two replicas cannot complete one sequence. PostgreSQL owns the data; ApplicationProfile CRs are bounded projections in the platform namespace, not editable model inputs. The worker checks ownership and resource versions, at most eight dirty profiles per refresh. Projection may lag or fail without discarding the committed baseline. The CRs exclude raw model windows.

Rules execute while the 30-minute baseline is learning. A match excludes that event from the baseline and taints the corresponding feature window. Monitoring compares new observations to the frozen baseline, plus statistical and any enabled model signals. The ensemble keeps every signal and chooses the largest severity for the top-level finding. The last 20 compact events are evidence context, not a complete trace. See [rules and training](RULES.md).

## Observed response scope

The [impact view](API.md#read-only-response-impact) is intentionally independent of the work queue. The gateway reads one grouped SQL statement over `threats` and `pod_inventory`, scoped to the last five minutes, without fetching raw events, changing state, calling the Kubernetes API, counting multiple samples as replicas, or reusing partial analytics results. Inventory updates replace the identity and observation time together only for a newer sample. The estimate distinguishes the scope of a workload rollout from the neighbors on a node. It cannot confirm ownership, readiness, failover capacity or an exact image's cluster-wide use.

The demo distributes five synthetic instances per workload across different workers and refreshes their ordinary samples every two minutes. Agent data does not receive artificial refreshes. Incomplete data is a reason for investigation, not a reason to skip controller checks.

## Response semantics

| Severity | Plan | Prerequisites beyond an agent-sourced alert |
|---|---|---|
| `[0,3)` | `alert` — record, optionally notify | A configured static HTTPS webhook can receive a minimal notification even when workload mutation is off. |
| `[3,6)` | `restrict` — DNS-only egress intent, annotation, RuntimeDefault template if needed | Enrolled Pod and owning Deployment, allowlisted namespace, live identity and policy checks. A running pod's seccomp profile is immutable. |
| `[6,9)` | `quarantine` — evidence, deny ingress/egress intent, worker cordon, scale owning Deployment to zero | Additional explicit cordon permission and a managed non-control-plane node. This affects availability. |
| `[9,10]` | `terminate` — evidence, exact-image block, immediate deletion request and notification | Admission enabled, both image-block gates, and a configured incident endpoint. Not an image-digest equivalence or registry ban. |

The effective tier cap is the **lower** of deployment configuration and `ResponsePolicy`. Both the configuration and policy must contain the workload namespace. The fixed exclusions include platform and system namespaces. No fixture can become a live response. Stale events (>300 s), non-matching identities, host-namespace pods and critical priority classes cannot be treated as verified targets. The two tiers that patch Deployments also check owner UIDs, name, label and matching template image; tier 4 checks the Pod, not the Deployment. The controller verifies UID, container ID, image, node and the `kubeshield.ai/managed=true` enrollment label. JSON Patch operations use UID and resource-version tests. Isolation requests install a policy before labeling the pod. Kubernetes policies are additive: another rule can allow traffic. Cordon is not eviction; a scale request may be reverted by autoscaling or GitOps. Never rely on a requested action without checking actual effect.

A per-pod leaky count decays with a 600-second half-life. With the default threshold, three nearby low-severity events can promote a later alert to tier 2. Automatic same/lower actions enter a 180-second cooldown. A manual override is a **new request**, not an escape from enrollment, evidence or tier checks. Analyst escalation changes triage status only. Allowlisting suppresses a matched scope for 24 hours and holds unstarted automatic work on a whitelisted alert. In-flight actions cannot be recalled by changing triage status.

The controller attempts Lease renewal about every 10 seconds (duration 45 seconds) while scheduling, then claims a SQL job under row locks. External calls occur outside the claim transaction. Evidence is written before tier 3/4 actions; intermediate progress is checkpointed. `requested` means the Kubernetes API accepted requests, not that reconciliation was successful. An exception, partial external action, or abandoned running claim after five minutes produces `uncertain`; automatic replay is prohibited. A human must compare the job record, evidence checksum, audit logs and actual cluster state.

## Observability and capacity

Prometheus endpoints: agent `19100`, detector/gateway/dashboard `8080`, response controller `8090` (HTTPS with admission), temporary simulator `19101` while its Job is alive. Job completion logs are more reliable than assuming a scrape arrives before exit. Protect endpoints from untrusted networks. Track `kubeshield_probe_lost_total`, `kubeshield_agent_drops_total`, `kubeshield_agent_sent_total`, `kubeshield_events_total`, `kubeshield_alerts_total`, `kubeshield_actions_total`, `kubeshield_errors_total` and `kubeshield_work_seconds`. Also monitor pending queue depth, `ks:dead`, memory pressure, slow SQL, disk space, Lease renewal, stale claims and certificate expirations externally.

Set `OTEL_EXPORTER_OTLP_ENDPOINT` (chart `otlpEndpoint`) to an approved collector; unset disables export. Agent export → gRPC → stream delivery → detection → SQL → response job uses W3C trace context. FastAPI instrumentation covers gateway/controller HTTP requests. Forensics has a separate child span. Do not enable credential/header capture. Nginx exports lightweight readiness and connection metrics; the animated landing page sends no analytics. The stack does not bundle collectors, Grafana, a SIEM or a trace store. A load measurement is in [validation](VALIDATION.md).
