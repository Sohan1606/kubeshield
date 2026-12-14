# Detection rules, baselines and models

The platform consumes **telemetry**; it does not execute rule text or fixture scenarios. Files under [`rules/`](../rules/) are the source of truth for the bundled rule set. A small Falco-style condition language is supported, **not a general Falco runtime**. Native Falco macros, lists, arbitrary field providers, plugins, shell output substitution and unrestricted regular expressions are not implemented.

## Authoring

A disabled metadata rule suitable for editor validation:

```yaml
- id: observe-worker-start
  rule: Reviewed worker start
  desc: Example; keep disabled until tested in an isolated lab.
  condition: evt.type = exec and proc.name = worker and k8s.ns.name = sandbox
  output: Worker process appeared in the reviewed namespace
  technique: T1059
  priority: NOTICE
  severity: 2.0
  enabled: false
```

Use one object without the surrounding YAML list for `POST /api/v1/rules`. For a `kubeshield.ai/v1` `ThreatRule`, place the rule fields under `spec`, omit `id`, and use a short DNS-label name; the detector prefixes it with `cr-`. Only API-origin rules are editable via REST. Supply a fresh `Idempotency-Key` for each change and `If-Match` equal to the version being edited. Rule creation from an alert opens a draft; review the scope, technique and severity before enabling.

- IDs match `^[a-z][a-z0-9-]{1,62}$`. The title (`rule`), `condition`, `output` and a local ATT&CK `technique` are required. Optional `severity` is finite 0–10. Without it, priorities map to EMERGENCY 10, ALERT 9, CRITICAL 8, ERROR 6, WARNING 4, NOTICE 2.5, INFORMATIONAL 1 and DEBUG 0.5.
- Supported comparisons: `=`, `==`, `!=`, `in (a, b)`, `contains`, `startswith`, `endswith`. Precedence: parentheses / `not`, then `and`, then `or`. Use JSON double quotes for spaces or an empty string. Comparisons are strings, case-sensitive except normalized DNS. Boolean strings are `true`/`false`. Output is static; no interpolation or evaluation.
- Fields: `evt.type`, `evt.verb`, `evt.arg.target`, `evt.is_read`, `evt.executable`, `evt.setid`, `evt.mount_namespace`, `proc.name`, `proc.pname`, `proc.pid`, `user.uid`, `fd.name`, `fd.rip`, `fd.rport`, `fd.l4proto`, `fd.external`, `dns.name`, `container.id`, `container.image.repository`, `container.shell_allowed`, `k8s.api_approved`, `k8s.ns.name`, `k8s.pod.name`, `k8s.sa.name`.
- `sequence` holds up to five **prior** predicates in order; `condition` is the final step. `within` is 1–300 seconds from the first step. `same_pid` requires a common process ID; `same_path` compares the final path to the preceding step. Up to 16 pending partial matches are retained per rule/instance. For a burst, use `distinct: fd.rip`, `fd.rport` or `dns.name` plus `threshold` (2–64). Counters apply only to matching rows and reset on a match.
- YAML is safe-loaded with explicit token, size and depth bounds. References, aliases, custom tags, unknown fields/operators and unmapped techniques are rejected. Conditions are capped at 1,024 characters, 180 tokens and 12 levels of negation/grouping. File size is limited to 128 KiB, the combined bundle to 256 rules. The REST catalog has a separate quota. API writes do not guarantee that all replicas have reloaded.

The detector refreshes approximately every eight seconds. The gateway refreshes file defaults on its maintenance loop. Kubernetes ConfigMap projection adds its own latency. An invalid runtime edit retains the previous valid in-memory bundle and produces an error metric; an invalid startup bundle fails startup. Changing the bundle digest resets instance correlation state on next use. Use `make render` after source changes, then `make manifests`, and update the mounted ConfigMap through the release process. A one-off live ConfigMap edit can be overwritten by a deployment. Do not give rule-writing permission to untrusted subjects: severity affects response decisions.

## Bundled mappings

| Policy ID | Technique | Score | Evidence meaning |
|---|---|---:|---|
| `shell-in-container` | T1059.004 | 6.4 | Unexpected shell executable in a non-exempt workload |
| `download-execute` | T1105 | 8.4 | Transfer client followed by executable permission change and launch of that path |
| `sensitive-file` | T1552.001 | 7.6 | Credential-path access attempt, not verified disclosure |
| `socket-shell` | T1059.004 | 9.4 | Ordered socket, descriptor and shell metadata within a process |
| `api-exec` | T1609 | 8.1 | Recognized Kubernetes command verb outside the approved SA list |
| `api-credential` | T1078 | 5.7 | API-denial record, not proof that a credential was stolen |
| `namespace-change` | T1611 | 9.6 | Mount or namespace-change indication, not proof of escape |
| `mining-traffic` | T1496 | 8.7 | Mining-related DNS or protocol marker |
| `privilege-change` | T1548.001 | 7.8 | Capability/UID/set-ID transition attempt |
| `process-trace` | T1055.008 | 4.7 | Process tracing needs review |
| `service-discovery` | T1046 | 6.7 | Unusual service-port fan-out |
| `remote-service` | T1021 | 5.2 | Administrative service connection |
| `sensitive-egress` | T1041 | 8.6 | Sensitive access near outbound connection, not verified transfer |
| `dns-fanout` | T1071.004 | 2.5 | Rapid changes in DNS suffixes |

The sensor reports attempts and partial metadata. API audit denials and protocol-specific markers such as `stratum` require an approved upstream adapter or synthetic fixture; the host agent does not parse cloud audit logs or decrypt network payloads. `detection.allowedShell` is `namespace/workload/container` and `detection.trustedApi` is `namespace/service_account`. Exceptions should be narrow, documented, time-limited and reviewed separately from alert allowlisting.

[Matrix snapshot](../detection-engine/app/mitre/matrix_data.json): ATT&CK enterprise 20.1, 48 non-deprecated native Container techniques and eight adjacent Enterprise patterns. The default mapping covers 15 of 56 catalogue entries including profile detectors. T1610 (Deploy Container) is present even when no enabled detector maps to it. Stealth/defense-impairment phases are grouped as Defense Evasion for presentation. Per-technique coverage means an enabled rule or detector has a mapping, **not** that every variant is detected. The kill-chain phase is an application interpretation of the first listed tactic. Offline re-import requires a reviewed STIX bundle, `scripts/map_attack.py` and license review.

## Learning and inference

Profiles identify a workload family + revision/image, while rolling state is tied to a pod UID and container instance. The default baseline lasts 1,800 seconds of event time. Per dimension it retains up to 160 distinct process edges, file/mode signatures, connection endpoints or DNS suffixes and records when truncated. Numeric and ephemeral path segments are normalized. Current counters reset after 512 observations; history retains 96 time buckets. Baseline vs current and successive revisions show added/removed features and normalized syscall distribution distance. Alerts do not silently retrain the frozen baseline. Workload changes need approval; initial learning can be poisoned by abnormal behavior not caught by rules.

A 32-event window advances every eight events. Its 44 features cover event frequencies, hashed adjacent-call pairs, observed tree depth, **file-name** entropy and network measures. It is not content entropy. Store up to 128 clean normal windows. After 16 such windows, a 48-tree Isolation Forest evaluates syscall frequencies and a standardized one-class SVM evaluates network features. Resource statistics use online mean/variance, EWMA and floors to avoid zero-variance instability. Missing data is not inferred to be safe. Multiple signals are retained; the highest-severity signal determines the alert and proposed response tier.

The optional CPU inference runtime implements an LSTM over the previous 12 calls, a VAE using deterministic mean reconstruction, and a two-layer graph convolution with a directed edge scorer for up to 96 workload endpoints. **Bundled weights are synthetic demonstrations**, disabled by default and rejected when real cluster inference is selected. Verification checks the model digest, call ordering, size bounds, numeric arrays and finiteness; NPZ is loaded without pickle. Hashes are not signatures: protect the manifest and weights together with authenticated provenance, read-only mounts and a controlled training pipeline.

### Offline training

Activate the Python 3.13 environment, install a compatible PyTorch CPU build corresponding to `detection-engine/requirements-train.txt` in an isolated training environment and use reviewed, chronological **normal** NDJSON conforming to `kscore/events.py`. No source path means synthetic generation. Keep actual data and derived sensitive models outside version control.

```bash
export PYTHONPATH="$PWD/detection-engine:$PWD/response-controller/app:$PWD:$PWD/attack-simulator"
make train  # synthetic output under .runtime/models, not the packaged weights
python -m app.training.data > .runtime/normal-example.ndjson
```

For separately reviewed normal data use `python -m app.training.train --input /path/to/reviewed-normal.ndjson --out .runtime/review-models` and `python -m app.training.train_isolation_forest --input /path/to/reviewed-normal.ndjson --out .runtime/reference.npz`. Individual entry points: `train_lstm`, `train_vae`, `train_gnn`. The Isolation Forest helper persists numeric reference windows and decision scores; runtime classical models fit each workload's own clean SQL windows. Do **not** pass generated fixture data as reviewed real data. Verify provenance, train/validation separation by workload and time, false positives by family, recall on independently labeled incidents, calibration, drift, per-event latency and rollback before enabling `detection.enableModels` with an approved `detection.modelClaim`.
