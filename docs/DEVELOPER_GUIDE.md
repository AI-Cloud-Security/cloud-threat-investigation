# Developer guide

## Scope and setup

Version 0.4.0 implements the complete local analyst journey (import, review, assessment, evidence revision, response preview/approval, external outcome recording, closure and export) plus AWS CloudTrail, Azure, Google Cloud and OCSF import adapters, MITRE ATT&CK context, separation-of-duties policies, a SIEM summary export, a container image, a model-agnostic attribution module and live connections to AWS, Azure and Google Cloud. Automatic cloud execution, managed keys, trusted time and enterprise access control remain extension work.

Use Python 3.12 or newer. Run `python bootstrap.py --setup-only`, select `.venv` in VS Code, and use `run.py` for launch and checks. No editable install or frontend build is required. `cloud-threat-investigation.code-workspace` and `.vscode/` provide editor settings, tasks and launch profiles.

## Package boundaries

| Package or module | Responsibility |
|---|---|
| `app.py` | Startup, workspace path, bind address, allowed hosts, AI assistant options and process lifecycle |
| `adapters/` | CloudTrail, Azure, Google Cloud and OCSF conversion to normalized records; `convert` CLI |
| `connectors/` | Live AWS (S3 + SQS), Azure (Event Hubs) and Google Cloud (Pub/Sub) connectors, connection registry and checkpoints, sync service and scheduler; `connections` CLI |
| `workflow/imports.py` | File limits, CSV/JSONL/JSON contracts, grouping and default-deny policy |
| `workflow/store.py` | Transactional case state, transition invariants, revision storage and signed events |
| `workflow/crypto.py` | Workspace key lifecycle and canonical Ed25519 documents |
| `workflow/exports.py` | Portable archive, signed report/manifest and offline verifier |
| `core/validation.py` | Strict parsing, normalized event fields and finite capability schema |
| `core/scoring.py` | Feature profile, point score and constrained action enumeration |
| `core/attribution.py` | Model-agnostic contributions for linear, logistic and tree-ensemble models; `explain` CLI |
| `core/techniques.py` | MITRE ATT&CK context per indicator (display and report only, outside the signed graph) |
| `core/behaviour.py` | Behaviour baselines against a principal's earlier events (read-time context, outside the signed graph) |
| `ai/assistant.py` | Optional AI triage summaries: payload bounds, identifier masking, prompt, response schema and validation, error mapping; `ClaudeProvider` (Messages API) and `OpenAIProvider` (Responses API) |
| `core/canonical.py` | Restricted canonical encoding, SHA-256 and short identifiers |
| `core/provenance.py` | Content-addressed dependency graph |
| `core/signing.py` | Evidence bundle signatures and graph integrity verification |
| `core/evidence.py` | Standalone single-bundle engineering CLI |
| `web/application.py` | HTTP routes, origin/token checks, request bounds and response headers |
| `web/templates/`, `web/static/` | HTML, CSS and JavaScript controller |

## Record and scoring contract

| Field | Type | Meaning |
|---|---|---|
| tenant | Nonempty string | Tenant boundary |
| event_id | Nonempty string | Source identity scoped to tenant |
| timestamp | Timezone-aware ISO string | Source time retained as supplied |
| principal | Nonempty string | Identity performing the activity |
| resource | Nonempty string | Resource being investigated |
| action | Nonempty string | Observed operation |
| public_access | Integer 0 or 1 | Supplied public-access indicator |
| unusual_region | Integer 0 or 1 | Supplied region indicator |
| large_read | Integer 0 or 1 | Supplied volume indicator |

JSONL preserves record bytes excluding line separators and an initial BOM. CSV and JSON-container records are canonicalized; JSON uses `{"events":[...]}`. Each record is limited to 1 MiB, each upload to 16 MiB and 10000 records. The original file digest is included in import history. Additional evidence must remain within the selected incident; old IDs cannot be assigned conflicting bytes.

Grouping uses `(tenant, principal, resource)`. Exact initial evidence-root reimports reuse the case, including a closed case. Changed datasets imported through the import dialog create separate cases; use the selected investigation's Evidence tab to extend an existing investigation. A policy has tenant, version and capability edges; a supplied policy must match every group, so multi-tenant files should be imported without policy or split by tenant.

The configured score is `10 + 35*public_access + 20*unusual_region + 30*large_read`; threshold 70. Indicators aggregate by maximum across source records. They are not inferred from logs. Exact coefficient contributions explain the arithmetic, not causation or empirical detection quality.

The finite actions are `disable_public_access` (sets its indicator to 0, relative cost 1) and `limit_read_volume` (sets its indicator to 0, relative cost 2). Candidates require a matching principal/resource/action capability. The core recommendation chooses the minimum-cost feasible candidate below threshold within this action space; the dashboard exposes permitted previews with their below-threshold flag. Every preview has `applied:false`. A lower hypothetical score does not establish a successful real-world response.

## State and concurrency

SQLite schema version 1 stores cases, observations, revisions, previews, history and schema metadata. Commands run under `BEGIN IMMEDIATE` and foreign-key checks; failed changes roll back. Reads verify signed state and current evidence. Revision/history UPDATE and DELETE are blocked through triggers. These are local controls, not WORM storage.

Every mutation requires `actor` and integer `version`; import requires actor but no case version. A successful case command increments version and signs an event containing its resulting state, sequence, previous-event hash and action data. Notes also advance the version. Current state must match the last signed history event.

| Transition | Preconditions and result |
|---|---|
| assess | Open case without current approval; expected, needs_evidence or threat plus rationale |
| add evidence/policy | Open case; new evidence root; append revision and reset current assessment/approval/outcome |
| preview | Suspected threat without approval; exact permitted action combination; sign root/revision-bound preview |
| approve | Current suspected threat; stored preview belongs to case and current root/revision; with `separation_of_duties`, approver differs from the latest assessor (case-insensitive) |
| record external outcome | Current approval, no prior current outcome; completed/failed/not_applied plus reference and note |
| close expected | Assessment is expected |
| close resolved | Assessment is threat and approved external outcome is completed |
| close escalated | Assessment is threat and escalation reference is nonempty |
| mutate closed case | Rejected; export and review remain available |

A stale client receives HTTP 409. New evidence keeps previous roots and all prior decisions in signed history while invalidating the current approval/outcome. The application does not dispatch provider jobs or claim provider execution. Case-version checks support multiple local browser tabs, not authenticated multi-user access.

## HTTP contract

All routes bind to loopback. GETs do not mutate investigation state. POSTs require `Content-Type: application/json`, `X-Workspace-Token` from the current HTML meta tag, a same-origin Origin when provided, actor and command fields. Request bodies are limited to 24 MiB including base64 overhead. Uploaded `content` is base64, `format` is jsonl/csv/json/cloudtrail/azure/gcp/ocsf; `policy` is an optional JSON object; `adapter_settings` is an optional object accepted only for provider formats. Missing policy grants no capabilities.

| Method and path | Purpose and principal payload fields |
|---|---|
| GET / | Workspace HTML with process request token |
| GET /health | Process liveness |
| GET /api/workspace | Verified case summaries (with `behaviour_notable` counts), signing fingerprint and AI assistant status (`ai.enabled`, default `ai.provider` and `ai.model`, `ai.redact`, and `ai.providers` with each provider's id, label and model) |
| GET /api/connections | Connections with health, totals and checkpoints, provider names and installed SDKs |
| POST /api/connections | actor, connection definition; create |
| POST /api/connections/{id} | actor, connection definition; update (a changed source resets the checkpoint) |
| POST /api/connections/{id}/sync, /test, /enable, /disable, /delete | actor; sync returns created/updated counts and rejected payloads |
| GET /api/summary.jsonl | One `investigation-summary-v1` row per case for SIEM or ticketing ingestion |
| GET /api/cases/{id} | Verified case, evidence, options, history, revision summaries and `behaviour` context |
| GET /api/cases/{id}/export | Signed investigation ZIP |
| GET /api/public-key | Raw 32-byte public key |
| GET /api/template.csv | Normalized CSV template |
| GET /api/example-policy | Policy matching the CSV template |
| POST /api/import | filename, format, content, optional policy, optional adapter_settings, actor |
| POST /api/examples | actor; optional dataset `normalized` (default, three cases) or `cloudtrail`, `azure`, `gcp` (converted provider samples) |
| POST /api/cases/{id}/assessment | version, actor, assessment, rationale, optional `ai_assisted` {model, generated_at, optional provider} |
| POST /api/cases/{id}/ai-summary | actor, optional refresh, optional provider (`claude` or `openai`); returns the AI triage summary with `provider`, `provider_label` and `model` (409 when the assistant is off, 502 when the AI service fails) |
| POST /api/cases/{id}/note | version, actor, note |
| POST /api/cases/{id}/evidence | version, actor, optional content/format/policy, reason |
| POST /api/cases/{id}/preview | version, actor, actions array |
| POST /api/cases/{id}/approve | version, actor, preview_id, rationale |
| POST /api/cases/{id}/execution | version, actor, outcome, reference, note |
| POST /api/cases/{id}/close | version, actor, disposition, note, reference when escalating |

Unknown routes return 404, invalid Host 421, failed token/origin checks 403, unsupported request encoding 415, excessive bodies 413, stale/forbidden transitions 409 and validation errors 422. Unexpected internal errors return a generic 500 and log locally. No API route executes a cloud change. `/health` is liveness, not an exhaustive database integrity check.

## Evidence and archive verification

Graph nodes contain kind, data and sorted parent hashes. Raw nodes retain base64 record bytes plus their byte digest. Normalized nodes reference raw nodes; features reference normalized nodes; decisions and attributions bind the feature/model path; counterfactuals also bind policy. The evidence root joins explanation paths. The short reference is a convenience prefix with checksum; the full SHA-256 root is authoritative.

Canonical encoding sorts ASCII object keys, emits compact UTF-8 JSON, preserves arrays and permits integers. It is a restricted project encoding, not RFC 8785. Cross-language vectors and independent replay remain future work.

The workspace signs every evidence revision and workflow event using its persistent local Ed25519 key. Timestamps use the untrusted host clock. Export creates a signed report binding current state/root/history tip, all revisions and activity, a readable report, original records and policy. The signed file manifest covers the complete archive file set except itself. Offline verification requires a separately selected key and checks file bounds/hashes, signatures, graph integrity, all revisions and report/history consistency.

Verification does not replay the detector, prove source truth, authenticate the analyst or reconcile a cloud change. A complete older workspace snapshot may still verify; there is no external freshness checkpoint. See SECURITY.md for key custody and rollback limits.

## Checks and packaging

```bash
python run.py test
python run.py check
python scripts/check_repository.py
python -m compileall -q src tests scripts
node --check src/cloud_threat/web/static/workspace.js
node scripts/ui_checks.mjs
python -m pip install ruff==0.17.6 && ruff check src tests scripts run.py bootstrap.py
python -m pip install -r requirements-connectors.txt "moto[s3,sqs]==5.2.6" && python -m unittest -v tests.test_connectors
python -m pip install build
python -m build
```

The JavaScript controller harness requires Node.js 22 or newer (CI uses Node.js 24) and uses its standard library only. It drives UI handlers against a real temporary Python HTTP workspace. It checks rendered content and state transitions with a small DOM substitute; browser layout, native form behavior and assistive-technology conformance still require browser testing. Node is optional for users running the application.

CI is configured for Windows/Linux and Python 3.12 to 3.15, the Node controller check, a connector job with the real provider SDKs and moto on Python 3.12 and 3.15, and a container build. Local checks do not establish that the remote matrix passed. Validate an installed wheel outside the source checkout and confirm HTML/CSS/JS and included resources are packaged. Keep private workspace files out of wheel, sdist, ZIP and git. The project is released under the MIT License.

## Adding a source adapter

An adapter is a function `to_record(event, config) -> dict | None` that returns a normalized record (the nine required fields plus `source_format` and `source_event`) or `None` to skip an event. Register it in `adapters/base.py`, add the format to `SUPPORTED_FORMATS`, document its indicator rules in its module docstring and in `docs/INTEGRATION_GUIDE.md`, and add tests covering every rule and a sample file under `resources/samples/`. Adapters must be deterministic: identical input and settings must produce identical bytes, so re-imports reuse cases.

## Adding a live connector

Subclass `connectors.base.Connector` and implement `create_client`, `pull(cursor, max_items)`, `acknowledge(tokens)` and `check()`. Keep all SDK calls in a thin client wrapper so tests can inject a fake, import the SDK lazily with `base.require(module, extra, package)`, and add the SDK as an optional extra in `pyproject.toml`. `pull` returns payloads with acknowledgement tokens and the proposed cursor; the service persists the cursor and acknowledges tokens only after `InvestigationStore.ingest` succeeds. Add a settings validator, register the connector in `connectors/registry.py` and `connectors/service.py`, and cover the mapping, acknowledgement, checkpoint and failure paths in `tests/test_connectors.py`.

## Attribution for other model families

`core/attribution.explain(model, features)` returns the canonical contribution format for `linear`/`additive`, `logistic` and `tree_ensemble` models, with a `complete` flag confirming that baseline plus contributions equals the output. The workspace's signed evidence currently uses the built-in additive profile; `builtin_profile()` expresses it in this format. Wiring another model family into signed evidence requires a new `model` node schema and evidence schema identifier.

## Extension work

Keep source adapters, model adapters, authorization, provider response dispatch, signing, clock and storage behind explicit contracts. A provider executor needs idempotent requests, status reconciliation, failure handling and independently checked postconditions before replacing external attestation. Introduce authentication and authorization before any network exposure or multi-user operation. Evaluate detector quality, analyst outcomes and operational impact separately from integrity and workflow tests.
