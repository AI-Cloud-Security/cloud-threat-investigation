# Changelog

## Unreleased

### Added
- Behaviour baselines: each incident is compared with the same principal's earlier activity (first access to a resource, new actions, unusual hours, activity spikes). Shown on the Overview tab, flagged in the inbox and selectable with a **New behaviour** filter. Context only; not part of the signed evidence or score.
- Optional AI triage summaries with Claude (`--ai-assistant`, `[ai]` extra): summary, points of concern and of expected activity with cited event IDs, next checks, suggested conclusion and a draft rationale. Off by default; identifiers masked before sending; fixed output schema and prompt-injection safeguards; refusal fallback enabled. Assessments saved from an AI draft record the model in the signed audit trail.
- ChatGPT (OpenAI) as a second AI provider alongside Claude. A provider selector on the AI card lets analysts choose per summary (remembered in the browser); `--ai-provider` sets the default and `--openai-model` the model. ChatGPT uses the Responses API with a strict JSON schema and `store: false`; both providers share masking, prompt, schema and validation. Summaries and AI-assisted audit entries record the provider. Clear guidance when a provider has no credentials, re-checked on the next request after signing in.
- AI is visible throughout the UI: an **AI assistant: On/Off** button in the top bar opens a dialog explaining where AI is used, what is sent and how to enable it; the AI triage card sits at the top of each incident's Overview tab; AI-assisted audit entries carry a label; the workflow guide covers behaviour and AI.
- **Example AI summary:** a hand-written example for the sample incident, opened with **See an example** on the AI card or from the AI assistant dialog, shows the summary format without contacting a provider; the README includes the same example.

### Fixes
- AWS connections now honour the batch size: messages are received in rounds of up to 10 (the SQS limit) until the batch is full or the queue is empty. Previously each sync read at most 10 messages.
- An unreadable AWS queue message (not JSON, malformed, missing or inaccessible object, invalid gzip, over 16 MiB) is reported as a rejected payload and left for retry or the dead-letter queue instead of failing the whole sync.
- A sync interrupted by a service stop no longer shows as "Syncing" forever: on start, the scheduler marks it as failed with an explanation, and the next sync re-reads the unacknowledged data.
- Concurrent connector syncs can no longer open two incidents for the same tenant, principal and resource.
- Streamed events extend an open incident while it has activity (import, new events or an analyst note) within the incident window, so ongoing activity is no longer split into a new incident every window; previously the window counted from creation.
- Unexpected missing-field or type errors in API requests are logged with a traceback instead of being reported only as invalid input.

### Performance
- The scheduler syncs due connections in parallel (up to four at a time), so a slow source no longer delays the others; a connection is never synced twice concurrently. On shutdown, running syncs are given up to 30 seconds to finish.
- Incidents that passed full signature and integrity verification are not re-verified while their stored bytes are unchanged; any modification is still detected on the next read. Listing 300 incidents is about 7x faster.
- Index on tenant, principal and resource; streamed events select the incident to extend from stored state and fully verify only that incident.

### Maintenance
- Shared SQLite and clock helpers for the investigation store and connection registry.
- Ruff lint job in CI (pyflakes, syntax and bugbear rules); connector SDKs and moto pinned in `requirements-connectors.txt`.
- Signature tests assert `InvalidSignature` instead of any exception.
- Container image built from a digest-pinned base image with connector SDKs constrained to the versions tested in CI.
- GitHub Actions pinned to commit SHAs; Dependabot proposes weekly updates for pip, Actions and the base image.
- CI tests Python 3.12 to 3.15 on Windows and Linux, runs the connector tests on 3.12 and 3.15, and checks the UI on Node.js 24 (Node.js 20 reached end of life).

## 0.4.0

### Live connections
- Connector framework with at-least-once delivery: payloads are converted and stored before they are acknowledged or checkpointed; re-delivery is idempotent.
- AWS connector: CloudTrail files announced by S3 event notifications (direct, via SNS, CloudTrail SNS or EventBridge) on Amazon SQS; gzip handling with bounded decompression; digest and test events skipped; optional profile and role assumption with external ID.
- Azure connector: Azure Monitor resource logs from Event Hubs with per-partition sequence-number checkpoints; Microsoft Entra ID or a connection string from an environment variable; start from new or retained events.
- Google Cloud connector: Cloud Audit Log entries from a Pub/Sub pull subscription, acknowledged after storage.
- Streamed events extend an open or awaiting-evidence incident within a configurable window; assessed incidents are never reset. Connection name, provider, source and payload references are recorded in the signed audit trail.
- Connections page: add, edit, test, sync now, pause/resume and delete; health, last sync, totals and rejected payloads; provider setup guidance and SDK checks.
- Background scheduler (disable with `--no-connectors`) and `connections` CLI (`cloud-threat-connections`) for headless syncs.
- Optional extras `[aws]`, `[azure]`, `[gcp]` and `[connectors]`; the container image includes all connectors.
- Tests with mocked services for all providers, plus an end-to-end test of the real boto3 client against moto; a CI job runs them with the SDKs installed.

### Fixes
- The desktop sidebar background no longer shows behind content on narrow screens.

## 0.3.0

### Integration
- AWS CloudTrail, Azure Monitor (Activity Log and Storage logs), Google Cloud Audit Logs and OCSF API Activity adapters with explicit, documented indicator rules and adapter settings (expected regions, large-read threshold, public resources, principal aliases, failed-event handling). Original provider events are preserved in the signed raw evidence; settings are recorded in signed import activity.
- `convert` command (`cloud-threat-convert`) with a `--summary` preview, plus synthetic samples, settings and policies for each provider.
- Import dialog record-format selector, adapter settings upload and AWS, Azure and Google Cloud sample datasets.
- `GET /api/summary.jsonl` and an inbox download for SIEM/ticketing ingestion (`investigation-summary-v1`).
- Dockerfile and docker-compose with loopback-only publishing; `--host` and `--allowed-host` options.

### Analysis and governance
- MITRE ATT&CK technique context per case in the UI, API and exported report (outside the signed graph).
- Optional `separation_of_duties` policy flag: approval requires a different analyst than the latest assessment.
- Model-agnostic attribution module and `explain` command (`cloud-threat-explain`) for linear, logistic and tree-ensemble models with completeness checks and intervals where available.
- Report includes the short ID and indicator summary; case header shows the short ID.
- After an import, the highest-risk new incident opens first.

### Documentation
- Integration guide, evidence format specification, compliance mapping and JSON Schemas for records, policies, adapter settings and summary rows.

### Interface and maintenance
- Incidents are titled by their observed indicators (e.g. "Large data read from an unusual region"), with the principal → resource pair shown as labelled entities, in the UI, report, case state and summary export.
- Professional terminology throughout the interface, report and error messages: Overview / Evidence / Response / Audit trail tabs, consistent status, assessment, disposition and action labels, and a restructured Markdown report.
- Redesigned analyst workspace: dark navigation sidebar, light and dark themes that follow the system setting, icon set, and a workflow stepper.
- Score gauge with the alert-threshold marker, per-indicator contribution bars, and score-coloured inbox entries.
- Evidence table shows indicators as Yes/No chips; response previews show the before → after score.
- Added an SVG favicon (served at `/static/favicon.svg` and `/favicon.ico`).
- Rewrote the README for evaluators: value proposition, audiences, five-minute trial, data schema, archive contents, security model and roadmap.
- License statement made consistent with the MIT `LICENSE` file.
- Fixed two workflow tests that left SQLite connections open and failed on Windows.

## 0.2.0

- Empty persistent workspace with incident inbox, search, filters and counts.
- JSONL, CSV and JSON imports, explicit included dataset and optional capability policies.
- Analyst assessments, notes, evidence revisions and reassessment loop.
- Policy-bound response previews and approval, external outcome recording, gated closure and escalation.
- Persistent local signing identity, transactional SQLite state, signed activity chains and optimistic concurrency.
- Signed investigation archives with reports, source records, all evidence revisions and offline trusted-key verification.
- Updated VS Code launch profiles, operating guidance and full lifecycle checks.

## 0.1.0

- Modular validation, scoring, provenance, encoding and signing components.
- Local investigation dashboard with separate HTML, CSS and JavaScript assets.
- Signed evidence export, trusted-key verification and tamper checks.
- Strict JSON and capability-policy validation with bounded inputs.
- Baseline, restricted-policy and denied-policy fixtures.
- Case publication safeguards, cross-platform launchers, package metadata and CI configuration.
