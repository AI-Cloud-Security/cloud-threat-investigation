# Application architecture

<a href="images/architecture.png" title="Open the full-resolution diagram">
  <img src="images/architecture.svg" alt="Cloud Threat Investigation architecture" width="100%">
</a>

<sub>Click the diagram to open it at full resolution.</sub>

Sources are converted and validated, scored and bound into a signed evidence graph, worked through a signed case workflow, and exported as archives that can be verified offline. The sections below describe each component.

## User journey and system responsibilities

The application starts with an empty persistent workspace. Imports create incidents, analysts investigate and assess them, permission-bound response previews can be approved, external outcomes can be recorded, and closed investigations can be exported and verified independently.

```mermaid
flowchart TB
    UI["Analyst dashboard"] --> HTTP["Loopback HTTP API"]
    HTTP --> Import["Validate and group records"]
    HTTP --> Workflow["Versioned investigation workflow"]
    Import --> Core["Score and build provenance"]
    Workflow --> Core
    Workflow --> Store["SQLite cases and revisions"]
    Import --> Store
    Store --> Signing["Local signing identity"]
    Workflow --> Export["Signed investigation archive"]
    Export --> Verify["Offline trusted-key verification"]
    Store --> Behaviour["Behaviour baselines (local, read time)"]
    HTTP -. "optional, on request" .-> AI["AI triage assistant"]
    AI -. "masked incident data" .-> Claude["Claude API (Anthropic)"]
    AI -. "masked incident data" .-> OpenAI["OpenAI API (ChatGPT)"]
```

The browser, API and database share one trusted workstation. The local analyst name is a record label, not an authenticated identity. No cloud execution service sits behind a response approval: the user performs changes externally and records the outcome with a reference.

## Processing and evidence

Imports accept bounded normalized JSONL, CSV or JSON-container records. AWS CloudTrail, Azure Monitor resource logs, Google Cloud Audit Logs and OCSF API Activity exports are first converted by deterministic adapters (`adapters/`) driven by explicit settings; each converted record embeds the original provider event, which therefore becomes part of the signed raw evidence, and the settings are recorded in the signed import activity. The whole batch is validated before case writes. Records are deduplicated by tenant/event identity and grouped by tenant, principal and resource. The source-file digest is recorded in signed import activity. JSONL preserves individual record bytes excluding line separators and an initial BOM; CSV and container records receive canonical JSON representation.

For each case, feature aggregation takes the maximum supplied binary indicator across records. A versioned additive scoring profile returns points and exact coefficient contributions. The finite action evaluator checks the saved capability graph and calculates hypothetical feature changes. Original observations remain unchanged by previews.

The content-addressed graph binds raw and normalized observations, features, model profile, permission policy, decision, attribution and counterfactual result. SHA-256 identifies nodes and the evidence root. The encoding sorts ASCII object keys and permits integer numbers; it is a restricted project format rather than RFC 8785.

## Persistence and workflow invariants

| Data | Storage and invariant |
|---|---|
| Cases | Current state and policy, updated in SQLite transactions |
| Observations | Record bytes; an existing event ID cannot be replaced through the API |
| Revisions | Complete signed evidence bundle per revision; UPDATE/DELETE blocked by triggers |
| History | Signed, sequenced hash-chain events containing action details and the resulting case state |
| Response previews | Signed option bound to case, evidence root and revision |
| Signing key | Persistent raw Ed25519 private key in the private workspace directory |

Every command carries the current integer case version. Stale writes return 409. New evidence or policy creates a revision, clears the current assessment/approval/outcome and requires reassessment while preserving earlier signed records. Approval is rejected for a stale evidence root. External outcome recording requires an approval. Resolved closure requires a completed external outcome; expected closure requires an expected assessment; escalation requires a suspected-threat assessment and a reference. Closed cases reject all mutations.

Reads check current evidence, source-record bytes, the signed history chain and agreement between current state and the latest signed state. Export verification also checks every historical evidence revision. Triggers and signatures do not establish administrator-proof storage or prevent replacement with a complete older workspace snapshot.

## Signed export

A ZIP contains `bundle.json`, signed `report.json`, readable `report.md`, `history.json`, `policy.json`, `original-records.jsonl`, `public-key.bin`, all `revisions/` and a signed `manifest.json` with file hashes. Reports from open cases have `final:false`; closed-case reports have `final:true`.

The offline verifier requires a caller-selected public key. It checks archive bounds, file membership and hashes, signatures, graph integrity, history sequencing/hash links, final report/state consistency and evidence revision completeness. It never extracts arbitrary archive paths. It checks integrity under the trusted key, not telemetry truth, signer honesty, model validity or live cloud state.

## Interface and extension boundaries

The browser uses the API documented in the developer guide. It uses separate local HTML/CSS/JavaScript assets without a frontend build or external CDN. Host and Origin checks, a random process token, bounded requests, explicit routes and security headers reduce exposure within the intended local deployment.

Live connections (`connectors/`) pull provider payloads from Amazon SQS and S3, Azure Event Hubs or Google Pub/Sub, convert them with the same adapters, and store them through `InvestigationStore.ingest`. Payloads are acknowledged (SQS, Pub/Sub) or checkpointed (Event Hubs sequence numbers, kept in `connections.sqlite3`) only after storage, giving at-least-once delivery with idempotent re-delivery. Streamed events extend an incident that is still open or awaiting evidence within the incident window; otherwise a new incident is opened, so analyst decisions are never reset. A background scheduler runs due connections; the `connections` CLI runs them headless.

Behaviour baselines (`core/behaviour.py`) compare an incident's events with the same principal's earlier events in other incidents, using only events before the incident starts. The store builds a per-principal index from observations and rebuilds it only when observations change. Results are read-time context, like ATT&CK mapping, and are not part of the signed graph or the score; binding them into evidence would need a new evidence schema.

The optional AI triage assistant (`ai/`) builds a bounded incident payload (up to 200 events and 20 truncated original records), masks identifiers, and sends it to the provider the analyst selects (Claude through the Messages API, or ChatGPT through the Responses API with `store: false`) with the same fixed system prompt that marks the data as untrusted and a JSON schema for the reply. It validates the reply, drops event IDs that are not in the incident, restores identifiers and caches one summary per evidence root and provider. Providers share all masking, prompt and validation code and differ only in the API call (`ClaudeProvider`, `OpenAIProvider`). It has no write access: the only effect on the workflow is an optional `ai_assisted` field (provider, model and draft time) on a signed assessment the analyst saves.

MITRE ATT&CK technique context (`core/techniques.py`) is derived from indicators for display and reports; it is deliberately outside the signed graph so mapping updates never change evidence roots. A policy may set `separation_of_duties`, which requires a different analyst name for approval than for the current assessment. The server binds to loopback by default; `--host` and `--allowed-host` exist for container deployment and keep strict Host/Origin checks.

Live connectors use read-only, provider-native credentials and never store secrets. Automatic response requires provider adapters, credential handling, idempotency, retry and reconciliation semantics plus independently verified postconditions. Multi-user operation requires authentication, tenant authorization, separate approval roles and a deployment architecture. Hardware keys, trusted time, independent custody checkpoints and enforced retention require their own trust components. None of these are implied by the current local workflow.
