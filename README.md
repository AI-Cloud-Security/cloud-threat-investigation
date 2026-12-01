# Cloud Threat Investigation

**Explainable, tamper-evident evidence for cloud security decisions.**

Cloud Threat Investigation is an open-source analyst workspace. It turns cloud security records into investigation cases and explains why each case scored the way it did. It records the analyst's decision and the approved response, then exports a signed archive that auditors can verify offline without access to your systems.

![Investigation workspace](docs/images/workspace-light.png)

[![CI](https://github.com/AI-Cloud-Security/cloud-threat-investigation/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-Cloud-Security/cloud-threat-investigation/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Why it exists

Most detection tools raise an alert and stop there. Afterwards, teams struggle to answer:

- **Why was this flagged?** Which records and which indicators drove the score?
- **Who decided what, and when?** What was the analyst's conclusion and rationale?
- **What was changed, and was it allowed?** Was the response permitted by policy and approved?
- **Can we prove none of this was edited later?** This matters for audits, regulators and post-incident reviews.

This project answers all four questions in one workflow and keeps every step in an append-only, signed record.

## Who it is for

| Team | What they get |
|---|---|
| **SOC / incident response** | One guided workflow: triage, assess, respond, close. Every case shows the per-indicator score breakdown and the source records behind it. |
| **GRC, audit & compliance** | Exported archives with signed reports, hash-linked activity history and offline verification. Useful supporting evidence for incident-handling and log-integrity controls. |
| **Security engineering** | Model-neutral evidence format, small readable codebase (~1,000 lines of core Python), one runtime dependency (`cryptography`), no frontend build. |

## Key capabilities

- **Explainable scoring.** Each case shows the baseline and exact per-indicator contributions. Nothing is hidden behind a black box.
- **Content-addressed provenance.** A SHA-256 graph links the raw records, normalized events, features, model profile, policy, decision and explanation to a single evidence root.
- **Policy-constrained response options.** The app only proposes changes that your permission policy allows. It shows the before/after score and never executes a change itself.
- **Signed, append-only history.** Assessments, notes, evidence revisions, approvals, outcomes and closure are Ed25519-signed and hash-chained.
- **Revision-safe evidence.** New records create a new signed revision and require reassessment. Earlier evidence is never overwritten.
- **Offline verification.** `verify-export` checks every file hash, signature, revision and history link against a public key you trust.
- **Live cloud connections.** Stream audit events directly from AWS (CloudTrail via S3 + SQS), Microsoft Azure (Event Hubs) and Google Cloud (Pub/Sub) on a schedule. Delivery is at-least-once with checkpoints, credentials are never stored, and streamed events extend open incidents without resetting analyst decisions.
- **AWS, Azure, Google Cloud and OCSF import.** Built-in adapters convert AWS CloudTrail, Azure Monitor (Activity Log and Storage logs), Google Cloud Audit Logs and OCSF API Activity exports using explicit, documented rules. The original provider event is kept inside the signed evidence.
- **Behaviour baselines.** Each incident is compared with the same identity's earlier activity: first access to a resource, actions never seen before, activity at unusual hours and activity spikes. Incidents with changes are flagged in the inbox and can be filtered.
- **Optional AI triage summaries with Claude or ChatGPT.** With `--ai-assistant`, analysts choose Claude (Anthropic) or ChatGPT (OpenAI) and get a plain-language summary of an incident, points of concern with cited event IDs, suggested next checks and a draft rationale. Off by default; identifiers are masked before sending; the analyst decides and the audit trail records AI-assisted assessments.
- **MITRE ATT&CK context.** Each case lists the related ATT&CK techniques for its indicators, in the UI and in the exported report.
- **Separation of duties.** A policy can require that a different analyst approves the response than the one who assessed the case.
- **SIEM-ready summary.** A one-click JSONL export, with one row per case, for Splunk, Elastic, Sentinel or ticketing tools.
- **Model-agnostic attribution.** `explain` gives exact per-feature contributions for linear, logistic and tree-ensemble models, with confidence intervals where available.
- **Professional local UI.** Light and dark themes, keyboard navigation, accessible labels, and it works offline with no external CDN.
- **Runs anywhere.** Python 3.12+ on Windows, macOS and Linux, or a Docker container.

## Try it in five minutes

Requires **Python 3.12+**.

```bash
git clone https://github.com/AI-Cloud-Security/cloud-threat-investigation.git
cd cloud-threat-investigation

# Windows
.\start.bat
# macOS / Linux
bash start.sh
```

The browser opens at **http://127.0.0.1:8765**. Then:

1. Click **Import records** → **Normalized sample**. This loads three synthetic incidents. (The **AWS CloudTrail**, **Microsoft Azure** and **Google Cloud** buttons load converted provider logs instead.)
2. The highest-risk incident opens: *Large read of a publicly exposed resource from an unusual region* (`service-payments` → `storage-invoices`, 95 points). Review the score breakdown, ATT&CK context and event timeline.
3. Record the assessment **Suspected threat** with a rationale.
4. On the **Response** tab, preview *Disable public access* (95 → 60 points) and approve it.
5. Record the change outcome with a ticket reference, close the investigation as **Resolved** and download the archive.
6. Verify the archive independently:

```bash
python run.py verify-export investigation.zip --trusted-key trusted-public-key.bin
```

Use the `.venv` interpreter for these commands: `.venv\Scripts\python.exe` on Windows, `.venv/bin/python` on macOS/Linux.

Prefer containers?

```bash
docker compose up --build        # then open http://127.0.0.1:8765
```

## How it works

<a href="docs/images/architecture.png" title="Open the full-resolution diagram">
  <img src="docs/images/architecture.svg" alt="Cloud Threat Investigation architecture" width="100%">
</a>

<sub>Click the diagram to open it at full resolution.</sub>

Provider logs and normalized records are converted and validated, grouped into incidents, scored and bound into a signed evidence graph. Analysts then work each case through a signed, hash-chained workflow and export archives that anyone can verify offline. The [architecture guide](docs/ARCHITECTURE.md) describes each component.

**Scoring profile (configurable, not a trained model):**
`10 + 35·public_access + 20·unusual_region + 30·large_read`. The alert threshold is **70**. Scores are transparent risk points, not probabilities.

## AI assistance

Two features help analysts spot and understand threats faster. Neither changes the signed evidence, the risk score or any decision.

| Feature | Runs | Where you see it in the app |
|---|---|---|
| **Behaviour baselines** | Always, locally, no external service | **Behaviour compared with history** card on each incident's Overview tab; **New behaviour** badge on inbox cards; **New behaviour** inbox filter |
| **AI triage summary** (Claude or ChatGPT) | Only when enabled, and only when an analyst clicks | **AI assistant: On/Off** button in the top bar (opens what AI does, what is sent and how to enable it); **AI triage summary** card at the top of the Overview tab with a **provider selector** (Claude or ChatGPT); **Use as assessment draft**; **AI-assisted** label in the Audit trail |

**Behaviour baselines** compare an incident with the same identity's earlier activity in the workspace and flag first access to a resource, actions never seen before, activity at unusual hours and activity spikes. At least 10 earlier events are needed; with fewer, the incident says so.

**AI triage summaries** send one incident to the provider the analyst selects and return a plain-language summary, points of concern and points suggesting expected activity (each citing event IDs), suggested next checks, a suggested conclusion with confidence and a draft rationale. Both providers use the same masking, prompt and output format, so their summaries can be compared side by side. They are off by default:

```bash
pip install "cloud-threat-investigation[ai]"      # installs the anthropic and openai SDKs
python run.py --ai-assistant                      # Claude selected by default
python run.py --ai-assistant --ai-provider openai # ChatGPT selected by default
```

| Provider | Credentials (only the selected provider is contacted) | Default model | Change it with |
|---|---|---|---|
| Claude (Anthropic) | `ant auth login` (browser sign-in, no key to store) or `ANTHROPIC_API_KEY` | `claude-opus-5-5` | `--ai-model` |
| ChatGPT (OpenAI) | `OPENAI_API_KEY` | `gpt-6.2-astra` | `--openai-model` |

Safeguards: tenant, principal, resource, account IDs, IP and email addresses are masked before sending and restored in the reply; log content is treated as untrusted data, the reply must match a fixed schema and cited event IDs are checked; the model has no tools and cannot act; a summary is cached per evidence revision and provider; OpenAI requests are sent with `store: false`; an assessment saved from an AI draft records the provider and model in the signed audit trail. See the [integration guide](docs/INTEGRATION_GUIDE.md#ai-triage-summaries-optional) and [SECURITY.md](SECURITY.md).

**Example summary.** For the sample incident *service-payments accessing storage-invoices* (load it with **Import → Normalized sample**), a summary looks like this. The app shows the same example under **See an example** on the AI card, without contacting any provider.

> **Summary:** The service identity service-payments read the storage-invoices bucket twice within two minutes on 31 October 2026. Both reads came through public access and from a region this identity does not normally use, and the second read (pay-002) returned a large volume of data. Together this matches bulk collection of invoice data through an exposed bucket, possibly with a misused workload credential.
>
> **Suggested conclusion:** Suspected threat (medium confidence)
>
> **Points of concern**
> - Both reads used public access, so the bucket may be readable without the service's own credentials. `pay-001, pay-002`
> - Both reads came from an unusual region for service-payments. `pay-001, pay-002`
> - The second read was large and followed the first by two minutes, consistent with a quick probe and then bulk download. `pay-002`
>
> **Points suggesting expected activity**
> - service-payments is the identity expected to read invoice data, and both actions are reads with no changes or deletions. `pay-001, pay-002`
>
> **Suggested next checks**
> - Confirm whether storage-invoices is meant to allow public access and when that setting last changed.
> - Check the source IP addresses and region against the payments service's deployment locations.
> - Review other activity by service-payments in the last 24 hours, including credential use from new locations.
> - Ask the payments team whether a batch export or migration was scheduled on 31 October.
>
> **Draft rationale** (copied into the assessment form by **Use as assessment draft**): Two reads of storage-invoices by service-payments (pay-001, pay-002) used public access from an unusual region, and the second was a large read. No change ticket or scheduled export explains this yet. Treating it as a suspected threat until the bucket exposure and the source of the requests are confirmed.

This example was written by hand to show the format; real output varies by provider, model and incident, and can be wrong.

## Bringing your own data

**Live from your cloud accounts:** install the provider SDK and add a connection under **Connections**:

```bash
pip install "cloud-threat-investigation[connectors]"   # or [aws], [azure], [gcp]
```

![Live connections](docs/images/connections.png)

| Provider | What you point the workspace at | Read-only permission |
|---|---|---|
| AWS | SQS queue receiving S3 notifications for the CloudTrail bucket | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `s3:GetObject` |
| Microsoft Azure | Event hub fed by an Azure Monitor diagnostic setting | Azure Event Hubs Data Receiver |
| Google Cloud | Pub/Sub subscription on a Cloud Audit Logs sink | `roles/pubsub.subscriber` |

Step-by-step setup for each provider is in the [integration guide](docs/INTEGRATION_GUIDE.md#live-connections). Syncs can also run headless: `python run.py connections sync`.

**Exported files from AWS CloudTrail, Azure, Google Cloud or OCSF:** choose the record format in the import dialog and attach optional adapter settings (expected regions, large-read threshold, principal aliases). Check the mapping first from the command line:

```bash
python run.py convert cloudtrail trail.json --settings settings.json --summary
```

The [integration guide](docs/INTEGRATION_GUIDE.md) documents every mapping rule.

**Any other source:** import **normalized** records. Each record needs:

| Field | Type | Example |
|---|---|---|
| `tenant` | string | `acme-prod` |
| `event_id` | string, unique per tenant | `evt-7f3a` |
| `timestamp` | ISO-8601 with timezone | `2026-10-31T09:10:00Z` |
| `principal` | string | `service-payments` |
| `resource` | string | `storage-invoices` |
| `action` | string | `read` |
| `public_access` | `0` or `1` | `1` |
| `unusual_region` | `0` or `1` | `1` |
| `large_read` | `0` or `1` | `0` |

```json
{"tenant":"acme-prod","event_id":"evt-7f3a","timestamp":"2026-10-31T09:10:00Z","principal":"service-payments","resource":"storage-invoices","action":"read","public_access":1,"unusual_region":1,"large_read":0}
```

For other sources, such as a SIEM search or another provider, derive the three indicators with your existing detection rules and import the result as JSONL or CSV. JSON Schemas are in [docs/schemas](docs/schemas/). The import dialog includes a CSV template and a permission-policy example. Limits are 16 MiB and 10,000 records per import. Records are grouped by tenant, principal and resource.

A **permission policy** lists which response actions (`disable_public_access`, `limit_read_volume`) are allowed for each principal and resource. It can also set `"separation_of_duties": true`. Without a policy, no response change is offered.

## What's in an exported archive

| File | Purpose |
|---|---|
| `report.json` / `report.md` | Signed machine-readable report plus a human-readable summary with indicators and ATT&CK techniques |
| `bundle.json` | Current evidence bundle: provenance graph, decision, attribution, response analysis |
| `revisions/` | Every historical evidence revision |
| `history.json` | Signed, sequenced, hash-linked activity log |
| `original-records.jsonl` | Source records as imported |
| `policy.json` | Permission policy in force |
| `manifest.json` | Signed SHA-256 manifest of every file |
| `public-key.bin` | Convenience copy only. Verify against a key you trust separately. |

Open cases export as **interim**. Closed cases export as **final**. The [evidence format](docs/EVIDENCE_FORMAT.md) specification lets independent tools verify archives without this codebase.

## Security model at a glance

| Provided today | Not provided (plan these for production) |
|---|---|
| Loopback-only service, request token, same-origin and Host checks, strict CSP | Multi-user login, SSO, authenticated roles |
| Policy-based separation of duties (self-asserted names) | Identity-backed approver enforcement |
| Ed25519 signatures, hash-chained history, append-only DB triggers | HSM/KMS-backed keys, trusted timestamps |
| Offline verification against a pinned public key | WORM retention (e.g. S3 Object Lock) |
| Policy-gated response previews and approvals | Automatic cloud remediation |
| Import validation, bounded inputs, conflict detection | Trained detection models |
| Behaviour baselines as investigation context; optional AI summaries (off by default, identifiers masked) | Behaviour or AI findings in the signed score |
| Live connectors with read-only, provider-native credentials (none stored) | Credential vault integration |

The signing key is stored unencrypted in `workspace/signing-key.bin`. Back up `workspace/` as a whole while the service is stopped, and never commit it. See [SECURITY.md](SECURITY.md) for the complete trust boundaries.

## Roadmap

Planned directions, in rough priority order. Contributions are welcome.

Delivered: AWS CloudTrail, Azure, Google Cloud and OCSF adapters, ATT&CK context, separation of duties, a SIEM summary export, a container image and model-agnostic attribution (0.3.0); live connections to AWS, Azure and Google Cloud with checkpoints (0.4.0).

1. **AI-assisted detection.** Behaviour baselines and AI triage summaries are available (unreleased); next, bind behaviour findings into signed evidence and train a classifier on analyst verdicts.
2. **Managed signing and trusted time.** AWS KMS, Azure Key Vault, GCP KMS and PKCS#11 signers, plus RFC 3161 timestamps.
3. **Immutable storage export.** S3 Object Lock, Azure immutable blob and GCS bucket lock.
4. **Team deployment.** OIDC sign-in, identity-backed approver roles and a PostgreSQL backend.
5. **Signed evidence for any model family.** Bind logistic, tree and neural detector attributions into the evidence graph.
6. **More sources.** Azure Entra ID sign-in logs, Kubernetes audit logs and Microsoft 365 audit.
7. **Richer policy graph.** IAM-derived permissions and network-segmentation constraints.

## Command reference

```bash
python run.py                                   # start the workspace (default port 8765)
python run.py --workspace path/to/ws --port 8766 --no-browser
python run.py --ai-assistant                    # enable AI triage summaries (needs the [ai] extra and ANTHROPIC_API_KEY)
python run.py test                              # unit, workflow, HTTP and signature tests
python run.py check                             # end-to-end import → closure → export → verify
python run.py verify-export case.zip --trusted-key key.bin
python run.py convert cloudtrail trail.json --settings settings.json --out events.jsonl
python run.py explain --model model.json --features features.json
python run.py connections list                  # live connections and their health
python run.py connections sync                  # sync every enabled connection now
python scripts/check_repository.py              # repository hygiene checks
node scripts/ui_checks.mjs                      # optional UI controller checks (Node.js 22+)
```

Standalone single-bundle tools for engineering checks:

```bash
python run.py create --out runs/case --events events.jsonl --policy policy.json
python run.py verify runs/case/bundle.json --trusted-key runs/case/trusted_public_key.bin
python run.py tamper --data runs/case
```

Install as a package:

```bash
python -m pip install build && python -m build
python -m pip install dist/cloud_threat_investigation-0.4.0-py3-none-any.whl
cloud-threat --no-browser
cloud-investigation-verify investigation.zip --trusted-key trusted-public-key.bin
cloud-threat-convert cloudtrail trail.json --summary
cloud-threat-explain --features features.json
cloud-threat-connections sync
```

## Project layout

| Location | Responsibility |
|---|---|
| `src/cloud_threat/connectors/` | Live AWS (S3 + SQS), Azure (Event Hubs) and Google Cloud (Pub/Sub) connections, checkpoints and scheduler |
| `src/cloud_threat/adapters/` | CloudTrail, Azure, Google Cloud and OCSF conversion to normalized records |
| `src/cloud_threat/core/` | Validation, scoring, attribution, ATT&CK context, behaviour baselines, policy-constrained response search, canonical encoding, provenance, signing |
| `src/cloud_threat/ai/` | Optional AI triage summaries with Claude or ChatGPT: masking, prompt, provider calls, response validation |
| `src/cloud_threat/workflow/` | Imports, SQLite store and workflow rules, signing identity, export and verification |
| `src/cloud_threat/web/` | Loopback HTTP API and the HTML/CSS/JavaScript workspace |
| `src/cloud_threat/resources/` | Synthetic datasets, CloudTrail/Azure/Google Cloud/OCSF samples, example models and policies |
| `docs/schemas/` | JSON Schemas for records, policies, adapter settings and summary rows |
| `tests/`, `scripts/` | Unit, workflow, HTTP, integration, UI and repository checks |

## Documentation

- [Quick start](QUICK_START.md): a guided first investigation
- [Operator guide](docs/OPERATOR_GUIDE.md): day-to-day use, backup and recovery
- [Integration guide](docs/INTEGRATION_GUIDE.md): live connections, AWS/Azure/Google Cloud/OCSF adapters, policies, SIEM export, Docker, model attribution
- [Evidence format](docs/EVIDENCE_FORMAT.md): signed structures and how to verify them independently
- [Compliance mapping](docs/COMPLIANCE_MAPPING.md): where the output supports ISO 27001, SOC 2, NIST and NIS2/DORA evidence
- [Architecture](docs/ARCHITECTURE.md): components, invariants and evidence format
- [Developer guide](docs/DEVELOPER_GUIDE.md): API, extension points and testing
- [Security model](SECURITY.md): trust boundaries and reporting vulnerabilities
- [Contributing](CONTRIBUTING.md)

## License

Released under the [MIT License](LICENSE).
