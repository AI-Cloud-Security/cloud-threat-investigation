# Local validation record

## Unreleased (behaviour baselines and AI triage with Claude or ChatGPT)

Checked on Windows 11 with Python 3.13, Node.js 26 and Microsoft Edge (headless). Local results, not the remote CI matrix.

| Check | Result |
|---|---|
| Python tests with all optional SDKs installed | 183 passed, none skipped (includes 11 behaviour tests, 25 AI assistant tests against fake Claude and OpenAI clients, and the real boto3 client against moto) |
| `node scripts/ui_checks.mjs` | Passed, including behaviour context, the AI status button and dialog, the AI card position, the Claude/ChatGPT provider selector, escaping of AI text and the AI draft recorded in the signed audit trail (AI endpoint stubbed) |
| Real `anthropic` 2.16.0 SDK against a local stand-in server | Request carried the `server-side-fallback-2026-07-01` beta, `fallbacks: "default"`, structured output schema and medium effort on API version 2026-10-21; reply parsed |
| Browser (headless Edge) | Overview with the AI card off and on, the AI dialog and the behaviour card rendered as intended |
| `python run.py check`, ruff, repository checks, `compileall` | Passed |
| Real `openai` 3.61.0 SDK against a local stand-in server | Request went to `/v1/responses` with the strict JSON schema, `store: false` and the configured model; reply parsed and cited event IDs checked |
| Claude or OpenAI API with real credentials | Not exercised |
| Container image | Not built locally (Docker not installed); built in CI |

## 0.4.0

Checked on Windows 11 with Python 3.13 and cryptography 50.0.2. These are local results, not results from the configured remote CI matrix.

| Check | Result |
|---|---|
| `python run.py test` | 137 tests passed, 1 skipped (the moto test, which needs boto3) |
| Connector tests with provider SDKs | 28 passed with boto3 1.44, moto 5.2, azure-eventhub 5.15, azure-identity 1.27 and google-cloud-pubsub 2.44, including the real boto3 client against moto S3 and SQS |
| `python run.py check`, repository checks, `compileall` | Passed |
| Wheel | Built; metadata declares the `aws`, `azure`, `gcp` and `connectors` extras and packages the connectors |
| Browser (Microsoft Edge via Playwright) | Connections page: add, edit, test, pause, sync for AWS, Azure and Google Cloud against mocked services (11 incidents); SDK-missing guidance; light/dark themes; 390 px width without horizontal scrolling. Earlier investigation flows re-run without page errors |
| Live cloud accounts | Not exercised; connectors were tested against mocked services and moto |
| `node scripts/ui_checks.mjs`, container image | Not run locally (Node.js and Docker not installed); both run in CI |

## 0.3.0

Checked on Windows 11 with Python 3.13 and cryptography 50.0.2. These are local results, not results from the configured remote CI matrix.

| Check | Result |
|---|---|
| `python run.py test` | 108 tests passed (CloudTrail, Azure, Google Cloud and OCSF adapters, attribution, separation of duties, techniques, summary export, allowed hosts, plus all 0.2.0 checks) |
| `python run.py check` | HTTP lifecycle passed |
| `python scripts/check_repository.py`, `python -m compileall -q src tests scripts` | Passed |
| Wheel and source distribution | Built; installed wheel outside the checkout ran `cloud-threat-convert` on the packaged CloudTrail sample and loaded packaged techniques and assets |
| Browser (Microsoft Edge via Playwright) | Normalized, CloudTrail, Azure and Google Cloud datasets, assessment, preview, separation-of-duties rejection and second-analyst approval, outcome, resolved closure, recheck, summary download, light/dark themes and 390 px width without horizontal scrolling; no page errors |
| `node scripts/ui_checks.mjs` | Not run locally (Node.js not installed); runs in CI |
| Container image | Not built locally (Docker not installed); built and health-checked in CI |

## 0.2.0

Checked on Linux with Python 3.12.14, cryptography 50.0.2 and Node.js 24.22.1. These are local results, not results from the configured remote CI matrix.

| Check | Result |
|---|---|
| `python run.py test` | 65 tests passed |
| `python run.py check` | HTTP lifecycle passed: empty workspace, import, more-evidence branch, revision/reassessment, permitted preview/approval, external outcome recording, resolved closure, signed export, changed-report rejection and restart persistence |
| `node --check src/cloud_threat/web/static/workspace.js` | Passed |
| `node scripts/ui_checks.mjs` | Passed: empty state, actor error, three-case inbox, search, escaped notes, evidence revision, response/approval/outcome, expected/resolved/escalated closure, public-key export verification, filters and CSV/JSON uploads |
| `python scripts/check_repository.py` | Naming, syntax, configuration and artifact checks passed |
| `python -m compileall -q src tests scripts` | Passed |
| Wheel and source distribution | Built using the setuptools PEP 517 backend |
| Installed wheel outside source checkout | Passed: console startup, empty inbox, packaged assets and three-case fixtures, assessment, expected closure, separate verifier command and restart persistence |

The installed wheel was checked in a separate virtual environment using the already installed pinned runtime dependency; dependency resolution from a fresh network-connected machine was not exercised. The UI-controller harness uses a minimal DOM substitute and the actual HTTP service. It does not render pages or establish browser layout, native form behavior or accessibility conformance.

A Chromium runtime download was attempted, but the environment's network policy rejected it. Visual browser verification remains pending. Windows launchers and Windows/Linux Python 3.12/3.13 GitHub Actions checks are configured but were not executed as a remote matrix in this session.

The suite covers default-deny policy, atomic invalid imports, import reuse, stale-version rejection, required approval, failed-outcome closure rejection, escalation references, closed-case immutability, evidence revision resets, source identity conflicts, timezone ordering, persistence/key retention, state tampering, wrong-key rejection, signed file tampering and prior-revision substitution. These checks establish the stated local behavior, not security certification, provider integration, detection quality or operational adoption.
