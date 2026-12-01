# Integration guide

This guide is for security engineers who connect the workspace to their organization's own logs, policies and tools, either live from the cloud providers or through exported files.

| Goal | Section |
|---|---|
| Stream logs directly from AWS, Azure or Google Cloud | [Live connections](#live-connections) |
| Import AWS CloudTrail, Azure, Google Cloud or OCSF exports | [Provider adapters](#provider-adapters) |
| Import data from any other source | [Normalized records](#normalized-records) |
| Restrict which responses can be approved | [Permission policies](#permission-policies) |
| Feed results to a SIEM or ticketing system | [Summary export](#summary-export-for-siem-and-ticketing) |
| Run in a container | [Container deployment](#container-deployment) |
| Explain your own detection model | [Model attribution](#model-attribution) |

## Provider adapters

Built-in adapters convert provider exports into normalized records. Each converted record keeps the **original provider event** in a `source_event` field. Because the record's raw bytes are a leaf of the signed evidence graph, the exact provider event remains part of the verifiable evidence.

| Provider | `format` value | Accepted input | How to export |
|---|---|---|---|
| AWS CloudTrail (management and S3 data events) | `cloudtrail` | `{"Records": [...]}`, a JSON array, or JSONL | Trail files from the S3 bucket, or a CloudTrail Lake / Athena query result |
| Azure Monitor resource logs: Activity Log and Storage read/write logs | `azure` | `{"records": [...]}`, a JSON array, or JSONL | Diagnostic-settings archive in a storage account, an Event Hubs capture, or a Log Analytics export |
| Google Cloud Audit Logs (Admin Activity and Data Access) | `gcp` | A JSON array, `{"entries": [...]}`, or JSONL | `gcloud logging read '<filter>' --format=json`, or a Cloud Storage / Pub/Sub log sink |
| OCSF API Activity (`class_uid` 6003), e.g. Amazon Security Lake | `ocsf` | A JSON array, a single event, or JSONL. Other OCSF classes are skipped. | Security Lake or SIEM export |

The indicators are deterministic and come only from your adapter settings. The adapters use no hidden heuristics and no machine learning. Each indicator falls back to `public_resources`, `expected_regions` and `large_read_bytes` from the settings.

### AWS CloudTrail

| Normalized field | Source |
|---|---|
| tenant | `tenant` setting, else `recipientAccountId`, else `userIdentity.accountId` |
| event_id · timestamp · action | `eventID` · `eventTime` · `eventName` |
| principal | role name (`sessionContext.sessionIssuer.userName`), else `userName`, else last ARN segment, else `principalId`, else `anonymous` |
| resource | `requestParameters.bucketName`, else first `resources[].ARN`, else `eventSource` |
| public_access | caller is `ANONYMOUS_PRINCIPAL`; request sets a `public-read`/`public-read-write` ACL, grants `AllUsers`/`AuthenticatedUsers`, or attaches a policy allowing `"Principal": "*"` |
| unusual_region | `awsRegion` not in `expected_regions` |
| large_read | `additionalEventData.bytesTransferredOut` ≥ `large_read_bytes` |
| failed events | records with `errorCode` |

### Azure Monitor resource logs

| Normalized field | Source |
|---|---|
| tenant | `tenant` setting, else the subscription ID in `resourceId` |
| event_id | `eventDataId`, else `correlationId/time` |
| timestamp · action | `time` · `operationName` |
| principal | UPN or name claim, else `appid` claim (Activity Log); `requester.upn`, else `appId`, else `objectId` (Storage logs); `anonymous` for anonymous requests. Map GUIDs to readable names with `principal_aliases`. |
| resource | `properties.accountName`, else the resource name in `resourceId` (e.g. the storage account) |
| public_access | identity type `Anonymous`; request body sets `"publicAccess": "Blob"`/`"Container"` or `"allowBlobPublicAccess": true` |
| unusual_region | `location` not in `expected_regions` |
| large_read | `properties.responseBodySize` ≥ `large_read_bytes` |
| failed events | `resultType` Failure/Failed, or `statusCode` ≥ 400 |

### Google Cloud Audit Logs

| Normalized field | Source |
|---|---|
| tenant | `tenant` setting, else `resource.labels.project_id`, else the project in `logName` |
| event_id · timestamp · action | `insertId` · `timestamp` · `protoPayload.methodName` |
| principal | `protoPayload.authenticationInfo.principalEmail`, else `anonymous` |
| resource | `resource.labels.bucket_name`, else `protoPayload.resourceName` |
| public_access | no authenticated principal, or an IAM policy delta that ADDs `allUsers`/`allAuthenticatedUsers` |
| unusual_region | `protoPayload.resourceLocation.currentLocations[0]`, else `resource.labels.location`, not in `expected_regions` |
| large_read | `httpRequest.responseSize` ≥ `large_read_bytes`. Standard audit entries do not carry a size, so they are never large unless your sink adds `httpRequest`. |
| failed events | nonzero `protoPayload.status.code` |

Google Cloud does not write Data Access audit entries for requests to publicly readable objects, so public exposure normally appears as the IAM change that granted it.

### OCSF API Activity

| Normalized field | Source |
|---|---|
| tenant | `tenant` setting, else `cloud.account.uid` |
| event_id · timestamp · action | `metadata.uid` · `time_dt`, else `time` (epoch ms) · `api.operation` |
| principal | `actor.user.name`, else `actor.user.uid`, else `anonymous` |
| resource | first `resources[].name`/`uid`, else `api.service.name` |
| public_access | `actor.user.type` is `Anonymous` |
| unusual_region | `cloud.region` not in `expected_regions` |
| large_read | `traffic.bytes_out` ≥ `large_read_bytes` |
| failed events | `status_id` 2 |

### Adapter settings

Settings are a JSON object. Without settings, no region is ever flagged as unusual, and reads are large at 100 MiB or more. The schema is in [schemas/adapter-settings.schema.json](schemas/adapter-settings.schema.json).

```json
{
  "tenant": "acme-prod",
  "expected_regions": ["us-east-1", "us-west-2"],
  "public_resources": ["marketing-assets"],
  "large_read_bytes": 104857600,
  "include_failed": true,
  "principal_aliases": {"6a1b2c3d-0000-4000-8000-0000000e7150": "etl-sync-app"}
}
```

Region names follow each provider's own convention (`us-east-1`, `eastus`, `us-central1`). The settings used for an import are recorded in its signed import activity, so reviewers can see exactly which rules produced the indicators.

### Samples

Each provider has a synthetic sample with matching settings and policy in `src/cloud_threat/resources/samples/`:

| Sample | Incidents (risk points) |
|---|---|
| `cloudtrail_*` | anonymous → finance-reports (75), etl-pipeline → analytics-lake (60), ops-admin → finance-reports (45), nightly-backup → backup-archive (10) |
| `azure_*` | anonymous → finreportsprod (75), etl-sync-app → analyticslake (60), ops-admin@contoso.example → finreportsprod (45), backup-agent-identity → backupvault01 (10) |
| `gcp_*` | svc-reporting → hr-exports (60), ops-admin@acme.example → press-assets (45), backup-runner → db-backups (10) |
| `ocsf_*` | svc-reporting → hr-exports (60), public → press-kit (45) |

In the browser, use **Import records → AWS CloudTrail sample / Azure sample / Google Cloud sample**. The CloudTrail and Azure policies require separation of duties.

### Converting from the command line

Use `convert` to check the mapping before importing:

```bash
python run.py convert cloudtrail trail.json --settings settings.json --summary
python run.py convert azure PT1H.json --settings settings.json --out events.jsonl
python run.py convert gcp audit-logs.json --settings settings.json --out events.jsonl
python run.py convert ocsf security-lake.jsonl --settings settings.json --out events.jsonl
```

`--summary` prints the incidents and indicator counts the file would produce. The installed package provides the same command as `cloud-threat-convert`. In the browser, choose the **Record format** in the import dialog and attach the settings file.

## Live connections

Live connections pull audit events directly from your cloud accounts on a schedule, so nobody has to export files. Each connection reads new events, converts them with the same adapters as file imports, adds them to investigations, and only then acknowledges or checkpoints them.

| Provider | Source | Delivery guarantee | Checkpoint |
|---|---|---|---|
| AWS | CloudTrail log files announced by S3 notifications on an **SQS** queue | Messages are deleted only after their files are stored; failures are redelivered by SQS | SQS (configure a dead-letter queue) |
| Azure | Azure Monitor resource logs streamed to **Event Hubs** | Events are read after the saved position; the position advances only after storage | Per-partition sequence number in the workspace |
| Google Cloud | Cloud Audit Logs routed by a log sink to a **Pub/Sub** subscription | Messages are acknowledged only after storage; unacknowledged messages are redelivered | Pub/Sub acknowledgements |

Re-delivered events are harmless: records are identified by event ID, and identical evidence is never duplicated.

### Installing the provider SDKs

The SDKs are optional so the base installation stays small. Install only the ones you need:

```bash
pip install "cloud-threat-investigation[aws]"         # boto3
pip install "cloud-threat-investigation[azure]"       # azure-eventhub, azure-identity
pip install "cloud-threat-investigation[gcp]"         # google-cloud-pubsub
pip install "cloud-threat-investigation[connectors]"  # all of the above
```

From a source checkout, install into the workspace environment, for example `.venv\Scripts\pip install boto3` on Windows. Then restart the workspace.

### Credentials

The workspace **never stores credentials**. Each connector uses its provider's standard credential chain:

| Provider | Supported sign-in |
|---|---|
| AWS | Default chain (environment, `~/.aws` profiles, AWS SSO, instance or task roles), an optional named profile, and an optional role to assume with an external ID |
| Azure | Microsoft Entra ID through `DefaultAzureCredential` (Azure CLI sign-in, managed identity, workload identity or service principal environment variables), or a connection string read from an environment variable you name |
| Google Cloud | Application default credentials: `gcloud auth application-default login`, `GOOGLE_APPLICATION_CREDENTIALS`, or workload identity |

Grant read-only access, scoped to the log source only.

### AWS setup (CloudTrail → S3 → SQS)

1. Create an SQS queue (for example `cloudtrail-events`) with a **dead-letter queue** (`maxReceiveCount` of 5). Messages that cannot be read (missing objects, access denied, malformed notifications) are reported on the connection and left on the queue without blocking the rest of the batch; the dead-letter queue keeps them from being retried indefinitely. Set the queue's visibility timeout above the time a sync takes (5 minutes is ample for the default batch size of 100), because messages are deleted only after the whole batch is stored.
2. On the CloudTrail bucket, add an event notification for `s3:ObjectCreated:*` with prefix `AWSLogs/` that targets the queue. Alternatively, use CloudTrail's own SNS notification subscribed to the queue, or an EventBridge rule; all three formats are supported.
3. Allow S3 to send to the queue (queue policy) and give the workspace identity this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
     "Resource": "arn:aws:sqs:us-east-1:111122223333:cloudtrail-events"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::org-cloudtrail-bucket/AWSLogs/*"},
    {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "arn:aws:kms:us-east-1:111122223333:key/<trail-key-id>"}
  ]
}
```

Include `kms:Decrypt` only if the trail is encrypted with a KMS key. Digest files and S3 test events are acknowledged without import.

### Azure setup (Azure Monitor → Event Hubs)

1. Create an Event Hubs namespace and an event hub, plus a **dedicated consumer group** for the workspace.
2. Add a diagnostic setting that streams the **Activity Log** (subscription) and/or **StorageRead / StorageWrite** logs (storage accounts) to the event hub.
3. Grant the workspace identity read access:

```bash
az role assignment create --assignee <user-or-identity-object-id> \
  --role "Azure Event Hubs Data Receiver" \
  --scope /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.EventHub/namespaces/<namespace>/eventhubs/<hub>
```

Choose **New events only** to start from the current end of the stream, or **All retained events** to process the hub's retention window first.

### Google Cloud setup (Cloud Audit Logs → Pub/Sub)

```bash
gcloud pubsub topics create audit-logs
gcloud pubsub subscriptions create audit-logs-pull --topic=audit-logs --ack-deadline=60
gcloud logging sinks create audit-logs-sink pubsub.googleapis.com/projects/<project>/topics/audit-logs \
  --log-filter='logName:"cloudaudit.googleapis.com"'
# Allow the sink's writer identity (printed by the previous command) to publish:
gcloud pubsub topics add-iam-policy-binding audit-logs --member=<writer-identity> --role=roles/pubsub.publisher
# Allow the workspace identity to read:
gcloud pubsub subscriptions add-iam-policy-binding audit-logs-pull --member=user:<you@example.com> --role=roles/pubsub.subscriber
```

Enable **Data Access** audit logs for Cloud Storage if you want read activity, not only administrative changes. Use an organization- or folder-level sink to cover several projects.

### Adding a connection

Open **Connections → Add connection**, choose the provider, and enter the queue, event hub or subscription. Set the expected regions and large-read threshold that drive the indicators, the sync interval (default 5 minutes) and the incident window (default 24 hours). Then click **Test connection** and **Sync now**.

How streamed events become investigations:

- Events are grouped by tenant, principal and resource, as with file imports.
- New events for an incident that is still **Open** or **Awaiting evidence**, with activity (import, new events or an analyst note) within the incident window, are added to it as a new signed evidence revision.
- If the incident has already been assessed, approved or closed, a new incident is opened. Streamed data never resets an analyst's decision.
- The audit trail records the connection name, provider, source and the payload references (for example `s3://bucket/key`) for every import.

The Connections page shows each connection's health, last sync, totals, and any rejected payloads with the reason. A payload that cannot be converted is reported and, for SQS and Pub/Sub, left for redelivery. On Event Hubs it is skipped so it cannot block the partition.

### Running syncs without the browser

Scheduled syncs run inside the workspace process (disable them with `--no-connectors`). For headless operation, run them from cron, Task Scheduler or a pipeline:

```bash
python run.py connections list
python run.py connections test --id <connection-id>
python run.py connections sync                      # every enabled connection
python run.py connections sync --id <connection-id>
```

The installed package provides the same command as `cloud-threat-connections`. A failed sync exits with status 1 and prints the reason.

## Normalized records

Any source can be imported once it is mapped to the nine-field schema ([schemas/normalized-event.schema.json](schemas/normalized-event.schema.json)). Typical options:

- A scheduled SIEM search (Splunk, Elastic, Sentinel, Chronicle) that writes JSONL or CSV with the three indicators computed by your existing detection rules.
- An adapter added to `src/cloud_threat/adapters/`. See the developer guide's "Adding a source adapter" section.

Extra fields in JSONL records are preserved in the signed raw evidence but ignored for scoring.

## Permission policies

A policy lists which response actions each principal/resource pair may receive ([schemas/permission-policy.schema.json](schemas/permission-policy.schema.json)). Without a policy, no response is offered.

```json
{
  "tenant": "acme-prod",
  "version": "storage-response-policy-2026-11",
  "separation_of_duties": true,
  "edges": [
    {"principal": "etl-pipeline", "resource": "analytics-lake", "action": "limit_read_volume"},
    {"principal": "anonymous", "resource": "finance-reports", "action": "disable_public_access"}
  ]
}
```

With `"separation_of_duties": true`, a response can only be approved by a different analyst name than the one who recorded the current assessment. Analyst names are self-asserted on a single workstation, so this enforces your process. It is not an identity control. The policy is part of the signed evidence, so later reviewers can see which rules applied.

## Summary export for SIEM and ticketing

`GET /api/summary.jsonl` (the download icon in the incident inbox) returns one JSON object per case:

```json
{"schema":"investigation-summary-v1","case_id":"…","tenant":"111122223333","principal":"anonymous","resource":"finance-reports","risk_points":75,"alert":true,"status":"closed","assessment":"threat","disposition":"resolved","revision":1,"evidence_root":"…","short_id":"…","indicators":{"public_access":1,"unusual_region":0,"large_read":1},"techniques":["T1530","T1537"],"external_reference":"CHG-1042","history_events":7,"created_at":"…","updated_at":"…"}
```

Splunk, Elastic, Sentinel and most ticketing tools ingest JSONL directly. Use `evidence_root`, or the shorter `short_id`, to link a ticket to the signed archive. The schema is in [schemas/investigation-summary.schema.json](schemas/investigation-summary.schema.json).

## Container deployment

```bash
docker build -t cloud-threat-investigation .
docker run --rm -p 127.0.0.1:8765:8765 -v cti-workspace:/workspace cloud-threat-investigation
# or
docker compose up --build
```

Then open http://127.0.0.1:8765. The workspace (database and signing key) lives in the `cti-workspace` volume, so back up the volume as a whole.

The container listens on all interfaces **inside** the container only. Always publish the port to `127.0.0.1` on the host: the workspace is single-user and has no login. To publish on a different host port, also allow that Host header:

```bash
docker run --rm -p 127.0.0.1:9000:8765 -v cti-workspace:/workspace cloud-threat-investigation --allowed-host 127.0.0.1:9000 --allowed-host localhost:9000
```

Arguments placed after the image name are appended to the entrypoint, so `--allowed-host` reaches the application.

## Model attribution

If your team runs its own detector, `explain` produces per-feature contributions in one common format for three model families:

```bash
python run.py explain --features features.json                          # built-in additive profile
python run.py explain --model model_logistic.json --features features.json
python run.py explain --model model_tree.json --features features.json
```

| Family | Contributions | Interval |
|---|---|---|
| `linear` / `additive` | weight × value | 95% interval from optional `weight_stderr` |
| `logistic` | weight × value in log-odds; also reports `probability` | as linear |
| `tree_ensemble` | path-based (Saabas) decomposition across trees; internal nodes must carry their mean `value` | none |

Each result includes `complete: true` when the baseline plus all contributions exactly equals the model output. Example models are in `src/cloud_threat/resources/samples/`. Their coefficients are illustrative, not trained values. Signed workspace evidence currently uses the built-in additive profile. See the developer guide for how another model family would be added to signed evidence.

## Behaviour baselines

Every incident is compared with the same principal's earlier events in the same tenant, taken from other incidents in the workspace, and only events before the incident's first event. The Overview tab lists what changed; the inbox shows a **New behaviour** badge and the filter can select those incidents.

| Signal | Raised when |
|---|---|
| First access to this resource | The principal has no earlier event on this resource |
| Actions not seen before | The incident contains actions the principal never performed earlier |
| Activity at unusual hours | An event falls more than one hour away from every hour (UTC) the principal was active earlier |
| Activity spike | The busiest day has at least 5 events and at least three times the principal's median events per active day |

At least 10 earlier events are needed before these comparisons are made; with fewer, the incident says so instead of guessing. The more history a workspace holds (for example from a live connection), the more useful the signals become. Signals are investigation context like the ATT&CK mapping: they are computed when an incident is read and are not part of the signed evidence or the score.

## AI triage summaries (optional)

With the assistant enabled, the Overview tab offers a provider selector, **Claude (Anthropic)** or **ChatGPT (OpenAI)**, and **Generate AI summary**. The analyst's choice is remembered in the browser. The selected provider returns a short description of what happened, points of concern and points suggesting expected activity (each citing event IDs), suggested next checks, a suggested conclusion with confidence, and a draft rationale. **Use as assessment draft** copies the conclusion and rationale into the assessment form for the analyst to edit; the signed audit entry then records that the assessment was AI-assisted, with the provider, model and draft time. Both providers receive the same masked data, system instructions and output schema, so their summaries are directly comparable.

Enable it:

```bash
python -m pip install "cloud-threat-investigation[ai]"     # installs the anthropic and openai SDKs
python run.py --ai-assistant                                # or CTI_AI_ASSISTANT=1
```

Credentials are read from the environment of the account running the workspace and are never stored by it. Only the selected provider is contacted.

| Provider | Credentials | API used |
|---|---|---|
| Claude (Anthropic) | `ant auth login` (browser sign-in; the SDK reads the stored profile) or `ANTHROPIC_API_KEY` | Messages API with structured output and server-side refusal fallback |
| ChatGPT (OpenAI) | `OPENAI_API_KEY` | Responses API with a strict JSON schema and `store: false` |

| Option | Default | Purpose |
|---|---|---|
| `--ai-assistant` / `CTI_AI_ASSISTANT=1` | off | Turn the assistant on |
| `--ai-provider` / `CTI_AI_PROVIDER` | `claude` | Provider selected by default in the UI (`claude` or `openai`); analysts can switch per summary |
| `--ai-model` / `CTI_AI_MODEL` | `claude-opus-5-5` | Claude model to use |
| `--openai-model` / `CTI_OPENAI_MODEL` | `gpt-6.2-astra` | ChatGPT model to use (the flagship example in the OpenAI SDK's Responses API documentation; set the model your organization has approved) |
| `--ai-no-redaction` / `CTI_AI_REDACTION=0` | masking on | Send identifiers unmasked |

What is sent, and only when an analyst clicks the button: that incident's normalized events (the first and last 100 if there are more than 200), indicators, score breakdown, ATT&CK context, behaviour signals and up to 20 original records truncated to 4,000 characters each. The summary states how many events it was based on. Tenant, principal, resource, account IDs, IP and email addresses are masked by default. A summary is cached per evidence revision and provider, so reopening an incident does not send it again; **Regenerate** requests a new one. With the default Claude model ($4 per million input tokens, $20 per million output tokens), a small incident costs a few cents and a large one (200 events and 20 original records) up to roughly $0.25. ChatGPT costs depend on the OpenAI model and your OpenAI pricing.

The container image includes both SDKs; start it with `-e CTI_AI_ASSISTANT=1` plus `-e ANTHROPIC_API_KEY=...` and/or `-e OPENAI_API_KEY=...`. See SECURITY.md for the data-handling and prompt-injection safeguards.
