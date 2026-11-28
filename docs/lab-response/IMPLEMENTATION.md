# Lab live response companion

Owner-authorized scope: connect the saved development model to fresh lab telemetry,
n8n orchestration and bounded Windows response. The original trainer, signed runtime,
model eligibility flags, dataset, and running week2 deployment remain unchanged.

Build order: live evidence adapter + control service + Windows executor, then deployment,
operator guide and adversarial integration review. This companion is deliberately located
with its deployment examples so it does not change the reviewed training processing hash.
It is executable software, not a certification or a substitute for endpoint acceptance.

## Contract v1

All external traffic uses TLS with a locally enrolled CA. Never skip certificate validation.
Service credentials are random, separate for operator, workflow, ingest and endpoint, read
from private config. API role auth uses Authorization Bearer over TLS. A credential is
scoped, not a client-supplied role. Never expose credentials in logs or evidence exports.
Fresh live ingestion uses signed base64 raw batches (HMAC-SHA256, nonce, timestamp)
so n8n cannot round 64-bit flow IDs. No feature upload/replay route may create actions.

Shared job JSON sent by service to Windows worker:
`{operation_id, endpoint_id, action, target, created_at, expires_at, policy_sha256}`.
Times are integer UTC Unix seconds; action is block_ip, disable_account or quarantine.
Target is exact IPv4 for block_ip, exact local SID for disable_account, endpoint_id for
quarantine. Operation IDs are UUID strings. Policy hash binds the enrolled public policy.
POST `/v1/executor/poll` uses the endpoint credential and body
`{endpoint_id, hostname, policy_sha256, canary_passed, canary}`. The canary contains
the SYSTEM principal SID, matching policy/source hash and UTC observation time.
It returns at most eight jobs with exactly the seven wire fields above.
POST `/v1/executor/receipts` posts `{endpoint_id,operation_id,status,detail,observed_at}`.
Statuses: PREPARED, APPLIED, ROLLED_BACK, FAILED, ROLLBACK_FAILED, NO_MUTATION.
NO_MUTATION is terminal only for positively established refusal before apply.
Ambiguous/applied failures retain their lease until rollback. APPLIED means OS
readback only. Independent functional probes are separate evidence, never inferred from
queue acknowledgement. Re-delivery keeps the same operation ID and original expiry.
Endpoint credentials cannot create jobs or submit another endpoint's receipt.

Public endpoint policy JSON: endpoint_id, hostname, allowed_ips, allowed_account_sids,
protected_ips, protected_account_sids, management [{address,protocol,port}], ttl_seconds
(60..900), enabled_actions. service creates its SHA256 over sorted compact JSON UTF-8;
Windows receives policy_sha256 alongside policy and compares the exact enrolled value.
Executor must validate actual computer name, SID/account/admin status and target locally.
Never execute arbitrary commands, scripts, ports or local usernames supplied by a job.
TTL rollback is registered durably as SYSTEM before mutation, independently of worker or
network availability. Persist original state before mutation; rollback only owned changes.
Canary under the same SYSTEM principal is mandatory before taking jobs. Quarantine must
retain explicit management channels, reject overriding policy/GPO it cannot safely own,
and restore exact prior firewall state. Never rely on allow rules overriding block rules.

Service persistent SQLite state: idempotent incident/decision/job receipts; one active lease
per endpoint+action+target; no TTL extension on replay. Default SHADOW. LAB_AUTHORIZED
permits only enrolled action/target pairs with fresh finalized COMPLETE telemetry, exact
schema, available enrolled history, positive model development prediction, probability
floor, >=2 observed independent sources, configured risk floor and no protected target.
Account disable requires operator approval per thesis; it is recorded HUMAN_APPROVED.
Operator canary actions are labelled FUNCTIONAL_TEST and cannot count as AI_AUTO_LAB.
The model's deployment_eligible/automation_eligible remain false in every response.

n8n calls `/v1/workflow/tick` with its credential and execution ID. This runs the fixed
model/risk decision and dispatches eligible finalized incidents; repeated ticks are
idempotent. Live adapter ingests raw native events using existing aggregation/identity
helpers, five-minute windows and reviewed grace. Existing process-lifetime, context,
late-log and evidence-quality guards must not be weakened. There is no uploaded-feature
or historical replay action route. HTTP8080 exists only inside the trusted existing
Docker network and accepts only the workflow role; external clients use HTTPS8443.

The manager posts signed `/v1/transport` EOF watermarks every five seconds, including
after busy-stream delivery. A COMPLETE close requires matching source stream, coverage
through grace, a fresh healthy EOF mark and no known gap. Initial partial buckets,
invalid native provenance/baseline captures, late input, transport gaps and unsupported
model feature ranges remain review-only. Rotation/truncation preserves cursor/spool
and reports REVIEW. A revoked close disarms the lab and cancels undelivered automatic
jobs. Disarm suppresses automatic retries; delivered operations retain local rollback.

The current policy automatically selects block_ip for eligible C2. Account disable is
HUMAN_APPROVED against a native-proven SID. Quarantine is available as FUNCTIONAL_TEST,
preserving controller/Wazuh channels; it is not claimed as AI-auto quarantine. Risk uses
.40 AI + .20 observed + .15 TI + .15 asset + .10 severity. TI is UNKNOWN, contributing
zero; lab asset criticality is .5. Probability floor .9 and risk floor .65 are lab policy,
not independently validated thresholds. Published traffic profiles are inert lab activity.

## Verification

Meaningful tests first: role boundaries, replay/old input, policy validation, protected
targets, concurrent/idempotent dispatch, TTL and rollback recovery, real saved-model
Linux inference and adapter parity. Mock OS mutation in Windows tests. Native target
acceptance runs only on Kiên's enrolled VM, never this laptop. Complete a fresh-model
cross-review, run focused tests + repository lint before merge, publish safe assets only.
The handoff records exactly which integration levels were tested and which VM probes
remain pending. Secrets/raw evidence/student documents are not public repository assets.
