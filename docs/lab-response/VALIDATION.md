# Lab response release validation — 29 November 2026

Release: `lab-response-v1.0.0`. This is an owner-authorized lab companion, not a
production model certification. The canonical operator instructions are
[Kiên - AutoResponse.txt](Ki%C3%AAn%20-%20AutoResponse.txt).

## What is implemented

- Saved development model `development-20261127T154124Z`, with its calibration,
  schema and original `automation_eligible=false` / `deployment_eligible=false`.
- Fresh signed Archives ingestion, durable native evidence, five-minute aggregation,
  process identity and history checks, source EOF watermarks, late-data revocation
  and review outcomes. No uploaded-feature or historical-replay action endpoint.
- Existing n8n orchestrates decisions through the authenticated workflow route.
  Enrolled C2 cases can issue `AI_AUTO_LAB` IP blocks. Account disablement requires
  `HUMAN_APPROVED` native SID selection. Quarantine is a `FUNCTIONAL_TEST` action.
- Windows hostname/policy/target checks, fixed action vocabulary, protected targets,
  independent SYSTEM rollback tasks, durable journals, idempotency and receipt ACKs.
- HTTPS connection pooling avoids generating a new control TCP connection each poll.
  Native control traffic is preserved; source or model guards are not waived.
- GitHub contains deployment code, workflow, exact model archive and four sanitized
  TRAIN-derived smoke records. Configuration credentials and raw evidence stay private.

## Verification evidence

The tested runtime code is committed at `f6a633ab1fe2c484afc1dae72d068e9ad5ea987f`.
Subsequent release edits contain this report and a test-string formatting correction.
Tests ran on Windows with Python 3.12.14 and Windows PowerShell 5.1; the saved model
ran in the pinned Linux Docker image with Python 3.12.15 and locked dependencies.

The repository regression is executed in two disjoint groups, retaining every test:

```text
python -m pytest -n 6 --dist loadfile --ignore=tests/test_http_process_lifetime.py
python -m pytest tests/test_http_process_lifetime.py
python -m ruff check .
```

The parallel group completed with **1,527 passed, 2 skipped**, in 1,183.85 seconds.
The separate file covers all three native asynchronous curl timing cases, **3 passed**.
Together the disjoint groups give **1,530 passed, 2 skipped**. A final serial check of
the native timing file, all lab tests and the existing Docker inference tests completed
with **103 passed**. Repository Ruff and `git diff --check` also passed.
The two platform skips are Windows
symlink creation unavailable and the Colab POSIX process-group interruption case.

An earlier unpartitioned run recorded a `Win32Exception` cleanup diagnostic in the
historical training actor's HTTP500 timing test. Its entire file is rerun separately;
the test and its assertions were not removed or weakened. Historical processing
sources were preserved. The active lab traffic actor has guarded process cleanup.

The isolated reproducible component check is:

```text
python docs/lab-response/deploy/check-stack.py --report <new-private-report.json>
```

Result: **PASS_COMPONENTS_ONLY**, with all of these observed:

1. The real saved model loaded behind verified TLS.
2. Scoped job polling, exact Windows wire fields, receipts and signed source
   watermarks crossed the HTTP interface.
3. All four real-model smoke predictions preserved the saved calibration and flags.
4. An isolated n8n **2.44.6** imported and executed the actual authenticated workflow.
5. Signed synthetic late native-shaped events traversed the feature pipeline and
   real estimator while remaining **ASSISTED**, without an automatic action.

This check uses a deliberately fake endpoint. It does not change host accounts or
firewall policy and does not prove native containment. It leaves the existing
`repo-api-1` and `repo-n8n-1` deployment unchanged.

Independent cross-model reviews exercised and corrected native PowerShell JSON
arrays, wire/batch alignment, pre-mutation refusal and rollback leases, SYSTEM task
readback, receipt ordering/ACKs, native provenance, window retention/late revocation,
source transport completeness, Wazuh alias bindings and deployment file permissions.
The final HTTP/ACK review found no material blocker in the reviewed scope.

The original development training processing approval remains `READY`, with hash:

```text
bc0379218b046ffd84027c9e0bed516588fd1441b68716f8b5818725a55b4c00
```

The published model archive retains the owner's exact SHA-256:

```text
1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0
```

## What still needs the actual lab

Kiên must enroll the real four-VM identities and run the guide's SYSTEM canary,
before/during/after effect probes, management-channel checks, duplicate/failure cases
and TTL restoration. An `APPLIED` receipt is OS readback, not an independent effect
probe. Native automatic response is not declared operational without that evidence.

No additional collection of the existing 48 TRAIN runs or retraining is required to
execute this deployment. Independent model validation/test remains uncollected;
this release neither changes those scientific limits nor enables production eligibility.

## First-install correction — lab-response-v1.0.1

Kiên's SOC-AI had no n8n container or editor listener. Version1.0.0 assumed an
existing deployment, so its handoff lacked the required first-install path.
The correction adds a pinned standalone Compose deployment on SOC-AI, a persistent
named volume, a shared external bridge, localhost-only editor access through SSH,
first-owner setup and explicit resource budgeting. Model, collector, Windows executor,
workflow and training processing sources are unchanged; no new VM or recollection is
required for this correction.

The actual `n8n.compose.yaml` passed `docker compose config --quiet`. The isolated
`check-n8n.py` check completed **PASS_COMPONENTS_ONLY** with:

- New volume requires first-owner setup; owner API setup succeeds.
- Replacing the container retains the same encryption-key hash and database.
- The retained encrypted Header Auth credential and workflow still execute.
- The actual workflow resolves `lab-autoresponse` on the shared bridge and makes
  an authenticated tick request to a component mock in SHADOW.

The checker uses its own random project/volume/network and does not reconfigure
existing n8n. Its CLI verifier uses a separate runner broker port5680 while the
running editor retains5679. It does not prove browser UI login or native response.
The guide requires Chromium/Firefox at literal `localhost` through SSH with secure
cookies retained. Repository Ruff, diff checks and34 deployment/control regressions
passed. An independent cross-model review found no concrete deployment blocker.
