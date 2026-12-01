# Frozen A/B/C lab assessment

Operator handoff: [Kiên - Đánh giá ABC - 20261201.txt](Kiên%20-%20Đánh%20giá%20ABC%20-%2020261201.txt).

This companion evaluates the already accepted `lab-response-v1.0.3` detector and
policy. It supports 16 prospective validation checks and 16 locked test cases.
Use two UTC dates for a between-day assessment, or register a single collection
session with `plan --overnight-until <ISO-8601 time with offset>`. The operator
handoff uses the single-session option. The collection deadline covers the entire
capture window. TEST can start in the first eligible bucket after validation freeze.
Reports identify the design and the observed UTC dates. A one-session result
measures performance under that session's conditions.
The 48 TRAIN cases, model archive and live response implementation
are unchanged. The saved development OOF thresholds are frozen before either
partition; validation does **not** tune them. This is an explicit deviation from
the original proposal's validation-based threshold selection.

* A: native Wazuh severity >= 7; severity ranking for PR-AUC.
* B: frozen family model and saved development threshold.
* C: the same B detector plus the exact v1.0.3 model/risk evaluation and enrolled
  scope checks, projected offline as a policy candidate. This is not an action.

Account remains human approved. TI remains UNKNOWN. OOD, partial, failed and
unattributed cases are retained with coverage denominators. This tool never arms
or dispatches an action. Actual FARR, containment and T0–T4 response latency are
not inferred from offline proposals. Existing native response evidence is a
separate operational case study, never new TEST data.

The n8n reaction schedule must be paused and the companion SHADOW during native
collection; the forwarder, heartbeat and watchdog remain active. A new live
decision after protocol registration invalidates that collection. Raw/native
occurrences, full-window parity, source hashes and an external append-only ledger
bind the evidence. TEST opening is consumed before case reads or predictions.
The ledger protects routine retries, not a root administrator rolling back the
entire machine. Do not run commands concurrently.

Core commands (inside the supplied `eval.sh` driver): `plan`, `host-check`,
`doctor`, `next`, `start`, `capture`, `actor-failed`, `capture-failed`, `validate`,
`freeze`, `test --open-locked-test-once`, `check`, `bundle`.

`rotate_context` is an optional, separately invoked maintenance operation for a
genuinely renewed, reviewed benign baseline. It requires a stopped companion and
closed leases, retains the original state epoch and copies control history into
a fresh live epoch. It changes no policy/model/credentials and does not extend a
baseline's timestamps. The operator must verify the service is stopped.

The study is small, single-host and controlled. It cannot establish production
readiness, generalization to unseen hosts or a precise population confidence
interval. Hard-benign behavior may overlap malicious emulation in observable
features; report that result rather than changing labels or excluding it.
