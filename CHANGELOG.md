# Changelog

## Unreleased — 2026-12-17

### Fixed

- Account scope: treat `NT AUTHORITY\ANONYMOUS LOGON` (SID `S-1-5-7`, all three
  fields required) as a proven OS identity, like DWM/UMFD virtual sessions. An SMB
  null session from the same source no longer joins the human account window,
  inflates `unique_target_account_count`, or forces `context:unknown_account_history`
  -> PARTIAL. The record stays auditable in its own non-actionable incident.
  Thresholds, model, window and approval blockers are unchanged.

## collection-v4.0.0-candidate.2 — 2026-11-08

### Fixed

- Require every frozen C2 action, its protocol result and final flow; validate
  actual Suricata 8 DNS request/response semantics using wire DNS identity.
- Validate every finalized/aborted backup inventory and reject empty, incomplete
  or inconsistent Windows handoffs.
- Enforce frozen quotas, designated extra repetitions and globally unique seeds
  across trainable, pilot and challenge runs.
- Bind local/Colab training provenance, calibration bins and nested model selection.
- Preserve immutable releases with a separately signed durable evaluation registry,
  external write-once output evidence and verified legacy migration.
- Prevent expired notification retries from sending obsolete decisions; exclude
  all declared private/special-use DNS namespaces from external TI lookup.
- Retain as-of process lifecycle proof across feature windows, reject retired
  identity replay/collisions and collect ProcessTerminate through Sysmon/Wazuh.
- Restore isolated model-free Week 1 deployment with runtime source/dependency
  attestation before QA checkout mounts.

### Added

- Post-freeze challenge replay with full incident context, policy/data commitments
  and honest REVIEW/confident-classification/coverage/pair-agreement reporting.

Actual four-VM acceptance and new data/model training remain separate lab work.
This release preserves SHADOW/ASSISTED and the locked-test evaluation boundary.

## Unreleased

### Fixed

- Align v3 context observation time across collection, replay and online aggregation;
  reject legacy policy metadata instead of silently reinterpreting evidence.
- Verify active-schema smoke inference and bind Colab to an approved immutable source.
- Consolidate current handoff instructions, retire stale entry points and specify
  management isolation, exact Wazuh versions and locked-test blinding.

### Added

- Initial repository for the Week 1 AI and SOAR foundation.
- Week 2 behavioral feature schema and deterministic Wazuh incident aggregation.
- Fail-safe VirusTotal v3 adapter with strict validation and typed degradation.
- Versioned asset context and YAML-backed Risk v2 evaluation.
- n8n Week 2 SHADOW workflow with a degraded manual-review branch.
- Week 2 contract exports, runbook, acceptance matrix and verification scripts.
- Separately pinned scikit-learn 1.9.1 and XGBoost 3.4.1 for Week 3 preparation.
- Fail-closed four-VM scenario collector with immutable run ground truth, attributed
  Wazuh/Sysmon/Suricata evidence and SHA-256 integrity checks.
- Dataset readiness auditor enforcing 10-run minimum, 12-run target, scenario diversity,
  grouped-run boundaries and mandatory C2 Suricata evidence.
- Versioned 20-scenario catalog (five per stratum) and complete Vietnamese collection runbook.
- Durable per-model prediction/OOD counters, feature-level drift alerts and
  analyst-feedback quality thresholds for post-deployment monitoring.
- Timestamp-normalized OCI builds with bytecode-free dependency installation and a
  two-build digest verification gate.

### Security

- Bind FastAPI to host loopback and drop Linux capabilities in Compose.
- Keep VirusTotal credentials environment-only and reject non-public indicators.
- Represent missing TI/asset scores as null and force manual review.
