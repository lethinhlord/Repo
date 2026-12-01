# Release verification

## evaluation-v1.1.0

The one-night option registers a deadline with its UTC offset and uses consecutive
validation and locked test blocks. All 31 evaluation tests passed, including a
CLI rehearsal that begins TEST in the next eligible bucket after freeze and
checks the single-use opening. The rehearsal used fixtures. The four-VM
collection remains an operator task. Repository Ruff and the Docker CLI help
check passed. Timing is a planning estimate. Across-day repeatability needs
observations from additional days.

## evaluation-v1.0.0

Status: software verified; prospective native VALIDATION/TEST **not yet collected**.

The release adds only `docs/lab-evaluation/` and its regression tests. The reviewed
runtime remains `lab-response-v1.0.3`, source
`7ce9adebb8ce63fca2673374c405d59734af7e34`. Model SHA-256 remains
`1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0`.
There are no changes to the 48 TRAIN cases, training approval, schemas, thresholds,
executor, forwarder, live service or existing safety policy.

Checks completed on 2026-12-01:

* Repository Ruff check: passed.
* Relevant live/control/deploy/traffic/Windows executor, Colab, development source
  approval, notebook and training integrity regression tests: **247 passed,
  1 skipped**, including **26 new assessment tests**. The skip is the existing
  POSIX process-group test, unavailable on the Windows test host.
* Native PowerShell parser: both new scripts parsed successfully. No Windows
  firewall/account/network mutation was executed on the reviewer's PC.
* Linux Docker: `bash -n eval.sh`, assessment CLI import/help and frozen runtime
  file verification passed in the reviewed runtime image.
* Six known historical incidents replayed from the supplied native v1.0.3 raw/core
  snapshots with exact model probabilities and matching offline C proposals:

| Known historical case | Malicious probability | C candidate if armed |
|---|---:|---|
| HTTP benign | 0.033147166742312835 | false |
| Jitter first | 0.9729674375210721 | true |
| Jitter second, extra probe/OOD | 0.9697795141163993 | false |
| Jitter third | 0.9697795141163993 | true |
| DNS partial | 0.029007229518047704 | false |
| Account, human approval required | 0.993851271063699 | false |

Historical replay is a component rehearsal, not prospective test accuracy or a
new action. DNS partial does not establish DNS detector accuracy. The first
jitter lacks independent DURING effect evidence; the third has the previously
audited native response proof. Their operational evidence remains separate.

New tests cover raw identity/time/vector parity, unchanged source databases after
capture, policy and transport guards, no inference for failed slots, retention of
unavailable cases in coverage, undefined metric handling, derived-table hashes,
external ledger protocol/kind/tail integrity, consumed TEST openings, and baseline
rotation preserving control history/original state while refusing active leases.
Synthetic failed-cohort tests exercise orchestration and must not be counted as
native observations or evidence of detection quality.

The operator must still collect the registered native cohorts on two new UTC
dates. Actual execution/FARR/containment/T0–T4 values are never inferred from this
offline comparison. The fixed development-threshold validation-check protocol is
explicitly disclosed as a deviation from the proposal's validation tuning.
