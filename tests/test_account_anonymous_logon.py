"""Lab 17/12 regression: an SMB null session must not join the human account window.

Synthetic records only. The live Account case mixed datn_lab01 (fail/success from the
attacker host) with one NT AUTHORITY\\ANONYMOUS LOGON (S-1-5-7) success from the same
source. Counting the null-session principal as a target account made context UNKNOWN
(context:unknown_account_history) and hence PARTIAL, even though the human account was
enrolled. The exclusion is identity scoping only: thresholds, model, window unchanged.
"""

from __future__ import annotations

import pytest
from test_context_feature_contract import account_alerts, baseline, windows_event

from ml.feature_pipeline import aggregate_wazuh_alerts
from ml.telemetry import account_observation_eligible, account_observation_issues

ANONYMOUS = {
    "targetUserName": "ANONYMOUS LOGON",
    "targetDomainName": "NT AUTHORITY",
    "targetUserSid": "S-1-5-7",
    "ipAddress": "::ffff:10.40.0.10",
    "logonType": "3",
}


def test_null_session_principal_is_proven_os_identity() -> None:
    assert not account_observation_eligible(ANONYMOUS)
    assert account_observation_issues(ANONYMOUS) == []


@pytest.mark.parametrize(
    "override",
    [
        {"targetUserSid": "S-1-5-21-1-2-3-1001"},  # local user merely named like it
        {"targetDomainName": "WIN11-TARGET"},
        {"targetUserName": "datn_lab01"},
        {"targetUserSid": ""},
    ],
)
def test_partial_or_spoofed_anonymous_identity_stays_observable(override) -> None:
    assert account_observation_eligible({**ANONYMOUS, **override})


def test_anonymous_logon_does_not_pollute_enrolled_human_window() -> None:
    snapshot = baseline()
    clean = aggregate_wazuh_alerts(account_alerts(), baseline=snapshot).incidents
    anonymous = windows_event(4624, ANONYMOUS, 5)
    noisy = aggregate_wazuh_alerts([*account_alerts(), anonymous], baseline=snapshot).incidents

    accounts = [x for x in noisy if x.incident.family_hint == "account"]
    unknown = [x for x in noisy if x.incident.family_hint == "unknown"]
    assert len(clean) == len(accounts) == len(unknown) == 1
    account = accounts[0]
    assert account.incident.features == clean[0].incident.features
    assert account.incident.features["unique_target_account_count"] == 1.0
    assert account.incident.context_status == "AVAILABLE"
    assert account.quality_status == "COMPLETE"
    assert not any(r.startswith("context:") for r in account.incident.review_reasons)
    # The excluded record remains auditable in its own non-actionable incident.
    assert unknown[0].quality_status == "PARTIAL"
    assert f"wazuh-alert:{anonymous.id}" in unknown[0].incident.raw_refs
    assert f"wazuh-alert:{anonymous.id}" not in account.incident.raw_refs


def test_unenrolled_human_still_blocks_after_anonymous_exclusion() -> None:
    # The fix must not hide a genuinely unknown human account.
    rows = [*account_alerts(account="not-enrolled-user"), windows_event(4624, ANONYMOUS, 5)]
    incidents = aggregate_wazuh_alerts(rows, baseline=baseline()).incidents
    account = next(x for x in incidents if x.incident.family_hint == "account")
    assert account.incident.context_status == "UNKNOWN"
    assert account.quality_status == "PARTIAL"
    assert "context:unknown_account_history" in account.incident.review_reasons
