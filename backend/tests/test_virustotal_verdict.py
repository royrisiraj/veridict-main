import pytest

from app.models import ThreatData, ThreatEvidence
from app.deployment import FixtureReportStore, fixture_report_id
from app.models import InvestigationReport
from app.risk import classify_virustotal


def threat(provider, status, *, malicious=None, suspicious=None, harmless=None,
           undetected=None, timeout=None, severity=None, matched=None):
    return ThreatEvidence(
        id=f"ti:{ {'virus_total': 1, 'openphish': 2, 'google_safe_browsing': 3}[provider] }",
        status=status,
        mode="live",
        data=ThreatData(
            provider=provider, queried_at="2026-12-18T00:00:00Z", matched=matched,
            severity=severity, malicious=malicious, suspicious=suspicious,
            harmless=harmless, undetected=undetected, timeout=timeout,
        ),
    )


def test_zero_detections_safe_even_when_secondary_providers_unavailable():
    evidence = [
        threat("openphish", "FAILED"),
        threat("google_safe_browsing", "UNCONFIGURED"),
        threat("virus_total", "COMPLETE", malicious=0, suspicious=0, harmless=63,
               undetected=30, timeout=0, severity="none", matched=False),
    ]
    verdict, risk_score, harmless_score = classify_virustotal(evidence)
    assert verdict == "SAFE"
    assert risk_score == 0
    assert harmless_score == 68


def test_malicious_vote_overrides_clean_or_missing_secondary_providers():
    evidence = [
        threat("openphish", "COMPLETE", matched=False),
        threat("google_safe_browsing", "FAILED"),
        threat("virus_total", "COMPLETE", malicious=1, suspicious=0, harmless=63,
               undetected=29, timeout=0, severity="malicious", matched=True),
    ]
    verdict, risk_score, harmless_score = classify_virustotal(evidence)
    assert verdict == "MALICIOUS"
    assert risk_score == 1
    assert harmless_score == 68


def test_suspicious_vote_is_separate_in_evidence_and_triggers_malicious_verdict():
    result = threat("virus_total", "COMPLETE", malicious=0, suspicious=1, harmless=63,
                    undetected=29, timeout=0, severity="suspicious", matched=True)
    assert result.data.suspicious == 1
    assert classify_virustotal([result])[0] == "MALICIOUS"


@pytest.mark.parametrize("status", ["FAILED", "TIMEOUT", "INCOMPLETE", "UNCONFIGURED"])
def test_unavailable_virustotal_is_inconclusive(status):
    verdict, risk_score, harmless_score = classify_virustotal([threat("virus_total", status)])
    assert verdict == "INCONCLUSIVE"
    assert risk_score is None
    assert harmless_score is None


def test_completed_analysis_with_zero_engines_is_inconclusive():
    result = threat("virus_total", "COMPLETE", malicious=0, suspicious=0,
                    harmless=0, undetected=0, timeout=0, severity="none", matched=False)
    assert classify_virustotal([result]) == ("INCONCLUSIVE", None, None)


def test_report_records_score_method_and_fixture_json_omits_it():
    fixture = FixtureReportStore().get(fixture_report_id("benign-1"))
    fixture_json = fixture.model_dump(mode="json", by_alias=True)
    assert "score_method" not in fixture_json

    live_payload = fixture.model_dump(mode="json", by_alias=True)
    live_payload.update(risk_percentage=0, safe_percentage=68,
                        score_method="virustotal_engine_votes_v1")
    live = InvestigationReport.model_validate(live_payload)
    assert live.risk_percentage == 0
    assert live.safe_percentage == 68
    assert live.model_dump(mode="json")["score_method"] == "virustotal_engine_votes_v1"
