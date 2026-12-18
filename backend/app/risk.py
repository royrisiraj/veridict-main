"""The only component allowed to assign a final risk state."""
from app.models import CoverageMap, Evidence, RiskClass


def classify_virustotal(evidence: list[Evidence]) -> tuple[RiskClass, int | None, int | None]:
    """Use VT votes alone: risk=(malicious+suspicious)/responding; safe=harmless/responding.

    Undetected and timed-out engines remain separate and do not count as harmless.
    Suspicious votes trigger MALICIOUS while remaining separately represented in evidence.
    """
    vt = next((item for item in evidence if item.type == "threat_intel"
               and item.data.provider == "virus_total"), None)
    if vt is None or vt.status != "COMPLETE":
        return RiskClass.INCONCLUSIVE, None, None
    counts = (vt.data.malicious, vt.data.suspicious, vt.data.harmless,
              vt.data.undetected, vt.data.timeout)
    if any(value is None for value in counts):
        return RiskClass.INCONCLUSIVE, None, None
    malicious, suspicious, harmless, undetected, _timeout = counts
    responding = malicious + suspicious + harmless + undetected
    if responding <= 0:
        return RiskClass.INCONCLUSIVE, None, None
    verdict = RiskClass.MALICIOUS if malicious + suspicious > 0 else RiskClass.SAFE
    risk_score = round((malicious + suspicious) / responding * 100)
    confirmed_harmless_score = round(harmless / responding * 100)
    return verdict, risk_score, confirmed_harmless_score


def classify(evidence: list[Evidence], coverage: CoverageMap) -> RiskClass:
    urls = [e.data for e in evidence if e.type == "url"]
    tls = [e.data for e in evidence if e.type == "tls" and e.status == "COMPLETE"]
    redirects = [e.data for e in evidence if e.type == "redirect"]
    patterns = {e.data.pattern_type for e in evidence if e.type == "message_span"}
    credential = bool(patterns & {"credential_harvesting", "otp_request", "seed_phrase_request"})
    typo = any(u.typosquat_target or u.homograph_detected for u in urls)
    confirmed = any(u.confirmed_impersonation for u in urls)
    invalid_tls = any(t.hostname_ok is False or t.expired is True or t.trusted is False for t in tls)
    tls_failure = any(t.hostname_ok is False or t.expired is True for t in tls)
    brand = any(u.brand_impersonation for u in urls) or "brand_impersonation" in patterns
    cross_domain = any(r.untrusted_destination for r in redirects)
    if (any(e.type == "threat_intel" and e.status == "COMPLETE" and e.data.matched is True
            and not (e.data.provider == "virus_total" and e.data.severity == "suspicious") for e in evidence)
        or (confirmed and invalid_tls and credential)):
        return RiskClass.CONFIRMED_MALICIOUS
    if typo or (brand and (credential or cross_domain or tls_failure)) or any(r.ssrf_blocked for r in redirects):
        return RiskClass.HIGH_RISK
    if (any(t.self_signed is True or t.expired is True or t.trusted is False or t.hostname_ok is False for t in tls)
        or any(r.cross_domain_hops > 2 or r.loop_detected or r.limit_reached for r in redirects)
        or (any(u.suspicious_tld for u in urls) and "urgency" in patterns)
        or any(u.obfuscated for u in urls)
        or any(e.type == "threat_intel" and e.status == "COMPLETE" and e.data.provider == "virus_total"
            and e.data.severity == "suspicious" for e in evidence)):
        return RiskClass.SUSPICIOUS
    if any(value != "COMPLETE" for value in coverage.model_dump().values()):
        return RiskClass.INCONCLUSIVE
    return RiskClass.LOW_RISK
