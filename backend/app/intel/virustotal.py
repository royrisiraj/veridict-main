"""Optional VirusTotal URL scan adapter. Only redacted URLs are submitted."""
import asyncio
import base64
import hashlib
import re
import time
from datetime import datetime, timezone

import httpx

from app.models import ThreatData, ThreatEvidence
from app.security.redact import redact_url

API = "https://www.virustotal.com/api/v3"
CACHE: dict[str, tuple[float, ThreatEvidence]] = {}


def _read_stats(value: object) -> tuple[int, int, int, int, int] | None:
    if not isinstance(value, dict):
        return None
    malicious = value.get("malicious")
    suspicious = value.get("suspicious")
    harmless = value.get("harmless", 0)
    undetected = value.get("undetected", 0)
    timed_out = value.get("timeout", 0)
    counts = (malicious, suspicious, harmless, undetected, timed_out)
    if any(type(count) is not int or count < 0 for count in counts):
        return None
    return counts


def _complete_result(result: ThreatEvidence, counts: tuple[int, int, int, int, int]) -> ThreatEvidence:
    malicious, suspicious, harmless, undetected, timed_out = counts
    result.status = "COMPLETE"
    result.data.severity = "malicious" if malicious else "suspicious" if suspicious else "none"
    result.data.matched = result.data.severity != "none"
    if sum(counts[:4]) == 0:
        result._diagnostic = "Analysis completed but returned zero responding engines."
    (result.data.malicious, result.data.suspicious, result.data.harmless,
     result.data.undetected, result.data.timeout) = counts
    if len(CACHE) >= 512:
        CACHE.pop(next(iter(CACHE)))
    return result


async def lookup_virustotal(url: str, key: str, poll_timeout_seconds: float = 30) -> ThreatEvidence:
    result = ThreatEvidence(
        id="ti:3", status="UNCONFIGURED", mode="live",
        data=ThreatData(provider="virus_total", queried_at=datetime.now(timezone.utc).isoformat()),
    )
    if not key:
        result._diagnostic = "API key is not configured."
        return result

    safe_url = redact_url(url)
    cache_key = hashlib.sha256(safe_url.encode()).hexdigest()
    cached = CACHE.get(cache_key)
    if cached and cached[0] > time.monotonic() and cached[1].data.malicious is not None:
        return cached[1].model_copy(deep=True)
    if cached:
        CACHE.pop(cache_key, None)

    phase = "checking the existing URL report"
    try:
        async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as client:
            async with asyncio.timeout(max(1, poll_timeout_seconds)):
                # Reuse VirusTotal's completed URL analysis before submitting a new scan.
                # URL IDs are URL-safe base64 without padding, as required by VT v3.
                url_id = base64.urlsafe_b64encode(safe_url.encode("utf-8")).decode("ascii").rstrip("=")
                url_response = await client.get(f"{API}/urls/{url_id}", headers={"x-apikey": key})
                if url_response.status_code == 200:
                    attrs = (url_response.json().get("data") or {}).get("attributes")
                    counts = _read_stats(attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None)
                    if counts is not None and sum(counts[:4]) > 0:
                        _complete_result(result, counts)
                        CACHE[cache_key] = (time.monotonic() + 900, result.model_copy(deep=True))
                        return result
                elif url_response.status_code != 404:
                    url_response.raise_for_status()

                phase = "submitting a URL analysis"
                response = await client.post(
                    f"{API}/urls", headers={"x-apikey": key}, data={"url": safe_url},
                )
                response.raise_for_status()
                analysis_id = response.json().get("data", {}).get("id")
                if not isinstance(analysis_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", analysis_id):
                    raise ValueError("Invalid VirusTotal scan response")

                poll_deadline = time.monotonic() + max(0, poll_timeout_seconds)
                phase = "waiting for the analysis"
                while time.monotonic() <= poll_deadline:
                    analysis_response = await client.get(
                        f"{API}/analyses/{analysis_id}", headers={"x-apikey": key},
                    )
                    analysis_response.raise_for_status()
                    body = analysis_response.json()
                    data = body.get("data")
                    attributes = data.get("attributes") if isinstance(data, dict) else None
                    if not isinstance(attributes, dict):
                        raise ValueError("Invalid VirusTotal analysis response")
                    if attributes.get("status") == "completed":
                        counts = _read_stats(attributes.get("stats"))
                        if counts is None:
                            raise ValueError("Invalid VirusTotal stats")
                        _complete_result(result, counts)
                        CACHE[cache_key] = (time.monotonic() + 900, result.model_copy(deep=True))
                        return result
                    remaining = poll_deadline - time.monotonic()
                    if remaining > 0:
                        await asyncio.sleep(min(1, remaining))
        result.status = "INCOMPLETE"
        result._diagnostic = f"Analysis remained queued or in progress after {poll_timeout_seconds:g} seconds."
    except (TimeoutError, httpx.TimeoutException):
        result.status = "TIMEOUT"
        result._diagnostic = ("Timed out while the analysis was queued or in progress."
                              if phase == "waiting for the analysis"
                              else f"Timed out while {phase}.")
    except httpx.HTTPStatusError as exc:
        result.status = "FAILED"
        code = exc.response.status_code
        if code == 429:
            result._diagnostic = "Rate limited by VirusTotal (HTTP 429)."
        elif code in {401, 403}:
            result._diagnostic = f"VirusTotal authentication or permission failed (HTTP {code})."
        else:
            result._diagnostic = f"VirusTotal API returned HTTP {code}."
    except httpx.NetworkError:
        result.status = "FAILED"
        result._diagnostic = "Network error while contacting VirusTotal."
    except (ValueError, KeyError, TypeError):
        result.status = "FAILED"
        result._diagnostic = "VirusTotal returned an invalid response or engine-count payload."
    except Exception:
        result.status = "FAILED"
        result._diagnostic = "Unexpected VirusTotal client error."
    return result
