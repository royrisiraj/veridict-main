import asyncio
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from app.config import Settings
from app.models import ThreatData, ThreatEvidence
from app.security.redact import redact_url
from app.security.ssrf import PinnedTransport, validate_public_destination

FEED_URL = "https://openphish.com/feed.txt"
CACHE_KEY = "veridict:openphish:feed:v1"


async def _download_feed() -> str:
    addresses = await asyncio.to_thread(validate_public_destination, "openphish.com")
    async with httpx.AsyncClient(transport=PinnedTransport("openphish.com", addresses), timeout=3, trust_env=False, follow_redirects=False) as client:
        async with asyncio.timeout(3):
            async with client.stream("GET", FEED_URL) as response:
                response.raise_for_status()
                chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > 4_000_000:
                        raise ValueError("Feed exceeds limit")
    lines = [redact_url(line) for line in chunks.decode().splitlines() if line.startswith(("https://", "http://"))]
    if not lines:
        raise ValueError("Empty or invalid feed")
    return "\n".join(lines)


async def _shared_cache_get(settings: Settings) -> str | None:
    try:
        async with httpx.AsyncClient(timeout=3, trust_env=False) as client:
            response = await client.post(
                settings.upstash_redis_rest_url.rstrip("/"),
                headers={"Authorization": "Bearer " + settings.upstash_redis_rest_token},
                json=["GET", CACHE_KEY],
            )
            response.raise_for_status()
            value = response.json().get("result")
            return value if isinstance(value, str) and value else None
    except Exception:
        # The provider feed remains authoritative when the shared optimization is down.
        return None


async def _shared_cache_set(settings: Settings, feed: str) -> None:
    try:
        async with httpx.AsyncClient(timeout=3, trust_env=False) as client:
            response = await client.post(
                settings.upstash_redis_rest_url.rstrip("/"),
                headers={"Authorization": "Bearer " + settings.upstash_redis_rest_token},
                json=["SET", CACHE_KEY, feed, "EX", settings.openphish_cache_max_age],
            )
            response.raise_for_status()
    except Exception:
        # A cache write failure must not turn a successful live feed fetch into a false match.
        return


async def lookup_openphish(url: str, settings: Settings | None = None) -> ThreatEvidence:
    settings = settings or Settings()
    cache = Path(settings.openphish_cache_path)
    queried = datetime.now(timezone.utc).isoformat()
    result = ThreatEvidence(id="ti:1", status="INCOMPLETE", mode="live", data=ThreatData(provider="openphish", queried_at=queried))
    try:
        if settings.veridict_profile == "live-serverless":
            feed = await _shared_cache_get(settings)
            if feed is None:
                feed = await _download_feed()
                await _shared_cache_set(settings, feed)
            lines = feed.splitlines()
        else:
            fresh = cache.exists() and time.time() - cache.stat().st_mtime <= settings.openphish_cache_max_age
            if not fresh:
                feed = await _download_feed()
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(feed, encoding="utf-8")
            lines = cache.read_text(encoding="utf-8").splitlines()
        entries = {redact_url(line.strip()) for line in lines if line.strip()}
        if not entries:
            raise ValueError("Empty cache")
        result.status = "COMPLETE"
        result.data.matched = redact_url(url) in entries
    except (TimeoutError, httpx.TimeoutException):
        result.status = "TIMEOUT"
    except Exception:
        result.status = "FAILED"
    return result
