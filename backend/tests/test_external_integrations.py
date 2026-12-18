import json
import base64
from urllib.parse import parse_qs

import httpx
import pytest

from app.ai import risk_score
from app.chain.registry import AnchorUnavailableError, EVMRegistry, create_registry
from app.config import Settings
from app.intel import virustotal


def mock_client(module, handler, monkeypatch):
    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        module.httpx, "AsyncClient",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )


@pytest.mark.parametrize(
    "malicious,suspicious,severity,matched",
    [(2, 0, "malicious", True), (0, 3, "suspicious", True), (0, 0, "none", False)],
)
async def test_virustotal_maps_completed_scan_and_redacts_url(
    monkeypatch, malicious, suspicious, severity, matched,
):
    virustotal.CACHE.clear()
    requests = []

    async def handler(request):
        requests.append(request)
        if request.method == "GET" and "/urls/" in request.url.path:
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if request.method == "POST":
            assert request.headers["x-apikey"] == "test-key"
            assert "CANARY_SECRET" not in request.content.decode()
            assert parse_qs(request.content.decode())["url"] == ["https://public.example/?token=[REDACTED]"]
            return httpx.Response(200, json={"data": {"id": "scan-123"}})
        return httpx.Response(200, json={"data": {"attributes": {
            "status": "completed",
            "stats": {"malicious": malicious, "suspicious": suspicious,
                      "harmless": 63, "undetected": 30, "timeout": 0},
        }}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal(
        "https://public.example/?token=CANARY_SECRET", "test-key",
    )

    assert len(requests) == 3
    assert result.status == "COMPLETE"
    assert result.data.severity == severity
    assert result.data.matched is matched
    assert (result.data.malicious, result.data.suspicious, result.data.harmless,
            result.data.undetected, result.data.timeout) == (malicious, suspicious, 63, 30, 0)


async def test_virustotal_auth_failure_stays_unknown(monkeypatch):
    virustotal.CACHE.clear()

    async def handler(request):
        return httpx.Response(401, json={"error": "unauthorized"})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "bad-key")
    assert result.status == "FAILED"
    assert result.data.matched is None
    assert result.data.severity is None
    assert result._diagnostic == "VirusTotal authentication or permission failed (HTTP 401)."


async def test_virustotal_rate_limit_is_identified(monkeypatch):
    async def handler(request):
        return httpx.Response(429, json={"error": {"code": "QuotaExceededError"}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key")
    assert result.status == "FAILED"
    assert result._diagnostic == "Rate limited by VirusTotal (HTTP 429)."


async def test_virustotal_timeout_stays_unknown(monkeypatch):
    virustotal.CACHE.clear()

    async def handler(request):
        raise httpx.ReadTimeout("provider timed out", request=request)

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key")
    assert result.status == "TIMEOUT"
    assert result.data.matched is None
    assert result.data.severity is None


async def test_virustotal_pending_analysis_is_incomplete_with_bounded_polling(monkeypatch):
    requests = []

    async def handler(request):
        requests.append(request)
        if request.method == "GET" and "/urls/" in request.url.path:
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "pending-scan"}})
        return httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key", poll_timeout_seconds=0.01)
    assert result.status == "INCOMPLETE"
    assert result.data.malicious is None
    assert result._diagnostic.startswith("Analysis remained queued or in progress")
    assert len(requests) >= 3
    assert all("/analyses/pending-scan" in str(request.url) for request in requests[2:])


async def test_virustotal_timeout_while_waiting_for_analysis_is_identified(monkeypatch):
    async def handler(request):
        if request.method == "GET" and "/urls/" in request.url.path:
            return httpx.Response(404)
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "will-timeout"}})
        raise httpx.ReadTimeout("queued", request=request)

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key")
    assert result.status == "TIMEOUT"
    assert result._diagnostic == "Timed out while the analysis was queued or in progress."


async def test_virustotal_network_error_is_identified(monkeypatch):
    async def handler(request):
        raise httpx.ConnectError("offline", request=request)

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key")
    assert result.status == "FAILED"
    assert result._diagnostic == "Network error while contacting VirusTotal."


async def test_virustotal_keeps_polling_until_analysis_completes(monkeypatch):
    requests = []

    async def handler(request):
        requests.append(request)
        if request.method == "GET" and "/urls/" in request.url.path:
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "later-completes"}})
        if len(requests) == 2:
            return httpx.Response(200, json={"data": {"attributes": {"status": "in-progress"}}})
        return httpx.Response(200, json={"data": {"attributes": {
            "status": "completed",
            "stats": {"malicious": 0, "suspicious": 0, "harmless": 63, "undetected": 30, "timeout": 0},
        }}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key", poll_timeout_seconds=2)
    assert result.status == "COMPLETE"
    assert result.data.harmless == 63
    assert len(requests) == 3


async def test_virustotal_reuses_existing_completed_url_analysis(monkeypatch):
    virustotal.CACHE.clear()
    requests = []
    url = "https://public.example/"
    expected_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    async def handler(request):
        requests.append(request)
        assert request.method == "GET"
        assert request.url.path == f"/api/v3/urls/{expected_id}"
        return httpx.Response(200, json={"data": {"attributes": {
            "last_analysis_stats": {
                "malicious": 0, "suspicious": 0, "harmless": 63,
                "undetected": 30, "timeout": 0,
            },
        }}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal(url, "test-key")
    assert result.status == "COMPLETE"
    assert result.data.malicious == 0
    assert result.data.suspicious == 0
    assert result.data.harmless == 63
    assert result.data.undetected == 30
    assert len(requests) == 1
    assert "_diagnostic" not in result.model_dump(mode="json")


async def test_virustotal_zero_engine_url_report_falls_back_to_new_analysis(monkeypatch):
    virustotal.CACHE.clear()
    requests = []

    async def handler(request):
        requests.append(request)
        if request.method == "GET" and "/urls/" in request.url.path:
            return httpx.Response(200, json={"data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0},
            }}})
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "after-empty-report"}})
        return httpx.Response(200, json={"data": {"attributes": {
            "status": "completed",
            "stats": {"malicious": 0, "suspicious": 0, "harmless": 4, "undetected": 2, "timeout": 0},
        }}})

    mock_client(virustotal, handler, monkeypatch)
    result = await virustotal.lookup_virustotal("https://public.example/", "test-key")
    assert result.status == "COMPLETE"
    assert result.data.harmless == 4
    assert len(requests) == 3


async def test_groq_requests_strict_json_and_validates_complementary_percentages(monkeypatch):
    captured = []

    async def handler(request):
        captured.append(request)
        assert request.headers["Authorization"] == "Bearer test-key"
        return httpx.Response(200, json={"choices": [{"message": {
            "content": json.dumps({"risk_percentage": 27, "safe_percentage": 73}),
        }}]})

    mock_client(risk_score, handler, monkeypatch)
    result = await risk_score.estimate_risk_percentages([], "test-key", "openai/gpt-oss-20b")
    body = json.loads(captured[0].content)
    assert result == (27, 73)
    assert body["model"] == "openai/gpt-oss-20b"
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    assert body["include_reasoning"] is False


async def test_groq_invalid_percentage_response_is_omitted(monkeypatch):
    async def handler(request):
        return httpx.Response(200, json={"choices": [{"message": {
            "content": json.dumps({"risk_percentage": 140, "safe_percentage": -40}),
        }}]})

    mock_client(risk_score, handler, monkeypatch)
    assert await risk_score.estimate_risk_percentages([], "test-key") is None


async def test_groq_http_failure_is_omitted(monkeypatch):
    async def handler(request):
        return httpx.Response(401, json={"error": {"message": "unauthorized"}})

    mock_client(risk_score, handler, monkeypatch)
    assert await risk_score.estimate_risk_percentages([], "bad-key") is None


async def test_groq_timeout_is_omitted(monkeypatch):
    async def handler(request):
        raise httpx.ReadTimeout("provider timed out", request=request)

    mock_client(risk_score, handler, monkeypatch)
    assert await risk_score.estimate_risk_percentages([], "test-key") is None


@pytest.mark.parametrize("balance,funded", [(499, False), (500, True)])
def test_public_chain_signer_funding_check(balance, funded):
    class FakeEth:
        def get_transaction_count(self, sender, block_identifier=None):
            assert sender == "signer"
            assert block_identifier == "pending"
            return 7

        def get_balance(self, sender):
            assert sender == "signer"
            return balance

    class FakeWeb3:
        eth = FakeEth()

    class FakeFunction:
        def build_transaction(self, transaction):
            assert transaction == {"from": "signer", "nonce": 7, "chainId": 1}
            return {**transaction, "gas": 100, "maxFeePerGas": 5}

    registry = object.__new__(EVMRegistry)
    registry.web3 = FakeWeb3()
    registry.sender = "signer"
    registry.chain_id = 1
    if funded:
        assert registry._build_funded_transaction(FakeFunction())["gas"] == 100
    else:
        with pytest.raises(AnchorUnavailableError):
            registry._build_funded_transaction(FakeFunction())


def test_public_chain_rejects_missing_configuration_before_rpc_use():
    with pytest.raises(AnchorUnavailableError):
        create_registry(Settings(runtime_mode="native", chain_mode="public_chain"))
