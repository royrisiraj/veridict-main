"""Mock-only checks for the Vercel live-serverless adapters."""
import asyncio
import json
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest

from app.config import Settings
from app.chain.registry import EVMRegistry
from app.db_postgres import PostgresDatabase
from app.deployment import FixtureReportStore, fixture_report_id
from app.intel import openphish
from app.main import create_app
from app.pipeline import investigate
from fastapi.testclient import TestClient


def live_settings(**overrides):
    values = {
        "runtime_mode": "serverless",
        "veridict_profile": "live-serverless",
        "chain_mode": "public_chain",
        "live_checks": True,
        "database_url": "postgresql://unit-test.invalid/veridict",
        "upstash_redis_rest_url": "https://cache.unit-test.invalid",
        "upstash_redis_rest_token": "test-token",
    }
    return Settings(**(values | overrides))


class FakeCursor:
    def __init__(self, rowcount=0):
        self.rowcount = rowcount


class FakeConnection:
    def __init__(self, pool):
        self.pool = pool

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def transaction(self):
        return self

    def execute(self, statement, parameters=()):
        if statement.startswith("INSERT INTO reports"):
            report_id, encoded = parameters
            if report_id in self.pool.reports:
                return FakeCursor(0)
            self.pool.reports[report_id] = json.loads(encoded)
            return FakeCursor(1)
        if statement.startswith("SELECT payload FROM reports"):
            return FakeResult(self.pool.reports.get(parameters[0]))
        return FakeCursor(1)


class FakeResult:
    def __init__(self, value):
        self.value = value

    def fetchone(self):
        return (self.value,) if self.value is not None else None


class FakePool:
    def __init__(self):
        self.reports = {}
        self.closed = False

    def connection(self):
        return FakeConnection(self)

    def close(self):
        self.closed = True


def test_postgres_report_store_round_trip_and_idempotency():
    pool = FakePool()
    database = PostgresDatabase("", pool=pool)
    report = FixtureReportStore().get(fixture_report_id("benign-1"))
    database.save(report)
    database.save(report)
    assert database.get(report.bundle.report_id) == report

    changed = report.model_copy(update={
        "bundle": report.bundle.model_copy(update={"normalized_url": "https://changed.example/"}),
    })
    with pytest.raises(ValueError, match="different content"):
        database.save(changed)
    database.close()
    assert pool.closed


async def test_openphish_live_profile_uses_shared_cache_without_feed_download(monkeypatch):
    settings = live_settings()
    requests = []

    async def handler(request):
        requests.append(request)
        assert request.headers["Authorization"] == "Bearer test-token"
        return httpx.Response(200, json={"result": "https://listed.example/"})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        openphish.httpx, "AsyncClient",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )

    async def should_not_download():
        raise AssertionError("A shared cache hit should not download the feed")

    monkeypatch.setattr(openphish, "_download_feed", should_not_download)
    result = await openphish.lookup_openphish("https://listed.example/", settings)
    assert len(requests) == 1
    assert result.status == "COMPLETE"
    assert result.data.matched is True


async def test_pipeline_enforces_request_bound_deadline(monkeypatch):
    async def slow_pipeline(*args, **kwargs):
        await asyncio.sleep(0.1)

    monkeypatch.setattr("app.pipeline._investigate", slow_pipeline)
    with pytest.raises(TimeoutError):
        await investigate(
            None, None, None, None, None, lambda _: None,
            deadline_seconds=0.01,
        )


def test_live_serverless_profile_requires_durable_services():
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Settings(
            runtime_mode="serverless", veridict_profile="live-serverless",
            chain_mode="public_chain", live_checks=True,
            upstash_redis_rest_url="https://cache.unit-test.invalid",
            upstash_redis_rest_token="test-token",
        )
    assert live_settings().veridict_profile == "live-serverless"


def test_live_serverless_rpc_outage_keeps_service_up_but_verification_fails_closed(monkeypatch):
    import app.main as main

    class FakePostgresDatabase:
        def get(self, report_id):
            return FixtureReportStore().get(report_id)

        def close(self):
            pass

    monkeypatch.setattr(main, "PostgresDatabase", FakePostgresDatabase)

    def rpc_unavailable(*args):
        from app.chain.registry import AnchorUnavailableError
        raise AnchorUnavailableError("sanitized RPC outage")

    monkeypatch.setattr(main, "create_registry", rpc_unavailable)
    app = create_app(live_settings(), database_factory=FakePostgresDatabase)
    with TestClient(app) as client:
        health = client.get("/health").json()
        assert health["verification_mode"] == "UNAVAILABLE"
        assert health["report_storage"] == "postgres"
        report_id = fixture_report_id("benign-1")
        assert client.post(f"/api/reports/{report_id}/verify", json={}).status_code == 503


@pytest.mark.parametrize("status,expected_broadcasts", [("signed", 1), ("submitted", 0), ("confirmed", 0)])
def test_evm_retry_reuses_persisted_transaction_without_duplicate_broadcast(status, expected_broadcasts):
    report_id = "0x" + "a" * 64
    root = "0x" + "b" * 64
    tx_hash = "0x" + "c" * 64
    intent = {
        "report_id": report_id, "sender": "signer", "root": root, "nonce": 9,
        "raw_transaction": "01", "transaction_hash": tx_hash,
        "status": status, "block_number": 22 if status == "confirmed" else None,
    }

    class Intents:
        def get(self, _report_id):
            return intent

        def mark_submitted(self, _report_id):
            intent["status"] = "submitted"

        def mark_confirmed(self, _report_id, block_number):
            intent.update(status="confirmed", block_number=block_number)

    class Coordinator:
        @contextmanager
        def signer_lock(self, _sender):
            yield Intents()

    class FakeEth:
        def __init__(self):
            self.broadcasts = []

        def send_raw_transaction(self, raw):
            self.broadcasts.append(raw)
            return bytes.fromhex(tx_hash[2:])

        def wait_for_transaction_receipt(self, received_hash, timeout):
            assert received_hash == tx_hash
            assert timeout == 30
            return SimpleNamespace(status=1, blockNumber=22)

    eth = FakeEth()
    registry = object.__new__(EVMRegistry)
    registry.web3 = SimpleNamespace(eth=eth)
    registry.key = "configured-signer"
    registry.sender = "signer"
    registry.address = "0x0000000000000000000000000000000000000001"
    registry.chain_id = 1

    result = registry._register_with_intent_store(report_id, root, None, Coordinator())
    assert len(eth.broadcasts) == expected_broadcasts
    assert result.tx_hash == tx_hash
    assert result.block_number == 22
    assert intent["status"] == "confirmed"
