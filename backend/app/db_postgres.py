"""Postgres-backed reports and cross-instance EVM transaction coordination."""
import json
from contextlib import contextmanager

from app.models import InvestigationReport

REPORTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""

EVM_INTENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS evm_transaction_intents (
    report_id TEXT PRIMARY KEY,
    sender TEXT NOT NULL,
    root TEXT NOT NULL,
    nonce BIGINT NOT NULL,
    raw_transaction TEXT NOT NULL,
    transaction_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('signed', 'submitted', 'confirmed')),
    block_number BIGINT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sender, nonce)
)
"""


class PostgresDatabase:
    """Small sync pool suited to short Vercel Function invocations."""

    def __init__(self, database_url: str, max_size: int = 3, pool=None):
        if not database_url and pool is None:
            raise ValueError("DATABASE_URL is required for Postgres storage")
        if pool is None:
            from psycopg_pool import ConnectionPool

            pool = ConnectionPool(
                conninfo=database_url,
                min_size=0,
                max_size=max_size,
                timeout=5,
                open=False,
            )
            pool.open(wait=True, timeout=10)
        self.pool = pool
        try:
            with self.pool.connection() as connection:
                with connection.transaction():
                    connection.execute(REPORTS_SCHEMA)
                    connection.execute(EVM_INTENTS_SCHEMA)
        except Exception:
            self.pool.close()
            raise

    def save(self, report: InvestigationReport):
        payload = report.model_dump(mode="json", by_alias=True)
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self.pool.connection() as connection:
            with connection.transaction():
                cursor = connection.execute(
                    "INSERT INTO reports(report_id, payload) VALUES (%s, %s::jsonb) "
                    "ON CONFLICT (report_id) DO NOTHING",
                    (report.bundle.report_id, encoded),
                )
                if cursor.rowcount == 0:
                    row = connection.execute(
                        "SELECT payload FROM reports WHERE report_id = %s",
                        (report.bundle.report_id,),
                    ).fetchone()
                    existing = _decode_jsonb(row[0]) if row else None
                    if existing != payload:
                        raise ValueError("Report ID already exists with different content")

    def get(self, report_id: str) -> InvestigationReport | None:
        with self.pool.connection() as connection:
            row = connection.execute(
                "SELECT payload FROM reports WHERE report_id = %s", (report_id,),
            ).fetchone()
        if not row:
            return None
        return InvestigationReport.model_validate(_decode_jsonb(row[0]))

    @contextmanager
    def signer_lock(self, sender: str):
        """Serialize a signer across Function instances using a session advisory lock."""
        with self.pool.connection() as connection:
            connection.execute("SELECT pg_advisory_lock(hashtext(%s))", (sender,))
            connection.commit()
            try:
                yield EVMIntentStore(connection)
            finally:
                try:
                    connection.execute("SELECT pg_advisory_unlock(hashtext(%s))", (sender,))
                    connection.commit()
                except Exception:
                    connection.rollback()

    def close(self):
        self.pool.close()


class EVMIntentStore:
    """Transaction intents used only while the Postgres signer lock is held."""

    def __init__(self, connection):
        self.connection = connection

    def get(self, report_id: str):
        row = self.connection.execute(
            "SELECT report_id, sender, root, nonce, raw_transaction, transaction_hash, status, block_number "
            "FROM evm_transaction_intents WHERE report_id = %s",
            (report_id,),
        ).fetchone()
        if not row:
            return None
        keys = ("report_id", "sender", "root", "nonce", "raw_transaction", "transaction_hash", "status", "block_number")
        return dict(zip(keys, row))

    def create(self, report_id: str, sender: str, root: str, nonce: int, raw_transaction: str, transaction_hash: str):
        with self.connection.transaction():
            self.connection.execute(
                "INSERT INTO evm_transaction_intents "
                "(report_id, sender, root, nonce, raw_transaction, transaction_hash, status) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'signed')",
                (report_id, sender, root, nonce, raw_transaction, transaction_hash),
            )

    def mark_submitted(self, report_id: str):
        self._update(report_id, "submitted", None)

    def mark_confirmed(self, report_id: str, block_number: int):
        self._update(report_id, "confirmed", block_number)

    def _update(self, report_id: str, status: str, block_number: int | None):
        with self.connection.transaction():
            self.connection.execute(
                "UPDATE evm_transaction_intents SET status = %s, block_number = %s, updated_at = now() "
                "WHERE report_id = %s",
                (status, block_number, report_id),
            )


def _decode_jsonb(value):
    return json.loads(value) if isinstance(value, str) else value
