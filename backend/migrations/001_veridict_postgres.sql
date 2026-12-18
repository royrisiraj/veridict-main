-- Idempotent bootstrap for the live-serverless report and EVM intent stores.
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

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
);
