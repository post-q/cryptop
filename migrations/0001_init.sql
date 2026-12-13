-- Report store bookkeeping: which runs observed, and the observation
-- window each Parquet chunk covers. Domain data stays in the chunks.
CREATE TABLE IF NOT EXISTS runs (
    run_id     INTEGER PRIMARY KEY,
    start_ts   INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    end_ts     INTEGER,
    stop_kind  TEXT    NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id  INTEGER PRIMARY KEY,
    run_id    INTEGER,
    first_ts  INTEGER NOT NULL,
    last_ts   INTEGER NOT NULL,
    domains   INTEGER NOT NULL,
    new       INTEGER NOT NULL DEFAULT 0
);
