-- FHL-788F2: whose account runs a cell's cards.
--
-- cell_settings: settings this cell pulls from the hub (today `run_as`:
-- `project` or `requester`). The last value read stays in force when the hub
-- does not answer; with none ever read the cell runs as `project`.
CREATE TABLE IF NOT EXISTS cell_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    fetched_at INTEGER NOT NULL
);

-- seat_exhaustion: an account's provider that hit its usage limit, and until
-- when. `account` is `project` or the person (`member:<email>`). Read when a
-- worker launches or fails over, so a seat that is out is not chosen again
-- before its reset.
CREATE TABLE IF NOT EXISTS seat_exhaustion (
    account  TEXT NOT NULL,
    provider TEXT NOT NULL,
    until    INTEGER NOT NULL,
    seen_at  INTEGER NOT NULL,
    PRIMARY KEY (account, provider)
);
