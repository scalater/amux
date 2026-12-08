-- FHL-807: whose account each worker launch ran on, and for whom.
--
-- One row per launch that started (worker `session`, unix seconds
-- `started_at`). `account` is `project` (the cell's own sign-in) or
-- `requester` (the person's own seat); `person` is the card's requester
-- (`member:<email>`, `owner`, or '' when nobody can be named); `provider` is
-- the CLI it launched (`claude`, `codex`, ...).
--
-- GET /api/usage/by-person credits each token_ledger turn to the latest launch
-- of its worker at or before the turn, so per-person usage needs no change to
-- how the ledger is written.
CREATE TABLE IF NOT EXISTS lane_accounts (
    session    TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    account    TEXT NOT NULL,
    person     TEXT NOT NULL DEFAULT '',
    provider   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (session, started_at)
);
