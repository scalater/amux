-- The person who follows a card on the human side (api/card_assignee.rs).
--
-- `requester` says whose account a card's work uses and never changes. In a
-- cell shared by several people, someone also has to answer for the card day
-- to day: the assignee. It starts as the requester and can be handed to
-- another member of the cell; each hand-over is kept in issue_assignments.
-- A needs-you notification goes to the assignee only.
--
-- Values use the requester spelling: `member:<email>`, or the owner label.
-- ADDCOL: issues assignee TEXT

-- Existing cards: the assignee is the requester.
UPDATE issues SET assignee = requester WHERE assignee IS NULL AND requester IS NOT NULL;

-- New cards: the assignee follows the requester when it is first stamped
-- (create stamps it with an UPDATE; the epic trigger also sets it by UPDATE).
DROP TRIGGER IF EXISTS issues_assignee_from_requester;
CREATE TRIGGER issues_assignee_from_requester AFTER UPDATE OF requester ON issues
WHEN NEW.assignee IS NULL AND NEW.requester IS NOT NULL
BEGIN
    UPDATE issues SET assignee = NEW.requester WHERE id = NEW.id;
END;

DROP TRIGGER IF EXISTS issues_assignee_on_insert;
CREATE TRIGGER issues_assignee_on_insert AFTER INSERT ON issues
WHEN NEW.assignee IS NULL AND NEW.requester IS NOT NULL
BEGIN
    UPDATE issues SET assignee = NEW.requester WHERE id = NEW.id;
END;

-- Every hand-over: from whom, to whom, by whom, when (unix seconds).
CREATE TABLE IF NOT EXISTS issue_assignments (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    issue_id  TEXT    NOT NULL,
    from_who  TEXT,
    to_who    TEXT    NOT NULL,
    by_who    TEXT    NOT NULL,
    at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_issue_assignments_issue ON issue_assignments(issue_id, id);

-- Push subscriptions remember whose device they are, so a needs-you
-- notification can reach the assignee alone. NULL is the owner's device.
-- ADDCOL: push_subscriptions member TEXT

-- Needs-you notifications already sent, one per card transition (the change
-- log seq), and the point the sender has read up to.
CREATE TABLE IF NOT EXISTS needsyou_notifications (
    change_seq INTEGER PRIMARY KEY,
    issue_id   TEXT    NOT NULL,
    assignee   TEXT,
    delivered  INTEGER NOT NULL DEFAULT 0,
    at         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS needsyou_notify_cursor (
    id  INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL
);
