//! The person who follows a card on the human side (migration 0171,
//! `issues.assignee`).
//!
//! `requester` (see `card_requester`) is whose account a card's work runs on
//! and never changes. When several people share a cell, each card also needs
//! one person who answers for it: the assignee.
//!
//! - A card's assignee starts as its requester (database triggers, so every
//!   path that stamps a requester also sets the assignee).
//! - The current assignee, or a cell admin (the owner, or a member the owner
//!   made admin), can hand the card to another member of the cell. A person
//!   who is not a member, or was offboarded, is refused.
//! - Each hand-over is kept in `issue_assignments` (from, to, by, at) and as a
//!   line in the card's log.
//! - A needs-you notification goes to the assignee's devices only
//!   ([`due_needsyou`], `runtime_jobs::needsyou_notify`).
//!
//! Values use the requester spelling: `member:<email>` or the owner label.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// One hand-over of a card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assignment {
    pub from: Option<String>,
    pub to: String,
    pub by: String,
    pub at: i64,
}

/// Why a hand-over was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The card does not exist (or was deleted).
    NotFound,
    /// The caller is neither the assignee nor a cell admin.
    NotAllowed,
    /// The new assignee is not a current member of this cell.
    NotAMember(String),
    /// The new assignee could not be read as a person.
    Invalid,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NotFound => "not_found",
            Refusal::NotAllowed => "assignee_change_not_allowed",
            Refusal::NotAMember(_) => "assignee_not_a_member",
            Refusal::Invalid => "assignee_invalid",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Refusal::NotFound => "card not found".into(),
            Refusal::NotAllowed => {
                "only the card's assignee or a cell admin can hand the card over".into()
            }
            Refusal::NotAMember(who) => format!("{who} is not a member of this cell"),
            Refusal::Invalid => {
                "assignee must be a member's email, `member:<email>`, or the owner".into()
            }
        }
    }
}

/// Read a person the way requester values are written. Accepts `member:<email>`,
/// a bare email, `owner`, or the configured owner label. Emails are lower-cased.
pub fn normalize_person(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let owner = super::card_requester::owner_label();
    if raw.eq_ignore_ascii_case("owner") || raw == owner {
        return Some(owner);
    }
    let email = raw.strip_prefix("member:").unwrap_or(raw).trim().to_lowercase();
    let valid = email.len() <= 320
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
        })
        && !email.chars().any(|c| c.is_whitespace() || c == ',');
    if !valid {
        return None;
    }
    let person = format!("member:{email}");
    // The owner label may itself be a member spelling (AMUX_OWNER_REQUESTER).
    if person == owner {
        return Some(owner);
    }
    Some(person)
}

/// The email of a `member:<email>` value.
pub fn email_of(person: &str) -> Option<&str> {
    person.strip_prefix("member:")
}

/// Whether a person may hold cards in this cell: the owner, or a member that
/// exists and was not offboarded.
pub fn is_cell_member(conn: &Connection, person: &str) -> rusqlite::Result<bool> {
    if person == super::card_requester::owner_label() {
        return Ok(true);
    }
    let Some(email) = email_of(person) else {
        return Ok(false);
    };
    let found: Option<Option<i64>> = conn
        .query_row(
            "SELECT offboarded_at FROM org_members WHERE lower(email) = lower(?1)",
            params![email],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?;
    Ok(matches!(found, Some(None)))
}

/// The card's assignee, if any.
pub fn read(conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT assignee FROM issues WHERE id = ?1",
            params![id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// The card's hand-overs, oldest first.
pub fn history(conn: &Connection, id: &str) -> rusqlite::Result<Vec<Assignment>> {
    let mut stmt = conn.prepare(
        "SELECT from_who, to_who, by_who, at FROM issue_assignments \
          WHERE issue_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![id], |r| {
            Ok(Assignment {
                from: r.get(0)?,
                to: r.get(1)?,
                by: r.get(2)?,
                at: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// A card's requester and assignee.
pub type People = (Option<String>, Option<String>);

/// Requester and assignee of every live card that has either, by card id. One
/// query for a whole list page.
pub fn people_by_card(conn: &Connection) -> rusqlite::Result<std::collections::HashMap<String, People>> {
    let mut stmt = conn.prepare(
        "SELECT id, requester, assignee FROM issues \
          WHERE deleted IS NULL AND (requester IS NOT NULL OR assignee IS NOT NULL)",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?),
            ))
        })?
        .collect::<Result<std::collections::HashMap<_, _>, _>>()?;
    Ok(rows)
}

/// Who is asking for a hand-over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// `member:<email>` or the owner label; None for an unproven caller.
    pub person: Option<String>,
    /// The owner, or a member the owner made admin.
    pub admin: bool,
}

/// A hand-over that was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handover {
    pub from: Option<String>,
    pub to: String,
    pub by: String,
    /// False when the card already had that assignee (nothing written).
    pub changed: bool,
}

/// Check and apply a hand-over in the caller's transaction. Writes the column
/// and the history row; the caller adds the log line and bumps the card's rev.
pub fn hand_over(
    conn: &Connection,
    id: &str,
    raw_to: &str,
    caller: &Caller,
    now: i64,
) -> Result<Handover, HandoverError> {
    let exists: Option<Option<String>> = conn
        .query_row(
            "SELECT assignee FROM issues WHERE id = ?1 AND deleted IS NULL",
            params![id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?;
    let Some(current) = exists else {
        return Err(Refusal::NotFound.into());
    };
    let Some(by) = caller.person.clone() else {
        return Err(Refusal::NotAllowed.into());
    };
    let is_assignee = current.as_deref() == Some(by.as_str());
    if !(is_assignee || caller.admin) {
        return Err(Refusal::NotAllowed.into());
    }
    let Some(to) = normalize_person(raw_to) else {
        return Err(Refusal::Invalid.into());
    };
    if !is_cell_member(conn, &to)? {
        return Err(Refusal::NotAMember(to).into());
    }
    if current.as_deref() == Some(to.as_str()) {
        return Ok(Handover {
            from: current,
            to,
            by,
            changed: false,
        });
    }
    conn.execute(
        "UPDATE issues SET assignee = ?1 WHERE id = ?2",
        params![to, id],
    )?;
    conn.execute(
        "INSERT INTO issue_assignments (issue_id, from_who, to_who, by_who, at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, current, to, by, now],
    )?;
    Ok(Handover {
        from: current,
        to,
        by,
        changed: true,
    })
}

/// A refusal, or a database error.
#[derive(Debug)]
pub enum HandoverError {
    Refused(Refusal),
    Db(rusqlite::Error),
}

impl From<Refusal> for HandoverError {
    fn from(r: Refusal) -> Self {
        HandoverError::Refused(r)
    }
}

impl From<rusqlite::Error> for HandoverError {
    fn from(e: rusqlite::Error) -> Self {
        HandoverError::Db(e)
    }
}

/// The log line a hand-over leaves on the card.
pub fn log_line(h: &Handover) -> String {
    format!(
        "{}: assigned to {} (was {})",
        h.by,
        h.to,
        h.from.as_deref().unwrap_or("nobody")
    )
}

// ---- needs-you notifications -----------------------------------------------

/// A card that entered needs-you and whose assignee has not been told yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueNotice {
    pub change_seq: i64,
    pub issue_id: String,
    pub title: String,
    /// None: the card has no assignee, so nobody is notified.
    pub assignee: Option<String>,
}

/// Where the sender has read the change log up to. On the first run it starts
/// at the end of the log, so old transitions are not replayed.
pub fn notify_cursor(conn: &Connection) -> rusqlite::Result<i64> {
    let have: Option<i64> = conn
        .query_row("SELECT seq FROM needsyou_notify_cursor WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    if let Some(seq) = have {
        return Ok(seq);
    }
    let end: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM board_change_log",
        [],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO needsyou_notify_cursor (id, seq) VALUES (1, ?1)",
        params![end],
    )?;
    Ok(end)
}

/// Cards that moved into needs-you after the cursor, one per transition, in
/// order. A card that was already in needs-you and only changed some other
/// field is not a new transition.
pub fn due_needsyou(conn: &Connection, after_seq: i64, limit: usize) -> rusqlite::Result<Vec<DueNotice>> {
    let mut stmt = conn.prepare(
        "SELECT c.seq, c.row_id, COALESCE(i.title, ''), i.assignee \
           FROM board_change_log c \
           JOIN issues i ON i.id = c.row_id \
          WHERE c.seq > ?1 AND c.table_name = 'issues' \
            AND c.new_status = 'needsyou' AND c.old_status IS NOT 'needsyou' \
            AND i.deleted IS NULL \
            AND NOT EXISTS (SELECT 1 FROM needsyou_notifications n WHERE n.change_seq = c.seq) \
          ORDER BY c.seq LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![after_seq, limit as i64], |r| {
            Ok(DueNotice {
                change_seq: r.get(0)?,
                issue_id: r.get(1)?,
                title: r.get(2)?,
                assignee: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Record a notice as handled (delivered or not) and move the cursor past it.
pub fn record_notice(conn: &Connection, n: &DueNotice, delivered: usize, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO needsyou_notifications (change_seq, issue_id, assignee, delivered, at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![n.change_seq, n.issue_id, n.assignee, delivered as i64, now],
    )?;
    conn.execute(
        "INSERT INTO needsyou_notify_cursor (id, seq) VALUES (1, ?1) \
         ON CONFLICT(id) DO UPDATE SET seq = MAX(seq, excluded.seq)",
        params![n.change_seq],
    )?;
    Ok(())
}

/// The push subscription owner a person's notifications go to: the owner's
/// devices are stored with no member (NULL); a member's with `member:<email>`.
pub fn subscription_member_for(person: &str) -> Option<String> {
    if person == super::card_requester::owner_label() && email_of(person).is_none() {
        None
    } else {
        Some(person.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::migrate;

    fn conn() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        migrate::apply_all(&mut c).unwrap();
        c
    }

    fn member(c: &Connection, email: &str) {
        c.execute(
            "INSERT INTO org_members (id, email, name, role, joined_at) VALUES (?1, ?1, ?1, 'member', 1)",
            params![email],
        )
        .unwrap();
    }

    fn card(c: &Connection, id: &str, requester: Option<&str>) {
        c.execute(
            "INSERT INTO issues (id, title, status, created, updated) VALUES (?1, ?1, 'todo', 1, 1)",
            params![id],
        )
        .unwrap();
        if let Some(r) = requester {
            super::super::card_requester::stamp(
                c,
                id,
                &super::super::card_requester::Source::Person(r.into()),
            )
            .unwrap();
        }
    }

    fn as_member(email: &str) -> Caller {
        Caller {
            person: Some(format!("member:{email}")),
            admin: false,
        }
    }

    fn set_status(c: &Connection, id: &str, status: &str) {
        c.execute("UPDATE issues SET status = ?1 WHERE id = ?2", params![status, id])
            .unwrap();
    }

    // FHL-788B S1: a member's card has that member as requester and assignee.
    #[test]
    fn a_new_card_is_assigned_to_its_requester() {
        let c = conn();
        member(&c, "ana@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        assert_eq!(
            super::super::card_requester::read(&c, "C-1").unwrap().as_deref(),
            Some("member:ana@example.test")
        );
        assert_eq!(read(&c, "C-1").unwrap().as_deref(), Some("member:ana@example.test"));
    }

    #[test]
    fn a_child_card_takes_the_parent_requester_as_assignee() {
        let c = conn();
        card(&c, "G-1", Some("member:ana@example.test"));
        c.execute(
            "INSERT INTO issues (id, title, status, epic, created, updated) VALUES ('C-1','C-1','todo','G-1',1,1)",
            [],
        )
        .unwrap();
        assert_eq!(read(&c, "C-1").unwrap().as_deref(), Some("member:ana@example.test"));
    }

    #[test]
    fn a_card_with_no_requester_has_no_assignee() {
        let c = conn();
        card(&c, "C-1", None);
        assert_eq!(read(&c, "C-1").unwrap(), None);
    }

    // FHL-788B S2: hand-over by the assignee, with one history entry.
    #[test]
    fn the_assignee_hands_the_card_to_another_member() {
        let c = conn();
        member(&c, "ana@example.test");
        member(&c, "ben@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        let h = hand_over(&c, "C-1", "ben@example.test", &as_member("ana@example.test"), 100)
            .unwrap();
        assert!(h.changed);
        assert_eq!(read(&c, "C-1").unwrap().as_deref(), Some("member:ben@example.test"));
        assert_eq!(
            history(&c, "C-1").unwrap(),
            vec![Assignment {
                from: Some("member:ana@example.test".into()),
                to: "member:ben@example.test".into(),
                by: "member:ana@example.test".into(),
                at: 100,
            }]
        );
        // The requester never changes.
        assert_eq!(
            super::super::card_requester::read(&c, "C-1").unwrap().as_deref(),
            Some("member:ana@example.test")
        );
    }

    // FHL-788B S3: a person who is not a member of the cell is refused.
    #[test]
    fn a_non_member_cannot_be_assigned() {
        let c = conn();
        member(&c, "ana@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        let err = hand_over(&c, "C-1", "stranger@example.test", &as_member("ana@example.test"), 1)
            .unwrap_err();
        assert!(matches!(err, HandoverError::Refused(Refusal::NotAMember(ref w)) if w == "member:stranger@example.test"));
        assert_eq!(read(&c, "C-1").unwrap().as_deref(), Some("member:ana@example.test"));
        assert!(history(&c, "C-1").unwrap().is_empty());
    }

    #[test]
    fn an_offboarded_member_cannot_be_assigned() {
        let c = conn();
        member(&c, "ana@example.test");
        member(&c, "gone@example.test");
        c.execute("UPDATE org_members SET offboarded_at = 5 WHERE email = 'gone@example.test'", [])
            .unwrap();
        card(&c, "C-1", Some("member:ana@example.test"));
        let err = hand_over(&c, "C-1", "gone@example.test", &as_member("ana@example.test"), 1)
            .unwrap_err();
        assert!(matches!(err, HandoverError::Refused(Refusal::NotAMember(_))));
    }

    #[test]
    fn only_the_assignee_or_an_admin_hands_a_card_over() {
        let c = conn();
        member(&c, "ana@example.test");
        member(&c, "ben@example.test");
        member(&c, "cleo@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        let err = hand_over(&c, "C-1", "cleo@example.test", &as_member("ben@example.test"), 1)
            .unwrap_err();
        assert!(matches!(err, HandoverError::Refused(Refusal::NotAllowed)));
        let anon = Caller { person: None, admin: false };
        assert!(matches!(
            hand_over(&c, "C-1", "cleo@example.test", &anon, 1).unwrap_err(),
            HandoverError::Refused(Refusal::NotAllowed)
        ));
        let admin = Caller {
            person: Some("member:ben@example.test".into()),
            admin: true,
        };
        let h = hand_over(&c, "C-1", "member:Cleo@Example.test", &admin, 2).unwrap();
        assert_eq!(h.to, "member:cleo@example.test");
        assert_eq!(h.by, "member:ben@example.test");
    }

    #[test]
    fn handing_to_the_current_assignee_writes_nothing() {
        let c = conn();
        member(&c, "ana@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        let h = hand_over(&c, "C-1", "ana@example.test", &as_member("ana@example.test"), 1).unwrap();
        assert!(!h.changed);
        assert!(history(&c, "C-1").unwrap().is_empty());
    }

    #[test]
    fn bad_input_and_missing_cards_are_refused() {
        let c = conn();
        member(&c, "ana@example.test");
        card(&c, "C-1", Some("member:ana@example.test"));
        for bad in ["", "not-an-email", "a b@x.com", "@x.com"] {
            assert!(matches!(
                hand_over(&c, "C-1", bad, &as_member("ana@example.test"), 1).unwrap_err(),
                HandoverError::Refused(Refusal::Invalid)
            ));
        }
        assert!(matches!(
            hand_over(&c, "NOPE", "ana@example.test", &as_member("ana@example.test"), 1).unwrap_err(),
            HandoverError::Refused(Refusal::NotFound)
        ));
    }

    #[test]
    fn existing_cards_get_their_requester_as_assignee() {
        // The backfill in 0171: a card stamped before the column existed.
        let c = conn();
        card(&c, "OLD", Some("member:ana@example.test"));
        c.execute("UPDATE issues SET assignee = NULL WHERE id = 'OLD'", []).unwrap();
        c.execute_batch(
            "UPDATE issues SET assignee = requester WHERE assignee IS NULL AND requester IS NOT NULL;",
        )
        .unwrap();
        assert_eq!(read(&c, "OLD").unwrap().as_deref(), Some("member:ana@example.test"));
        let sql = include_str!("../../migrations/0171_issues_assignee.sql");
        assert!(sql.contains("UPDATE issues SET assignee = requester WHERE assignee IS NULL AND requester IS NOT NULL;"));
    }

    #[test]
    fn people_by_card_lists_requester_and_assignee() {
        let c = conn();
        member(&c, "ana@example.test");
        member(&c, "ben@example.test");
        card(&c, "A", Some("member:ana@example.test"));
        card(&c, "B", None);
        hand_over(&c, "A", "ben@example.test", &as_member("ana@example.test"), 1).unwrap();
        let m = people_by_card(&c).unwrap();
        assert_eq!(
            m.get("A"),
            Some(&(
                Some("member:ana@example.test".to_string()),
                Some("member:ben@example.test".to_string())
            ))
        );
        assert!(!m.contains_key("B"));
    }

    // FHL-788B S4: a card assigned to ana enters needs-you; one notice, to ana.
    #[test]
    fn needsyou_is_due_once_and_only_for_the_assignee() {
        let c = conn();
        member(&c, "ana@example.test");
        member(&c, "ben@example.test");
        let start = notify_cursor(&c).unwrap();
        card(&c, "C-1", Some("member:ben@example.test"));
        hand_over(&c, "C-1", "ana@example.test", &as_member("ben@example.test"), 1).unwrap();
        set_status(&c, "C-1", "needsyou");
        let due = due_needsyou(&c, start, 50).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].issue_id, "C-1");
        assert_eq!(due[0].assignee.as_deref(), Some("member:ana@example.test"));
        record_notice(&c, &due[0], 1, 2).unwrap();
        // A later edit while still in needs-you is not a new transition.
        c.execute("UPDATE issues SET title = 'renamed' WHERE id = 'C-1'", []).unwrap();
        let after = notify_cursor(&c).unwrap();
        assert!(due_needsyou(&c, after, 50).unwrap().is_empty());
        // Leaving and re-entering is a new transition.
        set_status(&c, "C-1", "doing");
        set_status(&c, "C-1", "needsyou");
        assert_eq!(due_needsyou(&c, notify_cursor(&c).unwrap(), 50).unwrap().len(), 1);
    }

    #[test]
    fn the_first_run_does_not_replay_old_transitions() {
        let c = conn();
        card(&c, "C-1", Some("member:ana@example.test"));
        set_status(&c, "C-1", "needsyou");
        let start = notify_cursor(&c).unwrap();
        assert!(due_needsyou(&c, start, 50).unwrap().is_empty());
    }

    #[test]
    fn normalize_reads_member_spellings() {
        assert_eq!(normalize_person("Ana@Example.test").as_deref(), Some("member:ana@example.test"));
        assert_eq!(
            normalize_person("member:ana@example.test").as_deref(),
            Some("member:ana@example.test")
        );
        assert_eq!(normalize_person("x"), None);
    }

    #[test]
    fn the_owner_devices_are_the_null_member() {
        assert_eq!(subscription_member_for(&super::super::card_requester::owner_label()), None);
        assert_eq!(
            subscription_member_for("member:ana@example.test").as_deref(),
            Some("member:ana@example.test")
        );
    }
}
