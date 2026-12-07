//! Tells a card's assignee, and only them, when the card needs them
//! (FHL-788B). Reads the board change log for cards that entered needs-you,
//! pushes one notification to the assignee's devices, and records it so the
//! same transition is never sent twice. A card with no assignee notifies
//! nobody here (the owner's existing needs-you digest still covers it).
//! See `api::card_assignee`.

use crate::api::card_assignee::{self, DueNotice};
use crate::api::AppState;
use crate::push::Audience;

const JOB: &str = super::registry::ids::NEEDSYOU_NOTIFY;
const TICK_SECS: u64 = 30;
const BATCH: usize = 50;

pub fn spawn(state: AppState) -> super::PeriodicTask {
    super::spawn_periodic(JOB, TICK_SECS, move || {
        let state = state.clone();
        async move {
            let sent = run_once(&state).await;
            if sent.considered > 0 {
                tracing::info!(job = JOB, measured = true, n_considered = sent.considered,
                    delivered = sent.delivered, unassigned = sent.unassigned,
                    "needs-you cards notified to their assignee only");
            }
        }
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub considered: usize,
    pub delivered: usize,
    pub unassigned: usize,
}

/// Where a notice goes: the assignee's devices, or nowhere.
pub fn audience_for(n: &DueNotice) -> Option<Audience> {
    let person = n.assignee.as_deref()?;
    Some(match card_assignee::subscription_member_for(person) {
        Some(member) => Audience::Member(member),
        None => Audience::Owner,
    })
}

async fn run_once(state: &AppState) -> Sent {
    let store = state.store.clone();
    let due = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<DueNotice>> {
        let conn = store.read()?;
        let cursor = card_assignee::notify_cursor(&conn).unwrap_or(0);
        Ok(card_assignee::due_needsyou(&conn, cursor, BATCH)?)
    })
    .await;
    let due = match due {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            tracing::warn!(job = JOB, error = %e, "needs-you notify could not read the change log");
            return Sent::default();
        }
        Err(e) => {
            tracing::warn!(job = JOB, error = %e, "needs-you notify task failed");
            return Sent::default();
        }
    };
    let mut sent = Sent::default();
    for n in due {
        sent.considered += 1;
        let delivered = match audience_for(&n) {
            Some(audience) => {
                let title = format!("{} needs you", n.issue_id);
                let url = format!("/#board/{}", n.issue_id);
                let results = crate::push::send_to(state, &audience, &title, &n.title, "", &n.issue_id, &url).await;
                results
                    .iter()
                    .filter(|r| r.get("status").and_then(|s| s.as_u64()).is_some_and(|s| (200..300).contains(&s)))
                    .count()
            }
            None => {
                sent.unassigned += 1;
                0
            }
        };
        sent.delivered += delivered;
        let now = chrono::Utc::now().timestamp();
        let record = n.clone();
        let _ = state
            .store
            .write_async(move |conn| {
                card_assignee::record_notice(conn, &record, delivered, now)?;
                Ok(crate::db::WriteOutcome { applied: true, events: vec![] })
            })
            .await;
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(assignee: Option<&str>) -> DueNotice {
        DueNotice {
            change_seq: 1,
            issue_id: "C-1".into(),
            title: "t".into(),
            assignee: assignee.map(str::to_string),
        }
    }

    // FHL-788B S4: exactly one audience, the assignee's devices.
    #[test]
    fn a_member_assignee_is_the_only_audience() {
        assert_eq!(
            audience_for(&notice(Some("member:ana@example.test"))),
            Some(Audience::Member("member:ana@example.test".into()))
        );
    }

    #[test]
    fn an_owner_assignee_reaches_the_owner_devices() {
        let owner = crate::api::card_requester::owner_label();
        assert_eq!(audience_for(&notice(Some(&owner))), Some(Audience::Owner));
    }

    #[test]
    fn no_assignee_notifies_nobody() {
        assert_eq!(audience_for(&notice(None)), None);
    }

    #[test]
    fn a_member_audience_selects_only_that_members_devices() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::migrate::apply_all(&mut c).unwrap();
        for (ep, member) in [
            ("https://push.test/ana", Some("member:ana@example.test")),
            ("https://push.test/ben", Some("member:ben@example.test")),
            ("https://push.test/owner", None),
        ] {
            c.execute(
                "INSERT INTO push_subscriptions (endpoint, p256dh, auth, ua, created, member) VALUES (?1,'k','a','',1,?2)",
                rusqlite::params![ep, member],
            )
            .unwrap();
        }
        let ana = crate::push::audience_endpoints(&c, &Audience::Member("member:ana@example.test".into())).unwrap();
        assert_eq!(ana, vec!["https://push.test/ana".to_string()]);
        let owner = crate::push::audience_endpoints(&c, &Audience::Owner).unwrap();
        assert_eq!(owner, vec!["https://push.test/owner".to_string()]);
    }
}
