//! "My work" filters on the board list (FHL-788C).
//!
//! Every member of a cell sees every card of the cell; these filters only
//! narrow the view. They read the two people on a card (`requester`, who asked,
//! and `assignee`, who follows it; see `card_assignee`):
//!
//! - `mine=1`: cards where I am the requester or the assignee;
//! - `person=<email>`: cards where that person is requester or assignee;
//! - `waiting_on_me=1`: needs-you cards whose assignee is me;
//! - `blocked=1`: cards that wait on someone or something (needs-you, the
//!   legacy blocked status, a `blocked_on` note, or an unfinished dependency),
//!   each with a `waits_on` line naming who or what.
//!
//! "Me" is the person the server verified on the request, never a parameter.

use std::collections::HashMap;

/// A filter asked for on the board list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeopleFilter {
    /// Requester or assignee is this person.
    Involves(String),
    /// Needs-you and the assignee is this person.
    WaitingOn(String),
    /// Waits on someone or something.
    Blocked,
}

/// What a filter needs to know about one card.
#[derive(Debug, Clone, Copy)]
pub struct CardFacts<'a> {
    pub status: &'a str,
    pub requester: Option<&'a str>,
    pub assignee: Option<&'a str>,
    pub ask_actor: Option<&'a str>,
    pub blocked_on: Option<&'a str>,
    /// The first dependency that is not finished yet, if any.
    pub unmet_dependency: Option<&'a str>,
}

impl PeopleFilter {
    pub fn matches(&self, c: &CardFacts<'_>) -> bool {
        match self {
            PeopleFilter::Involves(p) => {
                c.requester == Some(p.as_str()) || c.assignee == Some(p.as_str())
            }
            PeopleFilter::WaitingOn(p) => c.status == "needsyou" && c.assignee == Some(p.as_str()),
            PeopleFilter::Blocked => waits_on(c).is_some(),
        }
    }
}

/// Who or what a card waits on, as the board shows it, or None when it does
/// not wait. A needs-you card waits on its assignee (or, with none, on whom
/// its ask names); a card with an unfinished dependency is blocked by that card.
pub fn waits_on(c: &CardFacts<'_>) -> Option<String> {
    let short = |p: &str| {
        let full = p.strip_prefix("member:").unwrap_or(p);
        full.split('@').next().unwrap_or(full).to_string()
    };
    if c.status == "needsyou" {
        let who = c
            .assignee
            .map(short)
            .or_else(|| c.ask_actor.map(str::trim).filter(|a| !a.is_empty()).map(short))
            .unwrap_or_else(|| "a person".to_string());
        return Some(format!("waiting on {who}"));
    }
    if let Some(dep) = c.unmet_dependency {
        return Some(format!("blocked by {dep}"));
    }
    if let Some(note) = c.blocked_on.map(str::trim).filter(|n| !n.is_empty()) {
        return Some(format!("blocked by {note}"));
    }
    if c.status == "blocked" {
        return Some("blocked".to_string());
    }
    None
}

/// Statuses after which a dependency no longer holds anything up.
pub fn is_finished(status: &str) -> bool {
    matches!(status, "done" | "verified" | "discarded")
}

/// The first dependency of `deps` that is not finished. A dependency that is
/// unknown (deleted, never existed) does not block.
pub fn first_unmet<'a>(deps: &'a [String], status_of: &HashMap<String, String>) -> Option<&'a str> {
    deps.iter()
        .find(|d| status_of.get(d.as_str()).is_some_and(|s| !is_finished(s)))
        .map(String::as_str)
}

/// Read the filter parameters. `me` is the verified caller (`member:<email>` or
/// the owner label); a filter about "me" with nobody verified matches nothing.
pub fn from_params(
    mine: bool,
    person: Option<&str>,
    waiting_on_me: bool,
    blocked: bool,
    me: Option<&str>,
) -> Result<Vec<PeopleFilter>, String> {
    let nobody = "\u{0}nobody".to_string();
    let me = me.map(str::to_string).unwrap_or(nobody);
    let mut out = Vec::new();
    if mine {
        out.push(PeopleFilter::Involves(me.clone()));
    }
    if let Some(raw) = person.map(str::trim).filter(|p| !p.is_empty()) {
        let p = if raw.eq_ignore_ascii_case("me") {
            me.clone()
        } else {
            super::card_assignee::normalize_person(raw)
                .ok_or_else(|| format!("person must be an email, member:<email>, owner or me; got {raw:?}"))?
        };
        out.push(PeopleFilter::Involves(p));
    }
    if waiting_on_me {
        out.push(PeopleFilter::WaitingOn(me.clone()));
    }
    if blocked {
        out.push(PeopleFilter::Blocked);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANA: &str = "member:ana@example.test";
    const BEN: &str = "member:ben@example.test";

    struct Card {
        id: &'static str,
        status: &'static str,
        requester: Option<&'static str>,
        assignee: Option<&'static str>,
        unmet: Option<&'static str>,
    }

    impl Card {
        fn facts(&self) -> CardFacts<'_> {
            CardFacts {
                status: self.status,
                requester: self.requester,
                assignee: self.assignee,
                ask_actor: None,
                blocked_on: None,
                unmet_dependency: self.unmet,
            }
        }
    }

    // The cards of FHL-788C: A (req ana), B (req ben, assignee ana),
    // C (req ben, assignee ben), D (blocked on card E).
    fn cards(b_status: &'static str, c_status: &'static str) -> Vec<Card> {
        vec![
            Card { id: "A", status: "todo", requester: Some(ANA), assignee: Some(ANA), unmet: None },
            Card { id: "B", status: b_status, requester: Some(BEN), assignee: Some(ANA), unmet: None },
            Card { id: "C", status: c_status, requester: Some(BEN), assignee: Some(BEN), unmet: None },
            Card { id: "D", status: "todo", requester: Some(BEN), assignee: Some(BEN), unmet: Some("E") },
        ]
    }

    fn pick(cards: &[Card], filters: &[PeopleFilter]) -> Vec<&'static str> {
        cards
            .iter()
            .filter(|c| filters.iter().all(|f| f.matches(&c.facts())))
            .map(|c| c.id)
            .collect()
    }

    // S1: ana filters Mine -> A and B.
    #[test]
    fn mine_is_requester_or_assignee() {
        let f = from_params(true, None, false, false, Some(ANA)).unwrap();
        assert_eq!(pick(&cards("todo", "todo")[..3], &f), vec!["A", "B"]);
    }

    // S2: person = ben -> B and C.
    #[test]
    fn by_person_is_requester_or_assignee() {
        let f = from_params(false, Some("ben@example.test"), false, false, Some(ANA)).unwrap();
        assert_eq!(pick(&cards("todo", "todo")[..3], &f), vec!["B", "C"]);
    }

    // S3: B and C in needs-you; ana filters Waiting on me -> B only.
    #[test]
    fn waiting_on_me_is_needsyou_assigned_to_me() {
        let f = from_params(false, None, true, false, Some(ANA)).unwrap();
        assert_eq!(pick(&cards("needsyou", "needsyou"), &f), vec!["B"]);
    }

    // S4 (server half): Blocked lists C and D with who or what they wait on.
    #[test]
    fn blocked_names_who_or_what_each_card_waits_on() {
        let all = cards("todo", "needsyou");
        let f = from_params(false, None, false, true, Some(ANA)).unwrap();
        assert_eq!(pick(&all, &f), vec!["C", "D"]);
        assert_eq!(waits_on(&all[2].facts()).as_deref(), Some("waiting on ben"));
        assert_eq!(waits_on(&all[3].facts()).as_deref(), Some("blocked by E"));
        assert_eq!(waits_on(&all[0].facts()), None);
    }

    // S5: with no filter every member sees every card.
    #[test]
    fn no_filter_hides_nothing() {
        for me in [ANA, BEN] {
            let f = from_params(false, None, false, false, Some(me)).unwrap();
            assert!(f.is_empty());
            assert_eq!(pick(&cards("todo", "needsyou"), &f), vec!["A", "B", "C", "D"]);
        }
    }

    #[test]
    fn a_filter_about_me_with_nobody_verified_matches_nothing() {
        let f = from_params(true, None, false, false, None).unwrap();
        assert!(pick(&cards("todo", "todo"), &f).is_empty());
        let f = from_params(false, Some("me"), false, false, None).unwrap();
        assert!(pick(&cards("todo", "todo"), &f).is_empty());
    }

    #[test]
    fn person_me_is_the_caller() {
        let f = from_params(false, Some("me"), false, false, Some(BEN)).unwrap();
        assert_eq!(pick(&cards("todo", "todo"), &f), vec!["B", "C", "D"]);
    }

    #[test]
    fn a_bad_person_is_refused() {
        assert!(from_params(false, Some("not an email"), false, false, Some(ANA)).is_err());
    }

    #[test]
    fn a_needsyou_card_with_no_assignee_waits_on_its_ask() {
        let c = CardFacts {
            status: "needsyou",
            requester: None,
            assignee: None,
            ask_actor: Some("member:ana@example.test"),
            blocked_on: None,
            unmet_dependency: None,
        };
        assert_eq!(waits_on(&c).as_deref(), Some("waiting on ana"));
    }

    #[test]
    fn finished_or_unknown_dependencies_do_not_block() {
        let mut st = HashMap::new();
        st.insert("E".to_string(), "done".to_string());
        st.insert("F".to_string(), "doing".to_string());
        let deps = vec!["E".to_string(), "GONE".to_string(), "F".to_string()];
        assert_eq!(first_unmet(&deps, &st), Some("F"));
        assert_eq!(first_unmet(&deps[..2], &st), None);
    }

    #[test]
    fn a_blocked_on_note_or_legacy_status_blocks() {
        let mut c = CardFacts {
            status: "todo",
            requester: None,
            assignee: None,
            ask_actor: None,
            blocked_on: Some("vendor answer"),
            unmet_dependency: None,
        };
        assert_eq!(waits_on(&c).as_deref(), Some("blocked by vendor answer"));
        c.blocked_on = None;
        c.status = "blocked";
        assert_eq!(waits_on(&c).as_deref(), Some("blocked"));
    }
}
