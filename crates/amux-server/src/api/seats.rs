//! Whose account a card's worker runs on (FHL-788F2).
//!
//! A cell project chooses, in the hub, whose account runs its work
//! (`run_as`, pulled by `runtime_jobs::cell_settings`):
//!
//! - `project`: the project's own account, the cell's default sign-in (today's
//!   behaviour);
//! - `requester`: the own seats of the person who asked for the card: their
//!   Claude seat and their Codex seat, each signed in by that person in their
//!   own credential home under `~/.amux/seats/<person>/<provider>`.
//!
//! Rules that never bend:
//! - a worker only ever runs on an account the setting allows: the project
//!   account, or the requester's own seats. Never another person's seat, never
//!   a pool, never a rotation;
//! - with no allowed account signed in or with time left, the card waits on a
//!   person (needs-you) and no worker starts;
//! - every switch of account or model writes one note on the card naming the
//!   account, the model and why; nothing hides automated use of a seat;
//! - no credential is read, copied, logged or written to a card here. A seat is
//!   "signed in" when its home holds the provider's credential file; the file
//!   is never opened.

use std::path::{Path, PathBuf};

/// The hub setting for a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAs {
    Project,
    Requester,
}

impl RunAs {
    pub fn parse(s: &str) -> Option<RunAs> {
        match s {
            "project" => Some(RunAs::Project),
            "requester" => Some(RunAs::Requester),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RunAs::Project => "project",
            RunAs::Requester => "requester",
        }
    }
}

/// The two providers a seat covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    Claude,
    Codex,
}

impl Provider {
    pub fn parse(s: &str) -> Option<Provider> {
        match s {
            "claude" => Some(Provider::Claude),
            "codex" => Some(Provider::Codex),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Claude => "claude",
            Provider::Codex => "codex",
        }
    }

    pub fn other(self) -> Provider {
        match self {
            Provider::Claude => Provider::Codex,
            Provider::Codex => Provider::Claude,
        }
    }

    /// The env var that points the CLI at a credential home.
    pub fn home_env(self) -> &'static str {
        match self {
            Provider::Claude => "CLAUDE_CONFIG_DIR",
            Provider::Codex => "CODEX_HOME",
        }
    }

    /// The file a signed-in home holds. Only its presence is checked.
    fn credential_file(self) -> &'static str {
        match self {
            Provider::Claude => ".credentials.json",
            Provider::Codex => "auth.json",
        }
    }
}

/// An account a worker can run on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Account {
    /// The project's own account: the cell's default sign-in.
    Project,
    /// A person's own seat (`member:<email>`).
    Seat(String),
}

impl Account {
    /// How the account is named on cards and in usage rows.
    pub fn label(&self) -> String {
        match self {
            Account::Project => "project account".to_string(),
            Account::Seat(person) => format!("{}'s seat", person.strip_prefix("member:").unwrap_or(person)),
        }
    }

    /// The usage-row spelling.
    pub fn kind(&self) -> &'static str {
        match self {
            Account::Project => "project",
            Account::Seat(_) => "requester",
        }
    }
}

/// Where seats live: one folder per person, one home per provider.
pub fn seats_root(amux_home: &Path) -> PathBuf {
    amux_home.join("seats")
}

/// A person's folder name: the lower-case email with anything outside
/// `[a-z0-9@._-]` replaced, so it can never climb out of the seats root.
pub fn person_slug(person: &str) -> Option<String> {
    let email = person.strip_prefix("member:")?.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return None;
    }
    let slug: String = email
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-') { c } else { '_' })
        .collect();
    if slug.starts_with('.') || slug.contains("..") {
        return None;
    }
    Some(slug)
}

/// The credential home of a person's seat for a provider.
pub fn seat_home(root: &Path, person: &str, provider: Provider) -> Option<PathBuf> {
    Some(root.join(person_slug(person)?).join(provider.as_str()))
}

/// Whether a person has signed in that seat in this cell.
pub fn seat_signed_in(root: &Path, person: &str, provider: Provider) -> bool {
    seat_home(root, person, provider).is_some_and(|h| h.join(provider.credential_file()).is_file())
}

/// Why a card cannot run now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wait {
    /// runAs=requester and nobody is known to have asked for the card.
    NoRequester,
    /// The requester has no seat signed in in this cell.
    NoSeat { person: String },
    /// Every allowed account is out of time or tokens.
    Exhausted { who: Option<String> },
}

impl Wait {
    /// The ask the card carries while it waits. Never names a credential.
    pub fn question(&self) -> String {
        match self {
            Wait::NoRequester => "This project runs cards on the requester's own seats, and nobody is \
                                  named as this card's requester. Open the card again as the person it is for."
                .to_string(),
            Wait::NoSeat { .. } => "Sign in your Claude or Codex seat in the cell, see Get started.".to_string(),
            Wait::Exhausted { .. } => "Every account this project allows for this card is out of usage \
                                       right now. It resumes when one has time again."
                .to_string(),
        }
    }

    /// Who the card waits on: the requester, or the project admins (None).
    pub fn actor(&self) -> Option<&str> {
        match self {
            Wait::NoRequester => None,
            Wait::NoSeat { person } => Some(person),
            Wait::Exhausted { who } => who.as_deref(),
        }
    }
}

/// Where a card's worker runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Run { account: Account, provider: Provider },
    Wait(Wait),
}

/// Choose the account and provider for a card. `preferred` is the lane's
/// provider; the other provider is the failover. `signed_in(person, provider)`
/// and `exhausted(account, provider)` are the cell's current facts.
pub fn choose(
    run_as: RunAs,
    requester: Option<&str>,
    preferred: Provider,
    signed_in: &dyn Fn(&str, Provider) -> bool,
    exhausted: &dyn Fn(&Account, Provider) -> bool,
) -> Choice {
    let order = [preferred, preferred.other()];
    match run_as {
        RunAs::Project => {
            for p in order {
                if !exhausted(&Account::Project, p) {
                    return Choice::Run { account: Account::Project, provider: p };
                }
            }
            Choice::Wait(Wait::Exhausted { who: None })
        }
        RunAs::Requester => {
            let Some(person) = requester.filter(|r| r.starts_with("member:")) else {
                return Choice::Wait(Wait::NoRequester);
            };
            let seats: Vec<Provider> = order.into_iter().filter(|p| signed_in(person, *p)).collect();
            if seats.is_empty() {
                return Choice::Wait(Wait::NoSeat { person: person.to_string() });
            }
            let account = Account::Seat(person.to_string());
            for p in seats {
                if !exhausted(&account, p) {
                    return Choice::Run { account, provider: p };
                }
            }
            Choice::Wait(Wait::Exhausted { who: Some(person.to_string()) })
        }
    }
}

/// The note a switch leaves on the card (FHL-788F2 v2):
/// "Switched from <provider/model> on <account> to <provider/model> on <account>: <reason>".
pub fn switch_note(
    from: (Provider, &str, &Account),
    to: (Provider, &str, &Account),
    reason: &str,
) -> String {
    let side = |(p, m, a): (Provider, &str, &Account)| {
        let m = m.trim();
        let pm = if m.is_empty() { p.as_str().to_string() } else { format!("{}/{m}", p.as_str()) };
        format!("{pm} on {}", a.label())
    };
    format!("Switched from {} to {}: {}", side(from), side(to), reason.trim())
}

/// The reason class of a provider limit message, as the switch note says it.
/// Only the class is kept, never the provider's text.
pub fn reason_class(limit_text: &str) -> &'static str {
    let t = limit_text.to_lowercase();
    if t.contains("expired") || t.contains("log in") || t.contains("login") || t.contains("sign in") {
        "session expired"
    } else {
        "usage limit"
    }
}

/// The env a launch on this account gets: the seat's credential home, or
/// nothing for the project account (the cell's default sign-in).
pub fn launch_env(root: &Path, account: &Account, provider: Provider) -> Vec<(String, String)> {
    match account {
        Account::Project => Vec::new(),
        Account::Seat(person) => seat_home(root, person, provider)
            .map(|h| vec![(provider.home_env().to_string(), h.to_string_lossy().into_owned())])
            .unwrap_or_default(),
    }
}

// ---------------------------------------------------------------------------
// Runtime: the cell's facts and the two places that act on them.
// ---------------------------------------------------------------------------

/// Record that an account's provider is out of usage until `until`.
pub fn mark_exhausted(
    conn: &rusqlite::Connection,
    account: &Account,
    provider: Provider,
    until: i64,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO seat_exhaustion (account, provider, until, seen_at) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(account, provider) DO UPDATE SET until = excluded.until, seen_at = excluded.seen_at",
        rusqlite::params![account_key(account), provider.as_str(), until, now],
    )?;
    Ok(())
}

/// Whether an account's provider is still out of usage at `now`.
pub fn is_exhausted(conn: &rusqlite::Connection, account: &Account, provider: Provider, now: i64) -> bool {
    conn.query_row(
        "SELECT until FROM seat_exhaustion WHERE account = ?1 AND provider = ?2",
        rusqlite::params![account_key(account), provider.as_str()],
        |r| r.get::<_, i64>(0),
    )
    .map(|until| until > now)
    .unwrap_or(false)
}

/// The stored spelling of an account: `project` or the person.
fn account_key(account: &Account) -> String {
    match account {
        Account::Project => "project".to_string(),
        Account::Seat(person) => person.clone(),
    }
}

/// What a worker's launch does about accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchPlan {
    /// Launch as today: the cell's default sign-in.
    Default,
    /// Launch on this seat: these env pairs point the CLI at its home.
    Seat { account: Account, env: Vec<(String, String)> },
    /// The card must run on the other provider first; nothing starts here.
    Switch { card: String, to: Provider, account: Account },
    /// Nothing allowed can run it: the card waits on a person.
    Wait { card: Option<String>, wait: Wait },
}

/// Decide the launch of worker `lane` on `provider`, from the cell's facts.
pub fn plan_launch(conn: &rusqlite::Connection, amux_home: &Path, lane: &str, provider: &str, now: i64) -> LaunchPlan {
    let run_as = crate::runtime_jobs::cell_settings::run_as(conn);
    let preferred = Provider::parse(provider);
    let requester = crate::api::card_requester::active_lane_requester(conn, lane).ok().flatten();
    let card = doing_card(conn, lane);
    plan_from(run_as, preferred, requester.as_deref(), card, &seats_root(amux_home), &|a, p| {
        is_exhausted(conn, a, p, now)
    })
}

/// [`plan_launch`] with the facts passed in, so the test pins it.
pub fn plan_from(
    run_as: RunAs,
    preferred: Option<Provider>,
    requester: Option<&str>,
    card: Option<String>,
    root: &Path,
    exhausted: &dyn Fn(&Account, Provider) -> bool,
) -> LaunchPlan {
    if run_as == RunAs::Project {
        // The project account is today's behaviour; its limits are handled by
        // the existing reset and resume logic, so nothing changes here.
        return LaunchPlan::Default;
    }
    // A lane with no single card in progress has nobody to run as, and the
    // project account is not allowed: it does not start. (The board starts a
    // lane for a card by moving that card to doing first.)
    let Some(card_id) = card else {
        return LaunchPlan::Wait { card: None, wait: Wait::NoRequester };
    };
    let Some(preferred) = preferred else {
        return LaunchPlan::Wait {
            card: Some(card_id),
            wait: Wait::NoSeat { person: requester.unwrap_or("").to_string() },
        };
    };
    let signed = |person: &str, p: Provider| seat_signed_in(root, person, p);
    match choose(RunAs::Requester, requester, preferred, &signed, exhausted) {
        Choice::Run { account, provider } if provider == preferred => {
            let env = launch_env(root, &account, provider);
            LaunchPlan::Seat { account, env }
        }
        Choice::Run { account, provider } => LaunchPlan::Switch { card: card_id, to: provider, account },
        Choice::Wait(wait) => LaunchPlan::Wait { card: Some(card_id), wait },
    }
}

/// The one card a lane is working on, if exactly one.
fn doing_card(conn: &rusqlite::Connection, lane: &str) -> Option<String> {
    let mut stmt = conn
        .prepare(
            "SELECT id FROM issues WHERE session = ?1 AND status = 'doing' \
               AND deleted IS NULL AND COALESCE(archived, 0) = 0 LIMIT 2",
        )
        .ok()?;
    let ids: Vec<String> = stmt
        .query_map(rusqlite::params![lane], |r| r.get::<_, String>(0))
        .ok()?
        .flatten()
        .collect();
    match ids.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    }
}

/// Act on [`plan_launch`] for worker `lane` (called by `start_session`).
/// `Ok(env)`: launch, with these env pairs added. `Err(msg)`: do not launch;
/// the card already says why (needs-you, or a switch note and a swap).
pub async fn launch_gate(state: &crate::api::AppState, lane: &str, provider: &str) -> Result<Vec<(String, String)>, String> {
    let home = crate::api::session_verbs::home();
    let (lane_s, provider_s) = (lane.to_string(), provider.to_string());
    let now = chrono::Utc::now().timestamp();
    let (plan, requester) = state
        .store
        .read_async(move |conn| {
            let requester = crate::api::card_requester::active_lane_requester(conn, &lane_s).ok().flatten();
            Ok((plan_launch(conn, &home, &lane_s, &provider_s, now), requester))
        })
        .await
        .map_err(|e| format!("could not read whose account runs this worker: {e}"))?;
    match plan {
        LaunchPlan::Default => {
            record_launch(state, lane, now, &Account::Project, requester.as_deref().unwrap_or(""), provider).await;
            Ok(Vec::new())
        }
        LaunchPlan::Seat { account, env } => {
            tracing::info!(session = lane, provider, account = %account.label(), measured = true, n_considered = 1,
                verdict = "worker_on_requester_seat", "the worker runs on the requester's own seat");
            let person = match &account {
                Account::Seat(p) => p.clone(),
                Account::Project => requester.clone().unwrap_or_default(),
            };
            record_launch(state, lane, now, &account, &person, provider).await;
            Ok(env)
        }
        LaunchPlan::Switch { card, to, account } => {
            let from = Provider::parse(provider).unwrap_or(to.other());
            let note = switch_note((from, "", &account), (to, "", &account), "usage limit");
            note_on_card(state, &card, &note).await;
            let st = state.clone();
            let (lane_o, to_s) = (lane.to_string(), to.as_str().to_string());
            tokio::spawn(async move {
                crate::api::session_verbs::swap_provider(&st, &lane_o, &to_s).await;
            });
            Err(note)
        }
        LaunchPlan::Wait { card, wait } => {
            if let Some(card) = card {
                park_on_person(state, &card, &wait).await;
            }
            Err(wait.question())
        }
    }
}

/// Remember which account this launch runs on and for whom, so usage can be
/// shown by person (FHL-807). A failed write is logged, never a reason not to
/// launch.
async fn record_launch(state: &crate::api::AppState, lane: &str, now: i64, account: &Account, person: &str, provider: &str) {
    let (lane_s, kind, person_s, provider_s) = (lane.to_string(), account.kind(), person.to_string(), provider.to_string());
    let res = state
        .store
        .write_async(move |conn| {
            crate::api::usage_by_person::record_launch(conn, &lane_s, now, kind, &person_s, &provider_s)?;
            Ok(crate::db::WriteOutcome { applied: true, events: vec![] })
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(session = lane, error = %e, verdict = "lane_account_unrecorded", measured = true, n_considered = 1,
            "could not record which account this launch runs on; its usage will fall back to the card's requester");
    }
}

/// The account a running seat lane uses and the provider it hit, out of usage
/// until `until`: record it, then choose what runs next (called by the
/// rate-limit sweep). Returns the switch note when it switched.
pub async fn on_limit(
    state: &crate::api::AppState,
    lane: &str,
    provider: &str,
    until: i64,
    limit_text: &str,
) -> Option<String> {
    let now = chrono::Utc::now().timestamp();
    let home = crate::api::session_verbs::home();
    let from = Provider::parse(provider)?;
    let (lane_s, home_s) = (lane.to_string(), home.clone());
    // Only a requester-mode lane on a card is ours to move; the project
    // account keeps the existing reset-and-resume handling.
    let facts = state
        .store
        .read_async(move |conn| {
            let run_as = crate::runtime_jobs::cell_settings::run_as(conn);
            let requester = crate::api::card_requester::active_lane_requester(conn, &lane_s)?;
            Ok((run_as, requester, doing_card(conn, &lane_s)))
        })
        .await
        .ok()?;
    let (run_as, requester, card) = facts;
    if run_as != RunAs::Requester {
        return None;
    }
    let (card, person) = (card?, requester?);
    let account = Account::Seat(person.clone());
    {
        let account = account.clone();
        let _ = state
            .store
            .write_async(move |conn| {
                mark_exhausted(conn, &account, from, until.max(now + 60), now)?;
                Ok(crate::db::WriteOutcome { applied: true, events: vec![] })
            })
            .await;
    }
    let (lane_s, provider_s) = (lane.to_string(), provider.to_string());
    let plan = state
        .store
        .read_async(move |conn| Ok(plan_launch(conn, &home_s, &lane_s, &provider_s, now)))
        .await
        .ok()?;
    match plan {
        LaunchPlan::Switch { to, account: next, .. } => {
            let note = switch_note((from, "", &account), (to, "", &next), reason_class(limit_text));
            note_on_card(state, &card, &note).await;
            crate::api::session_verbs::swap_provider(state, lane, to.as_str()).await;
            Some(note)
        }
        LaunchPlan::Wait { wait, .. } => {
            park_on_person(state, &card, &wait).await;
            None
        }
        _ => None,
    }
}

/// One line on the card's log, as amux.
async fn note_on_card(state: &crate::api::AppState, card: &str, line: &str) {
    let (card, line) = (card.to_string(), line.to_string());
    let res = state
        .store
        .write_async(move |conn| {
            let Some(mut row) = crate::db::board_store::get_issue(conn, &card)? else {
                return Ok(crate::db::WriteOutcome { applied: false, events: vec![] });
            };
            let hhmm = chrono::Local::now().format("%H:%M").to_string();
            row.log = Some(crate::db::board_store::append_log(row.log.as_deref(), &hhmm, &format!("amux: {line}")));
            row.rev += 1;
            row.version += 1;
            row.updated = chrono::Utc::now().timestamp();
            crate::db::board_store::save_patched(conn, &mut row)?;
            let event = crate::api::board::ev_snap(&row, amux_core::revision::MutationKind::Updated);
            Ok(crate::db::WriteOutcome { applied: true, events: vec![event] })
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "seats: the switch note could not be written to the card");
    }
}

/// Move the card to needs-you, asking `wait.question()` of `wait.actor()`.
async fn park_on_person(state: &crate::api::AppState, card: &str, wait: &Wait) {
    let (card, question, actor) = (card.to_string(), wait.question(), wait.actor().map(str::to_string));
    let res = state
        .store
        .write_async(move |conn| {
            conn.execute(
                "UPDATE issues SET ask_actor = ?2, ask_question = ?3, ask_type = 'access', \
                   ask_unblocks = 'An account this project allows is signed in and has usage left.' WHERE id = ?1",
                rusqlite::params![card, actor, question],
            )?;
            let opts = crate::db::advance::AdvanceOpts {
                log_line: Some(format!("amux: waiting on a person: {question}")),
                skip_continuation: true,
                ..Default::default()
            };
            match crate::db::advance::advance(conn, &card, "needsyou", "amux (seats)", &opts)? {
                Ok(out) => Ok(crate::db::WriteOutcome { applied: true, events: out.events }),
                Err(_) => Ok(crate::db::WriteOutcome { applied: false, events: vec![] }),
            }
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "seats: the card could not be parked on its requester");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANA: &str = "member:ana@example.test";
    const BEN: &str = "member:ben@example.test";

    fn none(_: &str, _: Provider) -> bool {
        false
    }
    fn fresh(_: &Account, _: Provider) -> bool {
        false
    }

    // S1: runAs=requester, ana's card runs on ana's Claude seat.
    #[test]
    fn a_requester_card_runs_on_the_requesters_seat() {
        let signed = |p: &str, _: Provider| p == ANA;
        let got = choose(RunAs::Requester, Some(ANA), Provider::Claude, &signed, &fresh);
        assert_eq!(got, Choice::Run { account: Account::Seat(ANA.into()), provider: Provider::Claude });
    }

    // S2: ana has no seat: wait on ana, no worker.
    #[test]
    fn no_seat_waits_on_the_requester() {
        let got = choose(RunAs::Requester, Some(ANA), Provider::Claude, &none, &fresh);
        assert_eq!(got, Choice::Wait(Wait::NoSeat { person: ANA.into() }));
        if let Choice::Wait(w) = got {
            assert_eq!(w.actor(), Some(ANA));
            assert!(w.question().contains("Sign in your Claude or Codex seat in the cell"));
        }
    }

    // S3: ana's Claude seat hits its limit: move to ana's Codex seat.
    #[test]
    fn a_limit_moves_to_the_requesters_other_seat() {
        let signed = |p: &str, _: Provider| p == ANA;
        let out = |a: &Account, p: Provider| *a == Account::Seat(ANA.into()) && p == Provider::Claude;
        let got = choose(RunAs::Requester, Some(ANA), Provider::Claude, &signed, &out);
        assert_eq!(got, Choice::Run { account: Account::Seat(ANA.into()), provider: Provider::Codex });
        let note = switch_note(
            (Provider::Claude, "claude-sonnet-5-5", &Account::Seat(ANA.into())),
            (Provider::Codex, "gpt-5-codex", &Account::Seat(ANA.into())),
            "usage limit",
        );
        assert_eq!(
            note,
            "Switched from claude/claude-sonnet-5-5 on ana@example.test's seat to codex/gpt-5-codex on ana@example.test's seat: usage limit"
        );
    }

    // S4: no allowed seat left: wait; never ben's seat, never the project.
    #[test]
    fn with_every_own_seat_exhausted_the_card_waits() {
        let signed = |p: &str, _: Provider| p == ANA || p == BEN;
        let ana_out = |a: &Account, _: Provider| *a == Account::Seat(ANA.into());
        let got = choose(RunAs::Requester, Some(ANA), Provider::Claude, &signed, &ana_out);
        assert_eq!(got, Choice::Wait(Wait::Exhausted { who: Some(ANA.into()) }));
    }

    // S5: runAs=project: a limit moves to the project's Codex, never a seat.
    #[test]
    fn the_project_fails_over_inside_the_project_account() {
        let signed = |_: &str, _: Provider| true;
        let claude_out = |a: &Account, p: Provider| *a == Account::Project && p == Provider::Claude;
        let got = choose(RunAs::Project, Some(ANA), Provider::Claude, &signed, &claude_out);
        assert_eq!(got, Choice::Run { account: Account::Project, provider: Provider::Codex });
        let all_out = |a: &Account, _: Provider| *a == Account::Project;
        assert_eq!(
            choose(RunAs::Project, Some(ANA), Provider::Claude, &signed, &all_out),
            Choice::Wait(Wait::Exhausted { who: None })
        );
    }

    #[test]
    fn requester_mode_needs_a_named_person() {
        let signed = |_: &str, _: Provider| true;
        for r in [None, Some("owner"), Some("")] {
            assert_eq!(
                choose(RunAs::Requester, r, Provider::Claude, &signed, &fresh),
                Choice::Wait(Wait::NoRequester)
            );
        }
    }

    #[test]
    fn only_the_signed_in_provider_is_used() {
        let codex_only = |p: &str, pr: Provider| p == ANA && pr == Provider::Codex;
        assert_eq!(
            choose(RunAs::Requester, Some(ANA), Provider::Claude, &codex_only, &fresh),
            Choice::Run { account: Account::Seat(ANA.into()), provider: Provider::Codex }
        );
    }

    #[test]
    fn a_seat_home_cannot_climb_out_of_the_root() {
        let root = Path::new("/srv/amux/seats");
        assert_eq!(
            seat_home(root, ANA, Provider::Claude).unwrap(),
            Path::new("/srv/amux/seats/ana@example.test/claude")
        );
        assert_eq!(person_slug("member:../../etc@x.io"), None);
        assert_eq!(person_slug("member:a/b@x.io").as_deref(), Some("a_b@x.io"));
        assert_eq!(person_slug("owner"), None);
    }

    #[test]
    fn signed_in_checks_only_the_credential_file_exists() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        assert!(!seat_signed_in(root, ANA, Provider::Claude));
        let home = seat_home(root, ANA, Provider::Claude).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        assert!(!seat_signed_in(root, ANA, Provider::Claude));
        std::fs::write(home.join(".credentials.json"), "x").unwrap();
        assert!(seat_signed_in(root, ANA, Provider::Claude));
        assert!(!seat_signed_in(root, ANA, Provider::Codex));
        assert!(!seat_signed_in(root, BEN, Provider::Claude));
    }

    #[test]
    fn the_launch_env_points_at_the_seat_home_only() {
        let root = Path::new("/srv/amux/seats");
        assert!(launch_env(root, &Account::Project, Provider::Claude).is_empty());
        assert_eq!(
            launch_env(root, &Account::Seat(ANA.into()), Provider::Codex),
            vec![("CODEX_HOME".to_string(), "/srv/amux/seats/ana@example.test/codex".to_string())]
        );
    }

    #[test]
    fn reason_keeps_only_the_class() {
        assert_eq!(reason_class("You've hit your usage limit · resets 5pm"), "usage limit");
        assert_eq!(reason_class("OAuth token has expired. Please log in again"), "session expired");
    }

    #[test]
    fn run_as_parses_only_the_two_values() {
        assert_eq!(RunAs::parse("project"), Some(RunAs::Project));
        assert_eq!(RunAs::parse("requester"), Some(RunAs::Requester));
        assert_eq!(RunAs::parse("someone_else"), None);
    }

    fn conn() -> rusqlite::Connection {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::migrate::apply_all(&mut c).unwrap();
        c
    }

    // S1 at launch: requester mode, a card in progress, the seat signed in.
    #[test]
    fn a_launch_on_a_requester_card_points_at_the_seat() {
        let dir = tempfile::tempdir().unwrap();
        let home = seat_home(dir.path(), ANA, Provider::Claude).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".credentials.json"), "x").unwrap();
        let plan = plan_from(RunAs::Requester, Some(Provider::Claude), Some(ANA), Some("T-1".into()), dir.path(), &fresh);
        assert_eq!(
            plan,
            LaunchPlan::Seat {
                account: Account::Seat(ANA.into()),
                env: vec![("CLAUDE_CONFIG_DIR".into(), home.to_string_lossy().into_owned())],
            }
        );
    }

    // S2 at launch: no seat, the card waits on the requester; S4: nothing
    // left, still never the project account.
    #[test]
    fn a_launch_with_no_allowed_account_waits_and_never_runs_on_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let plan = plan_from(RunAs::Requester, Some(Provider::Claude), Some(ANA), Some("T-1".into()), dir.path(), &fresh);
        assert_eq!(plan, LaunchPlan::Wait { card: Some("T-1".into()), wait: Wait::NoSeat { person: ANA.into() } });
        let plan = plan_from(RunAs::Requester, Some(Provider::Claude), None, None, dir.path(), &fresh);
        assert_eq!(plan, LaunchPlan::Wait { card: None, wait: Wait::NoRequester });
        assert_eq!(plan_from(RunAs::Project, Some(Provider::Claude), Some(ANA), Some("T-1".into()), dir.path(), &fresh), LaunchPlan::Default);
    }

    // S3 at launch: the preferred seat is out, the other one is signed in.
    #[test]
    fn a_launch_on_an_exhausted_seat_switches_to_the_other_one() {
        let dir = tempfile::tempdir().unwrap();
        for p in [Provider::Claude, Provider::Codex] {
            let home = seat_home(dir.path(), ANA, p).unwrap();
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(home.join(p.credential_file()), "x").unwrap();
        }
        let out = |_: &Account, p: Provider| p == Provider::Claude;
        let plan = plan_from(RunAs::Requester, Some(Provider::Claude), Some(ANA), Some("T-1".into()), dir.path(), &out);
        assert_eq!(plan, LaunchPlan::Switch { card: "T-1".into(), to: Provider::Codex, account: Account::Seat(ANA.into()) });
    }

    #[test]
    fn exhaustion_is_stored_per_account_and_provider_and_expires() {
        let conn = conn();
        let ana = Account::Seat(ANA.into());
        mark_exhausted(&conn, &ana, Provider::Claude, 2_000, 1_000).unwrap();
        assert!(is_exhausted(&conn, &ana, Provider::Claude, 1_500));
        assert!(!is_exhausted(&conn, &ana, Provider::Codex, 1_500));
        assert!(!is_exhausted(&conn, &Account::Seat(BEN.into()), Provider::Claude, 1_500));
        assert!(!is_exhausted(&conn, &ana, Provider::Claude, 2_001), "past its reset the seat is usable again");
    }

    #[test]
    fn the_cell_runs_as_project_until_the_hub_says_otherwise() {
        let conn = conn();
        assert_eq!(crate::runtime_jobs::cell_settings::run_as(&conn), RunAs::Project);
        crate::runtime_jobs::cell_settings::store_run_as(&conn, RunAs::Requester, 1).unwrap();
        assert_eq!(crate::runtime_jobs::cell_settings::run_as(&conn), RunAs::Requester);
    }
}
