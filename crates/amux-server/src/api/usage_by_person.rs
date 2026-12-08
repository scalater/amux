//! Usage by person (FHL-807): who used how much, on which account.
//!
//! `GET /api/usage/by-person?hours=N` answers the hub's "Usage by person"
//! screen with one row per (person, account, provider, model) in the window:
//!
//! ```json
//! {"person": "member:<email>", "account": "project" | "requester",
//!  "provider": "claude" | "codex", "model": "<id>", "tokens": 123, "costUsd": 0.42}
//! ```
//!
//! Each `token_ledger` turn is credited to the latest launch of its worker at
//! or before the turn (`lane_accounts`, written by `seats::launch_gate`). That
//! launch says which account ran it and for whom. A turn with no recorded
//! launch (a worker started before this table existed) is credited to the
//! requester of the card it was attributed to, on the project account. A turn
//! nobody can be named for keeps `person: ""`, so the total still adds up and
//! the hub shows it as an unknown person rather than dropping it.
//!
//! Who may read it: the same gate as every other `/api/usage` route (the
//! owner, and members whose scope covers the whole workspace).

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::BTreeMap;

use super::AppState;

/// The hub reads at most this many rows and refuses a longer answer whole.
pub const MAX_ROWS: usize = 500;
/// Longest window, in hours (30 days), matching the hub's own cap.
pub const MAX_WINDOW_HOURS: i64 = 24 * 30;

/// One row of usage by person.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub person: String,
    pub account: String,
    pub provider: String,
    pub model: String,
    pub tokens: i64,
    pub cost_usd: f64,
}

impl Row {
    pub fn to_json(&self) -> Value {
        json!({
            "person": self.person,
            "account": self.account,
            "provider": self.provider,
            "model": self.model,
            "tokens": self.tokens,
            "costUsd": (self.cost_usd * 1_000_000.0).round() / 1_000_000.0,
        })
    }
}

/// Record that worker `session` launched at `now` on `account` (`project` or
/// `requester`) for `person`, with `provider`.
pub fn record_launch(
    conn: &Connection,
    session: &str,
    now: i64,
    account: &str,
    person: &str,
    provider: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO lane_accounts (session, started_at, account, person, provider) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(session, started_at) DO UPDATE SET account = excluded.account, \
           person = excluded.person, provider = excluded.provider",
        params![session, now, account, person, provider],
    )?;
    Ok(())
}

/// The provider a model id belongs to, when its name says so.
pub fn provider_of_model(model: &str) -> Option<&'static str> {
    let m = model.to_ascii_lowercase();
    if m.contains("claude") || m.contains("opus") || m.contains("sonnet") || m.contains("haiku") {
        Some("claude")
    } else if m.contains("gpt") || m.contains("codex") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") {
        Some("codex")
    } else if m.contains("gemini") {
        Some("gemini")
    } else {
        None
    }
}

/// Usage by person since `cutoff` (unix seconds, exclusive), heaviest first.
/// Returns the rows (at most [`MAX_ROWS`]) and how many were left out.
pub fn usage_by_person(conn: &Connection, cutoff: i64) -> rusqlite::Result<(Vec<Row>, usize)> {
    let mut stmt = conn.prepare(
        "WITH lg AS ( \
           SELECT l.ts, l.session, l.model, l.task, \
                  (l.input + l.cache_read + l.cache_write + l.output) AS tok, l.cost_usd, \
                  (SELECT a.started_at FROM lane_accounts a \
                     WHERE a.session = l.session AND a.started_at <= l.ts \
                     ORDER BY a.started_at DESC LIMIT 1) AS run_at \
             FROM token_ledger l WHERE l.ts > ?1 ) \
         SELECT COALESCE(NULLIF(a.person, ''), i.requester, '') AS person, \
                COALESCE(a.account, 'project') AS account, \
                COALESCE(a.provider, '') AS lane_provider, \
                lg.model, SUM(lg.tok), SUM(lg.cost_usd) \
           FROM lg \
           LEFT JOIN lane_accounts a ON a.session = lg.session AND a.started_at = lg.run_at \
           LEFT JOIN issues i ON i.id = NULLIF(lg.task, '') \
          GROUP BY 1, 2, 3, 4",
    )?;
    let raw = stmt.query_map(params![cutoff], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<i64>>(4)?.unwrap_or(0),
            r.get::<_, Option<f64>>(5)?.unwrap_or(0.0),
        ))
    })?;
    // The model names the provider better than the launch does (a lane can
    // swap provider mid-launch); the launch is the fallback. Merging after
    // that choice keeps one row per (person, account, provider, model), which
    // the hub uses as the row's key.
    let mut merged: BTreeMap<(String, String, String, String), (i64, f64)> = BTreeMap::new();
    for item in raw {
        let (person, account, lane_provider, model, tokens, cost) = item?;
        let provider = provider_of_model(&model)
            .map(str::to_string)
            .unwrap_or(lane_provider);
        let slot = merged.entry((person, account, provider, model)).or_insert((0, 0.0));
        slot.0 += tokens;
        slot.1 += cost;
    }
    let mut rows: Vec<Row> = merged
        .into_iter()
        .map(|((person, account, provider, model), (tokens, cost_usd))| Row {
            person,
            account,
            provider,
            model,
            tokens,
            cost_usd,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.cost_usd
            .partial_cmp(&a.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.tokens.cmp(&a.tokens))
    });
    let left_out = rows.len().saturating_sub(MAX_ROWS);
    rows.truncate(MAX_ROWS);
    Ok((rows, left_out))
}

#[derive(serde::Deserialize, Default)]
pub struct ByPersonQuery {
    hours: Option<i64>,
}

/// `GET /api/usage/by-person?hours=N` (default 24, 1..720).
pub async fn get_by_person(State(state): State<AppState>, Query(q): Query<ByPersonQuery>) -> Response {
    let hours = q.hours.unwrap_or(24);
    if !(1..=MAX_WINDOW_HOURS).contains(&hours) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("hours must be 1..{MAX_WINDOW_HOURS}"), "code": "usage_window_invalid"})),
        )
            .into_response();
    }
    let cutoff = chrono::Utc::now().timestamp() - hours * 3600;
    let store = state.store.clone();
    let out = tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<Row>, usize)> {
        let conn = store.read()?;
        Ok(usage_by_person(&conn, cutoff)?)
    })
    .await;
    match out {
        Ok(Ok((rows, left_out))) => Json(json!({
            "window_hours": hours,
            "rows": rows.iter().map(Row::to_json).collect::<Vec<_>>(),
            "rows_left_out": left_out,
        }))
        .into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::migrate::apply_all(&mut c).unwrap();
        c
    }

    fn turn(c: &Connection, ts: i64, session: &str, model: &str, task: &str, tokens: i64, cost: f64) {
        c.execute(
            "INSERT INTO token_ledger (ts, session, conversation, model, input, output, cost_usd, task) \
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
            params![ts, session, format!("conv-{session}-{ts}"), model, tokens, cost, task],
        )
        .unwrap();
    }

    fn card(c: &Connection, id: &str, requester: &str) {
        c.execute(
            "INSERT INTO issues (id, title, status, session, created, updated, entered_state_at, requester) \
             VALUES (?1, 'test card', 'doing', 'lane', 1, 1, 1, ?2)",
            params![id, requester],
        )
        .unwrap();
    }

    #[test]
    fn a_turn_is_credited_to_the_launch_in_force_and_its_account() {
        let c = db();
        record_launch(&c, "lane", 100, "project", "member:ana@example.test", "claude").unwrap();
        record_launch(&c, "lane", 200, "requester", "member:ben@example.test", "claude").unwrap();
        turn(&c, 150, "lane", "claude-opus-4", "", 10, 1.0);
        turn(&c, 250, "lane", "claude-opus-4", "", 20, 2.0);
        turn(&c, 260, "lane", "claude-opus-4", "", 5, 0.5);
        let (rows, left_out) = usage_by_person(&c, 0).unwrap();
        assert_eq!(left_out, 0);
        assert_eq!(
            rows,
            vec![
                Row { person: "member:ben@example.test".into(), account: "requester".into(), provider: "claude".into(),
                      model: "claude-opus-4".into(), tokens: 25, cost_usd: 2.5 },
                Row { person: "member:ana@example.test".into(), account: "project".into(), provider: "claude".into(),
                      model: "claude-opus-4".into(), tokens: 10, cost_usd: 1.0 },
            ]
        );
    }

    #[test]
    fn the_window_excludes_older_turns() {
        let c = db();
        record_launch(&c, "lane", 100, "project", "member:ana@example.test", "claude").unwrap();
        turn(&c, 150, "lane", "claude-opus-4", "", 10, 1.0);
        turn(&c, 300, "lane", "claude-opus-4", "", 7, 0.7);
        let (rows, _) = usage_by_person(&c, 200).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tokens, 7);
    }

    #[test]
    fn a_turn_without_a_launch_falls_back_to_its_cards_requester_on_the_project_account() {
        let c = db();
        card(&c, "C-1", "member:cleo@example.test");
        turn(&c, 150, "old-lane", "gpt-5-codex", "C-1", 40, 0.4);
        let (rows, _) = usage_by_person(&c, 0).unwrap();
        assert_eq!(
            rows,
            vec![Row { person: "member:cleo@example.test".into(), account: "project".into(), provider: "codex".into(),
                       model: "gpt-5-codex".into(), tokens: 40, cost_usd: 0.4 }]
        );
    }

    #[test]
    fn a_turn_nobody_can_be_named_for_is_kept_with_an_empty_person() {
        let c = db();
        turn(&c, 150, "ambient", "claude-sonnet-4", "", 3, 0.03);
        let (rows, _) = usage_by_person(&c, 0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].person, "");
        assert_eq!(rows[0].account, "project");
    }

    #[test]
    fn the_model_names_the_provider_and_the_launch_is_the_fallback() {
        assert_eq!(provider_of_model("claude-opus-4-5"), Some("claude"));
        assert_eq!(provider_of_model("gpt-5.1-codex"), Some("codex"));
        assert_eq!(provider_of_model("o3-mini"), Some("codex"));
        assert_eq!(provider_of_model("gemini-2.5-pro"), Some("gemini"));
        assert_eq!(provider_of_model(""), None);
        let c = db();
        record_launch(&c, "lane", 100, "project", "member:ana@example.test", "codex").unwrap();
        turn(&c, 150, "lane", "", "", 1, 0.0);
        let (rows, _) = usage_by_person(&c, 0).unwrap();
        assert_eq!(rows[0].provider, "codex");
    }

    async fn call(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
        use tower::ServiceExt;
        let res = app
            .clone()
            .oneshot(axum::http::Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn the_route_answers_rows_and_refuses_a_window_out_of_range() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::db::Store::open(&dir.path().join("by-person.db")).unwrap();
        crate::test_tempdirs::keep(dir);
        let now = chrono::Utc::now().timestamp();
        store
            .write(move |c| {
                record_launch(c, "lane", now - 60, "requester", "member:ana@example.test", "claude")?;
                c.execute(
                    "INSERT INTO token_ledger (ts, session, conversation, model, input, output, cost_usd) \
                     VALUES (?1, 'lane', 'conv', 'claude-opus-4', 100, 20, 1.25)",
                    params![now - 30],
                )?;
                Ok(crate::db::WriteOutcome { applied: true, events: vec![] })
            })
            .unwrap();
        let state = AppState {
            store: std::sync::Arc::new(store),
            started: std::time::Instant::now(),
            build_hash: "test".into(),
            auth_token: None,
            reconciled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        };
        let app = axum::Router::new()
            .route("/api/usage/by-person", axum::routing::get(get_by_person))
            .with_state(state);

        let (code, v) = call(&app, "/api/usage/by-person").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["window_hours"], 24);
        assert_eq!(
            v["rows"],
            json!([{"person": "member:ana@example.test", "account": "requester", "provider": "claude",
                    "model": "claude-opus-4", "tokens": 120, "costUsd": 1.25}])
        );
        for bad in ["0", "721", "-1"] {
            let (code, v) = call(&app, &format!("/api/usage/by-person?hours={bad}")).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "hours={bad}");
            assert_eq!(v["code"], "usage_window_invalid");
        }
    }

    #[test]
    fn rows_are_one_per_key_and_capped_for_the_hub() {
        let c = db();
        record_launch(&c, "lane", 100, "project", "member:ana@example.test", "").unwrap();
        for i in 0..(MAX_ROWS as i64 + 3) {
            turn(&c, 150 + i, "lane", &format!("claude-m{i}"), "", 1, i as f64);
        }
        let (rows, left_out) = usage_by_person(&c, 0).unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(left_out, 3);
        assert!(rows.windows(2).all(|w| w[0].cost_usd >= w[1].cost_usd), "heaviest first");
        let v = rows[0].to_json();
        for k in ["person", "account", "provider", "model", "tokens", "costUsd"] {
            assert!(v.get(k).is_some(), "row carries {k}");
        }
    }
}
