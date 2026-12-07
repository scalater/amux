//! Pulls this cell's project settings from the hub (FHL-788F2).
//!
//! Today one setting: `runAs`, whose account runs the cell's cards
//! (`project` or `requester`, see `api::seats`). The hub answers
//! `POST {issuer}/cell/settings` for the cell's own OIDC client
//! (`client_secret_post`), so only the cell itself can read its settings.
//!
//! On any error the cell keeps the last value it read; with none ever read it
//! runs as `project`, which is the behaviour before this setting existed.

use crate::api::seats::RunAs;
use crate::api::AppState;
use rusqlite::{params, Connection, OptionalExtension};

const JOB: &str = super::registry::ids::CELL_SETTINGS;
const TICK_SECS: u64 = 300;
const KEY_RUN_AS: &str = "run_as";

pub fn spawn(state: AppState) -> super::PeriodicTask {
    super::spawn_periodic(JOB, TICK_SECS, move || {
        let state = state.clone();
        async move {
            let Some(cfg) = crate::api::sso::config() else {
                return;
            };
            match fetch(&cfg).await {
                Ok(run_as) => {
                    let now = chrono::Utc::now().timestamp();
                    let stored = state
                        .store
                        .write_async(move |conn| {
                            store_run_as(conn, run_as, now)?;
                            Ok(crate::db::WriteOutcome { applied: true, events: vec![] })
                        })
                        .await;
                    if let Err(e) = stored {
                        tracing::warn!(job = JOB, error = %e, "cell settings could not be stored");
                    }
                }
                Err(why) => {
                    tracing::warn!(job = JOB, why = %why, measured = true, n_considered = 1,
                        verdict = "cell_settings_pull_failed",
                        "cell settings: the hub did not answer; the last value read stays in force");
                }
            }
        }
    })
}

/// The settings URL for an issuer.
pub fn settings_url(issuer: &str) -> String {
    format!("{}/cell/settings", issuer.trim_end_matches('/'))
}

/// Read `runAs` from the hub's answer. Anything else is an error, so a
/// malformed answer never changes whose account runs the work.
pub fn parse_answer(body: &serde_json::Value) -> Result<RunAs, String> {
    let raw = body.get("runAs").and_then(serde_json::Value::as_str).ok_or("answer has no runAs")?;
    RunAs::parse(raw).ok_or_else(|| format!("unknown runAs {raw:?}"))
}

async fn fetch(cfg: &crate::api::sso::Config) -> Result<RunAs, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(settings_url(&cfg.issuer))
        .form(&[("client_id", cfg.client_id.as_str()), ("client_secret", cfg.client_secret.as_str())])
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("hub answered {status}"));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    parse_answer(&body)
}

pub fn store_run_as(conn: &Connection, run_as: RunAs, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO cell_settings (key, value, fetched_at) VALUES (?1, ?2, ?3) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, fetched_at = excluded.fetched_at",
        params![KEY_RUN_AS, run_as.as_str(), now],
    )?;
    Ok(())
}

/// The run-as in force: the last value read from the hub, else `project`.
pub fn run_as(conn: &Connection) -> RunAs {
    conn.query_row("SELECT value FROM cell_settings WHERE key = ?1", params![KEY_RUN_AS], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .and_then(|v| RunAs::parse(&v))
        .unwrap_or(RunAs::Project)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_answer_must_name_a_known_run_as() {
        assert_eq!(parse_answer(&json!({"runAs": "requester"})), Ok(RunAs::Requester));
        assert_eq!(parse_answer(&json!({"runAs": "project"})), Ok(RunAs::Project));
        assert!(parse_answer(&json!({"runAs": "someone"})).is_err());
        assert!(parse_answer(&json!({})).is_err());
    }

    #[test]
    fn the_settings_url_hangs_off_the_issuer() {
        assert_eq!(settings_url("https://hub.example.test/oidc/"), "https://hub.example.test/oidc/cell/settings");
    }
}
