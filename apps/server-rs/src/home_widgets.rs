//! Home Screen widgets persistence, phone-edit application, and live stream
//! matching `packages/contracts/src/homeWidget.ts` and `apps/server/src/homeWidgets.ts`.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::db::{iso_from_ms, ms_from_iso, now_iso, Db};
use crate::ws::{RpcDispatchError, StreamSender};

#[allow(dead_code)]
const MAX_HOME_WIDGETS: usize = 50;

pub struct HomeWidgetManager {
    db: Arc<Db>,
    changes_tx: broadcast::Sender<()>,
}

impl HomeWidgetManager {
    pub fn new(db: Arc<Db>) -> Arc<Self> {
        let (changes_tx, _) = broadcast::channel(64);
        Arc::new(Self { db, changes_tx })
    }

    #[allow(dead_code)]
    pub async fn list(&self) -> Result<Value, RpcDispatchError> {
        self.list_sync()
    }

    fn list_sync(&self) -> Result<Value, RpcDispatchError> {
        let rows = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT widget_id, title, elements_json, thread_id, created_at, updated_at \
                     FROM home_widgets ORDER BY updated_at DESC",
                )?;
                let mapped = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                })?;
                let mut out = Vec::new();
                for r in mapped {
                    out.push(r?);
                }
                Ok(out)
            })
            .map_err(|e| home_widget_error("Could not read Home Screen widgets.", None, Some(e)))?;

        let mut widgets = Vec::with_capacity(rows.len());
        for (id, title, elements_json, thread_id, created_at, updated_at) in rows {
            let elements: Value = serde_json::from_str(&elements_json).map_err(|e| {
                home_widget_error(
                    "Stored Home Screen widgets are unreadable.",
                    Some(&id),
                    Some(e.to_string()),
                )
            })?;
            if !elements.is_array() {
                return Err(home_widget_error(
                    "Stored Home Screen widgets are unreadable.",
                    Some(&id),
                    None,
                ));
            }
            let mut w = json!({
                "id": id,
                "title": title,
                "elements": elements,
                "createdAt": created_at,
                "updatedAt": updated_at,
            });
            if let Some(tid) = thread_id.filter(|s| !s.trim().is_empty()) {
                w["threadId"] = json!(tid);
            }
            widgets.push(w);
        }

        Ok(json!({ "widgets": widgets }))
    }

    pub async fn subscribe(self: Arc<Self>, sender: Arc<StreamSender>) -> Result<(), RpcDispatchError> {
        // Subscribe before reading so a change between the two is not lost.
        let mut rx = self.changes_tx.subscribe();
        let initial = self.list_sync()?;
        if sender.send_chunk(initial).await.is_err() {
            return Ok(());
        }

        loop {
            match rx.recv().await {
                Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    let snapshot = self.list_sync()?;
                    if sender.send_chunk(snapshot).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn set(
        &self,
        id: Option<&str>,
        title: &str,
        elements: &Value,
        thread_id: Option<&str>,
    ) -> Result<Value, RpcDispatchError> {
        let now = now_iso();
        let elements_json = serde_json::to_string(elements)
            .map_err(|e| home_widget_error("Widget content is invalid.", id, Some(e.to_string())))?;

        let needs_thread = has_prompt_button(elements);
        let id_owned = id.map(str::to_string);
        let title_owned = title.to_string();
        let thread_owned = thread_id.map(str::to_string);

        enum WriteOutcome {
            Saved(String),
            NeedsThread,
            Missing(String),
            TooMany,
        }

        let outcome = self
            .db
            .with_tx(|tx| {
                if needs_thread && thread_owned.is_none() {
                    let existing_tid: Option<String> = if let Some(ref wid) = id_owned {
                        tx.query_row(
                            "SELECT thread_id FROM home_widgets WHERE widget_id = ?1",
                            [wid],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .ok()
                        .flatten()
                    } else {
                        None
                    };
                    if existing_tid.is_none() {
                        return Ok(WriteOutcome::NeedsThread);
                    }
                }

                if let Some(ref wid) = id_owned {
                    let prev_updated: Option<String> = tx
                        .query_row(
                            "SELECT updated_at FROM home_widgets WHERE widget_id = ?1",
                            [wid],
                            |r| r.get(0),
                        )
                        .ok();
                    let Some(prev) = prev_updated else {
                        return Ok(WriteOutcome::Missing(wid.clone()));
                    };
                    let updated_at = next_updated_at(Some(&prev), &now);
                    tx.execute(
                        "UPDATE home_widgets \
                         SET title = ?1, elements_json = ?2, thread_id = COALESCE(?3, thread_id), updated_at = ?4 \
                         WHERE widget_id = ?5",
                        rusqlite::params![title_owned, elements_json, thread_owned, updated_at, wid],
                    )?;
                    Ok(WriteOutcome::Saved(wid.clone()))
                } else {
                    let count: i64 =
                        tx.query_row("SELECT COUNT(*) FROM home_widgets", [], |r| r.get(0))?;
                    if count as usize >= MAX_HOME_WIDGETS {
                        return Ok(WriteOutcome::TooMany);
                    }
                    let created = format!("home-widget:{}", Uuid::new_v4());
                    tx.execute(
                        "INSERT INTO home_widgets (widget_id, title, elements_json, thread_id, created_at, updated_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                        rusqlite::params![created, title_owned, elements_json, thread_owned, now],
                    )?;
                    Ok(WriteOutcome::Saved(created))
                }
            })
            .map_err(|e| home_widget_error("Could not save the Home Screen widget.", id, Some(e)))?;

        let saved_id = match outcome {
            WriteOutcome::NeedsThread => {
                return Err(home_widget_error(
                    "A prompt button sends to the thread that set the widget. Set it from a thread, or use another action.",
                    id,
                    None,
                ));
            }
            WriteOutcome::Missing(wid) => {
                return Err(home_widget_error(
                    &format!("No Home Screen widget has id {wid}. Call t3_widget_list."),
                    Some(&wid),
                    None,
                ));
            }
            WriteOutcome::TooMany => {
                return Err(home_widget_error(
                    &format!("There are already {MAX_HOME_WIDGETS} Home Screen widgets. Update or delete one."),
                    None,
                    None,
                ));
            }
            WriteOutcome::Saved(wid) => wid,
        };

        let _ = self.changes_tx.send(());
        let list = self.list_sync()?;
        list["widgets"]
            .as_array()
            .and_then(|arr| arr.iter().find(|w| w["id"].as_str() == Some(saved_id.as_str())))
            .cloned()
            .ok_or_else(|| {
                home_widget_error(
                    "The saved Home Screen widget disappeared.",
                    Some(&saved_id),
                    None,
                )
            })
    }

    pub async fn delete(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let id = input
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| home_widget_error("Widget id is required.", None, None))?
            .to_string();

        let deleted_rows = self
            .db
            .with_conn(|conn| conn.execute("DELETE FROM home_widgets WHERE widget_id = ?1", [&id]))
            .map_err(|e| {
                home_widget_error("Could not delete the Home Screen widget.", Some(&id), Some(e))
            })?;

        if deleted_rows == 0 {
            return Err(home_widget_error(
                &format!("No Home Screen widget has id {id}."),
                Some(&id),
                None,
            ));
        }

        let _ = self.changes_tx.send(());
        Ok(json!({ "id": id }))
    }

    pub async fn apply_edits(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let id = input
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| home_widget_error("Widget id is required.", None, None))?
            .to_string();
        let items = input
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let counters = input
            .get("counters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let now = now_iso();

        let outcome = self
            .db
            .with_tx(|tx| {
                let row: Option<(String, String)> = tx
                    .query_row(
                        "SELECT elements_json, updated_at FROM home_widgets WHERE widget_id = ?1",
                        [&id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .ok();
                let Some((elements_json, prev_updated_at)) = row else {
                    return Ok((0usize, None));
                };
                let mut elements: Value =
                    serde_json::from_str(&elements_json).unwrap_or(Value::Array(vec![]));
                let applied = apply_phone_edits(&mut elements, &items, &counters);
                if applied == 0 {
                    return Ok((0, None));
                }
                let updated_at = next_updated_at(Some(&prev_updated_at), &now);
                let next_json = serde_json::to_string(&elements).unwrap_or_else(|_| "[]".into());
                tx.execute(
                    "UPDATE home_widgets SET elements_json = ?1, updated_at = ?2 WHERE widget_id = ?3",
                    rusqlite::params![next_json, updated_at, id],
                )?;
                Ok((applied, Some(updated_at)))
            })
            .map_err(|e| {
                home_widget_error("Could not save the widget's changes.", Some(&id), Some(e))
            })?;

        if outcome.0 > 0 {
            let _ = self.changes_tx.send(());
        }

        let mut resp = json!({ "applied": outcome.0 });
        if let Some(ua) = outcome.1 {
            resp["updatedAt"] = json!(ua);
        }
        Ok(resp)
    }
}

fn home_widget_error(
    message: &str,
    widget_id: Option<&str>,
    cause: Option<String>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "HomeWidgetError",
        "message": message,
    });
    if let Some(id) = widget_id {
        obj["widgetId"] = json!(id);
    }
    if let Some(c) = cause {
        obj["cause"] = json!(c);
    }
    RpcDispatchError::Fail(obj)
}

#[allow(dead_code)]
fn has_prompt_button(elements: &Value) -> bool {
    let Some(arr) = elements.as_array() else {
        return false;
    };
    arr.iter().any(|el| {
        let ty = el.get("type").and_then(Value::as_str);
        if ty == Some("button") {
            return el
                .get("action")
                .and_then(|a| a.get("type"))
                .and_then(Value::as_str)
                == Some("prompt");
        }
        if ty == Some("row") {
            return el
                .get("items")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|it| {
                        it.get("type").and_then(Value::as_str) == Some("button")
                            && it
                                .get("action")
                                .and_then(|a| a.get("type"))
                                .and_then(Value::as_str)
                                == Some("prompt")
                    })
                });
        }
        false
    })
}

fn next_updated_at(previous: Option<&str>, now: &str) -> String {
    let Some(prev) = previous else {
        return now.to_string();
    };
    let prev_ms = ms_from_iso(prev);
    let now_ms = ms_from_iso(now);
    match (prev_ms, now_ms) {
        (Some(pm), Some(nm)) if nm <= pm => iso_from_ms(pm + 1),
        _ => {
            if now > prev {
                now.to_string()
            } else {
                now.to_string()
            }
        }
    }
}

fn apply_phone_edits(elements: &mut Value, items: &[Value], counters: &[Value]) -> usize {
    let Some(arr) = elements.as_array_mut() else {
        return 0;
    };
    let mut applied = 0usize;
    for (el_idx, el) in arr.iter_mut().enumerate() {
        let el_type = el.get("type").and_then(Value::as_str);
        if el_type == Some("list") && el.get("toggleable").and_then(Value::as_bool) == Some(true) {
            if let Some(list_items) = el.get_mut("items").and_then(Value::as_array_mut) {
                for (item_idx, item) in list_items.iter_mut().enumerate() {
                    let Some(item_text) = item.get("text").and_then(Value::as_str).map(str::to_string)
                    else {
                        continue;
                    };
                    if let Some(edit) = items.iter().rev().find(|e| {
                        e.get("element").and_then(Value::as_u64) == Some(el_idx as u64)
                            && e.get("item").and_then(Value::as_u64) == Some(item_idx as u64)
                            && e.get("text").and_then(Value::as_str) == Some(item_text.as_str())
                    }) {
                        if let Some(done) = edit.get("done").and_then(Value::as_bool) {
                            item["done"] = json!(done);
                            applied += 1;
                        }
                    }
                }
            }
        } else if el_type == Some("counter") {
            let Some(label) = el.get("label").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            if let Some(edit) = counters.iter().rev().find(|e| {
                e.get("element").and_then(Value::as_u64) == Some(el_idx as u64)
                    && e.get("label").and_then(Value::as_str) == Some(label.as_str())
            }) {
                if let Some(val) = edit.get("value").and_then(Value::as_i64) {
                    el["value"] = json!(val);
                    applied += 1;
                }
            }
        }
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::sync::mpsc;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-hw-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn home_widgets_crud_apply_edits_monotonic_and_subscribe() {
        let dir = TempDir::new();
        let cfg = ServerConfig::for_test(dir.path());
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let mgr = HomeWidgetManager::new(db);

        let (tx, mut rx) = mpsc::channel(16);
        let sender = Arc::new(StreamSender::for_test(tx));
        let mgr_sub = mgr.clone();
        let sub_handle = tokio::spawn(async move {
            let _ = mgr_sub.subscribe(sender).await;
        });

        let init = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(init["widgets"], json!([]));

        let w = mgr
            .set(
                None,
                "Daily Tasks",
                &json!([
                    { "type": "list", "toggleable": true, "items": [{ "text": "Ship Rust", "done": false }] },
                    { "type": "counter", "label": "Pomodoros", "value": 1, "step": 1 },
                ]),
                None,
            )
            .await
            .unwrap();
        let wid = w["id"].as_str().unwrap().to_string();
        let created_updated_at = w["updatedAt"].as_str().unwrap().to_string();

        let pushed = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pushed["widgets"].as_array().unwrap().len(), 1);

        // Matching edits apply; mismatched text/label edits are ignored
        let edits = mgr
            .apply_edits(&json!({
                "id": wid,
                "items": [
                    { "element": 0, "item": 0, "text": "Ship Rust", "done": true },
                    { "element": 0, "item": 0, "text": "Stale text", "done": false },
                ],
                "counters": [
                    { "element": 1, "label": "Pomodoros", "value": 3 },
                    { "element": 1, "label": "Renamed Counter", "value": 99 },
                ],
            }))
            .await
            .unwrap();
        assert_eq!(edits["applied"], 2);
        let u2 = edits["updatedAt"].as_str().unwrap();
        assert!(u2 > created_updated_at.as_str(), "expected {u2} > {created_updated_at}");

        let list_after = mgr.list().await.unwrap();
        let item_done = list_after["widgets"][0]["elements"][0]["items"][0]["done"]
            .as_bool()
            .unwrap();
        let cnt_val = list_after["widgets"][0]["elements"][1]["value"]
            .as_i64()
            .unwrap();
        assert!(item_done);
        assert_eq!(cnt_val, 3);

        // Delete widget & verify error on second delete
        let del = mgr.delete(&json!({ "id": wid })).await.unwrap();
        assert_eq!(del["id"], wid);
        let err = mgr.delete(&json!({ "id": wid })).await.unwrap_err();
        match err {
            RpcDispatchError::Fail(v) => assert_eq!(v["_tag"], "HomeWidgetError"),
            other => panic!("unexpected: {other:?}"),
        }

        sub_handle.abort();
    }
}
