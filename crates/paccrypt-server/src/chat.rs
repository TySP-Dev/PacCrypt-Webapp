//! PacCrypt-to-PacCrypt chat: friends, ciphertext lines, live events and a relay for file
//! transfers. Every line must be a `PCMSG1.` or `PCKEY1.` line, so no readable text is stored.

use crate::auth::Who;
use crate::error::{Api, ApiError};
use crate::state::{token, App, HOUR, MINUTE};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const LINE_MAX: usize = 500;
const LINES_MAX: usize = 64;
const PAGE: i64 = 50;
const RELAY_MAX: usize = 16 * 1024;
const ROOM_IDLE: Duration = Duration::from_secs(600);

type Tx = mpsc::Sender<String>;

struct Conn {
    account: String,
    username: String,
    tx: Tx,
    room: Option<String>,
}

struct Room {
    host: u64,
    guest: Option<u64>,
    used: Instant,
}

#[derive(Default)]
struct Inner {
    conns: HashMap<u64, Conn>,
    rooms: HashMap<String, Room>,
    tickets: HashMap<String, (String, String, Instant)>,
}

#[derive(Default)]
pub struct Hub {
    inner: Mutex<Inner>,
    next: AtomicU64,
}

impl Hub {
    fn online(&self, account: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .conns
            .values()
            .any(|c| c.account == account)
    }

    /// A connection that can't keep up loses events, so it is dropped and catches up on reconnect.
    pub fn send(&self, account: &str, event: &Value) {
        let mut i = self.inner.lock().unwrap();
        let text = event.to_string();
        let full: Vec<u64> = i
            .conns
            .iter()
            .filter(|(_, c)| c.account == account && c.tx.try_send(text.clone()).is_err())
            .map(|(id, _)| *id)
            .collect();
        for id in full {
            i.drop_conn(id);
        }
    }

    /// Ends every live connection: after sign-out, suspension or deletion.
    pub fn drop_account(&self, account: &str) {
        let mut i = self.inner.lock().unwrap();
        let ids: Vec<u64> = i
            .conns
            .iter()
            .filter(|(_, c)| c.account == account)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            i.drop_conn(id);
        }
        i.tickets.retain(|_, t| t.0 != account);
    }
}

impl Inner {
    fn drop_conn(&mut self, id: u64) {
        self.leave(id);
        self.conns.remove(&id); // dropping the sender closes the socket
    }

    fn tell(&self, id: u64, event: Value) {
        if let Some(c) = self.conns.get(&id) {
            let _ = c.tx.try_send(event.to_string());
        }
    }

    fn leave(&mut self, id: u64) {
        let Some(code) = self.conns.get_mut(&id).and_then(|c| c.room.take()) else {
            return;
        };
        if let Some(r) = self.rooms.remove(&code) {
            for other in [Some(r.host), r.guest].into_iter().flatten().filter(|o| *o != id) {
                if let Some(c) = self.conns.get_mut(&other) {
                    c.room = None;
                }
                self.tell(other, json!({ "t": "room_closed" }));
            }
        }
    }

    /// Two-person relay rooms for live file transfers. The code travels inside an encrypted offer.
    fn room_op(&mut self, id: u64, v: &Value) -> Result<Value, &'static str> {
        let now = Instant::now();
        self.rooms.retain(|_, r| now - r.used < ROOM_IDLE);
        match v["t"].as_str() {
            Some("room_create") => {
                self.leave(id);
                let code = token();
                self.rooms.insert(
                    code.clone(),
                    Room {
                        host: id,
                        guest: None,
                        used: now,
                    },
                );
                self.conns.get_mut(&id).ok_or("gone")?.room = Some(code.clone());
                Ok(json!({ "code": code }))
            }
            Some("room_join") => {
                self.leave(id);
                let code = v["code"].as_str().unwrap_or("").to_string();
                let r = self
                    .rooms
                    .get_mut(&code)
                    .filter(|r| r.guest.is_none())
                    .ok_or("not_found")?;
                r.guest = Some(id);
                r.used = now;
                let host = r.host;
                self.conns.get_mut(&id).ok_or("gone")?.room = Some(code);
                let who = self.conns.get(&id).map(|c| c.username.clone());
                self.tell(host, json!({ "t": "room_joined", "username": who }));
                Ok(json!({}))
            }
            Some("room_leave") => {
                self.leave(id);
                Ok(json!({}))
            }
            Some("room_send") => {
                let code = self
                    .conns
                    .get(&id)
                    .and_then(|c| c.room.clone())
                    .ok_or("not_found")?;
                let r = self.rooms.get_mut(&code).ok_or("not_found")?;
                r.used = now;
                let to = if r.host == id { r.guest } else { Some(r.host) }.ok_or("not_found")?;
                let sent = self.conns.get(&to).ok_or("not_found")?;
                sent.tx
                    .try_send(json!({ "t": "room_message", "data": v["data"] }).to_string())
                    .map_err(|_| "busy")?;
                Ok(json!({}))
            }
            _ => Err("invalid"),
        }
    }
}

/// A socket can't carry our CSRF header, so it opens with a single-use ticket from a normal call.
pub async fn ticket(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    app.limit(format!("ticket:{}", who.id), 30, MINUTE)?;
    let t = token();
    let mut i = app.hub.inner.lock().unwrap();
    let now = Instant::now();
    i.tickets.retain(|_, v| v.2 > now);
    i.tickets
        .insert(t.clone(), (who.id, who.username, now + Duration::from_secs(30)));
    Ok(Json(json!({ "ticket": t })))
}

#[derive(Deserialize)]
pub struct Ticket {
    ticket: String,
}

pub async fn socket(State(app): State<App>, Query(q): Query<Ticket>, up: WebSocketUpgrade) -> Api<Response> {
    let found = app.hub.inner.lock().unwrap().tickets.remove(&q.ticket);
    let (account, username, until) = found.ok_or_else(ApiError::signed_out)?;
    if until < Instant::now() {
        return Err(ApiError::signed_out());
    }
    Ok(up
        .max_message_size(RELAY_MAX + 1024)
        .on_upgrade(move |ws| run(app, ws, account, username)))
}

async fn run(app: App, ws: WebSocket, account: String, username: String) {
    let id = app.hub.next.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<String>(256);
    {
        let mut i = app.hub.inner.lock().unwrap();
        if i.conns.values().filter(|c| c.account == account).count() >= 10 {
            return;
        }
        i.conns.insert(
            id,
            Conn {
                account: account.clone(),
                username,
                tx: tx.clone(),
                room: None,
            },
        );
    }
    drop(tx); // the hub holds the only sender, so dropping the connection there ends the loop below
    presence(&app, &account).await;
    let (mut out, mut inp) = ws.split();
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    let (mut alive, mut budget, mut window) = (true, 0u32, Instant::now());
    loop {
        tokio::select! {
            m = rx.recv() => match m {
                Some(t) => if out.send(Message::Text(t.into())).await.is_err() { break },
                None => {
                    let end = CloseFrame { code: 4001, reason: "ended".into() };
                    let _ = out.send(Message::Close(Some(end))).await;
                    break;
                }
            },
            _ = ping.tick() => {
                if !alive || out.send(Message::Ping(Default::default())).await.is_err() { break }
                alive = false;
            }
            m = inp.next() => {
                alive = true;
                match m {
                    Some(Ok(Message::Text(t))) => {
                        if window.elapsed() > Duration::from_secs(1) { (budget, window) = (0, Instant::now()); }
                        budget += 1;
                        if budget > 200 { break }
                        let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                        let r = app.hub.inner.lock().unwrap().room_op(id, &v);
                        let re = match r {
                            Ok(x) => json!({ "t": "re", "id": v["id"], "result": x }),
                            Err(e) => json!({ "t": "re", "id": v["id"], "error": e }),
                        };
                        if out.send(Message::Text(re.to_string().into())).await.is_err() { break }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
    app.hub.inner.lock().unwrap().drop_conn(id);
    presence(&app, &account).await;
}

/// Tells friends to look again: someone came online, left or changed something.
async fn presence(app: &App, account: &str) {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT CASE WHEN a = $1 THEN b ELSE a END FROM friends WHERE (a = $1 OR b = $1) AND state = 'friends'",
    )
    .bind(account)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    for id in ids {
        app.hub.send(&id, &json!({ "t": "friends" }));
    }
}

// ---------------------------------------------------------------- friends

pub async fn friends(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    let rows: Vec<(String, String, String, String, bool)> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name, f.state, f.a = $1
         FROM friends f JOIN accounts u ON u.id = CASE WHEN f.a = $1 THEN f.b ELSE f.a END
         WHERE f.a = $1 OR (f.b = $1 AND f.state <> 'blocked') ORDER BY u.username",
    )
    .bind(&who.id)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, username, display, state, mine)| {
            let state = match (state.as_str(), mine) {
                ("asked", false) => "incoming",
                (s, _) => s,
            };
            // Only friends may see who is online.
            let online = state == "friends" && app.hub.online(&id);
            json!({ "username": username, "displayName": display, "state": state, "online": online })
        })
        .collect();
    Ok(Json(json!({ "friends": list })))
}

#[derive(Deserialize)]
pub struct Named {
    username: String,
}

async fn account(app: &App, username: &str) -> Api<String> {
    sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1 AND NOT suspended")
        .bind(username.trim().trim_start_matches('@').to_lowercase())
        .fetch_optional(&app.db)
        .await?
        .ok_or_else(|| ApiError::not_found("No PacCrypt user with that name."))
}

/// Asks someone, or accepts if they already asked.
pub async fn befriend(State(app): State<App>, who: Who, Json(b): Json<Named>) -> Api<Json<Value>> {
    who.user()?;
    app.limit(format!("friend:{}", who.id), 30, HOUR)?;
    let them = account(&app, &b.username).await?;
    if them == who.id {
        return Err(ApiError::invalid("That's you."));
    }
    let mut tx = app.db.begin().await?;
    // One at a time per pair, so two people asking each other at once become friends.
    let (lo, hi) = pair(&who.id, &them);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{lo}|{hi}"))
        .execute(&mut *tx)
        .await?;
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT a, state FROM friends WHERE (a = $1 AND b = $2) OR (a = $2 AND b = $1)")
            .bind(&who.id)
            .bind(&them)
            .fetch_all(&mut *tx)
            .await?;
    let has = |by: &str, st: &str| rows.iter().any(|(a, s)| a == by && s == st);
    let state = if has(&them, "blocked") {
        // Looks like an unanswered request, so blocking someone doesn't tell them.
        return Ok(Json(json!({ "state": "asked" })));
    } else if has(&who.id, "blocked") {
        return Err(ApiError::refused("You blocked this person. Unblock them first."));
    } else if rows.iter().any(|(_, s)| s == "friends") {
        "friends"
    } else if has(&them, "asked") {
        sqlx::query("UPDATE friends SET state = 'friends' WHERE a = $1 AND b = $2")
            .bind(&them)
            .bind(&who.id)
            .execute(&mut *tx)
            .await?;
        "friends"
    } else {
        sqlx::query("INSERT INTO friends (a, b, state) VALUES ($1, $2, 'asked') ON CONFLICT DO NOTHING")
            .bind(&who.id)
            .bind(&them)
            .execute(&mut *tx)
            .await?;
        "asked"
    };
    tx.commit().await?;
    for id in [&who.id, &them] {
        app.hub.send(id, &json!({ "t": "friends" }));
    }
    Ok(Json(json!({ "state": state })))
}

/// Removes a friend, declines or cancels a request, or lifts your own block.
pub async fn unfriend(State(app): State<App>, who: Who, Path(name): Path<String>) -> Api<Json<Value>> {
    who.user()?;
    let them = account(&app, &name).await?;
    sqlx::query(
        "DELETE FROM friends WHERE (a = $1 AND b = $2) OR (a = $2 AND b = $1 AND state <> 'blocked')",
    )
    .bind(&who.id)
    .bind(&them)
    .execute(&app.db)
    .await?;
    for id in [&who.id, &them] {
        app.hub.send(id, &json!({ "t": "friends" }));
    }
    Ok(Json(json!({ "ok": true })))
}

pub async fn block(State(app): State<App>, who: Who, Json(b): Json<Named>) -> Api<Json<Value>> {
    who.user()?;
    let them = account(&app, &b.username).await?;
    if them == who.id {
        return Err(ApiError::invalid("That's you."));
    }
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "DELETE FROM friends WHERE (a = $1 AND b = $2) OR (a = $2 AND b = $1 AND state <> 'blocked')",
    )
    .bind(&who.id)
    .bind(&them)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO friends (a, b, state) VALUES ($1, $2, 'blocked')")
        .bind(&who.id)
        .bind(&them)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    for id in [&who.id, &them] {
        app.hub.send(id, &json!({ "t": "friends" }));
    }
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- messages

fn pair<'a>(x: &'a str, y: &'a str) -> (&'a str, &'a str) {
    if x < y {
        (x, y)
    } else {
        (y, x)
    }
}

async fn friend(app: &App, me: &str, name: &str) -> Api<String> {
    let them = account(app, name).await?;
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM friends WHERE state = 'friends' AND ((a = $1 AND b = $2) OR (a = $2 AND b = $1)))",
    )
    .bind(me)
    .bind(&them)
    .fetch_one(&app.db)
    .await?;
    if !ok {
        return Err(ApiError::refused("You can only message friends on PacCrypt."));
    }
    Ok(them)
}

#[derive(Deserialize)]
pub struct Before {
    before: Option<i64>,
}

pub async fn history(
    State(app): State<App>,
    who: Who,
    Path(name): Path<String>,
    Query(q): Query<Before>,
) -> Api<Json<Value>> {
    who.user()?;
    let them = friend(&app, &who.id, &name).await?;
    let (lo, hi) = pair(&who.id, &them);
    let mut rows: Vec<(i64, bool, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, from_lo, line, at FROM messages WHERE lo = $1 AND hi = $2 AND id < $3 ORDER BY id DESC LIMIT $4",
    )
    .bind(lo)
    .bind(hi)
    .bind(q.before.unwrap_or(i64::MAX))
    .bind(PAGE)
    .fetch_all(&app.db)
    .await?;
    rows.reverse();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, from_lo, line, at)| {
            json!({ "id": id, "mine": from_lo == (who.id == lo), "text": line, "at": at.timestamp_millis() })
        })
        .collect();
    Ok(Json(
        json!({ "messages": list, "more": list.len() as i64 == PAGE }),
    ))
}

#[derive(Deserialize)]
pub struct Lines {
    lines: Vec<String>,
}

fn is_cipher_line(l: &str) -> bool {
    let body = l.strip_prefix("PCMSG1.").or_else(|| l.strip_prefix("PCKEY1."));
    l.len() <= LINE_MAX
        && body.is_some_and(|b| {
            !b.is_empty()
                && b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_./=".contains(&c))
        })
}

pub async fn send(
    State(app): State<App>,
    who: Who,
    Path(name): Path<String>,
    Json(b): Json<Lines>,
) -> Api<Json<Value>> {
    who.user()?;
    app.limit(format!("chat:{}", who.id), 60, MINUTE)?;
    if b.lines.is_empty() || b.lines.len() > LINES_MAX || !b.lines.iter().all(|l| is_cipher_line(l)) {
        return Err(ApiError::invalid("Only encrypted PacCrypt messages can be sent."));
    }
    let them = friend(&app, &who.id, &name).await?;
    let (lo, hi) = pair(&who.id, &them);
    // One statement, so a long message arrives whole or not at all.
    let rows: Vec<(i64, String, DateTime<Utc>)> = sqlx::query_as(
        "INSERT INTO messages (lo, hi, from_lo, line)
         SELECT $1, $2, $3, l FROM unnest($4::text[]) WITH ORDINALITY AS t(l, n) ORDER BY n RETURNING id, line, at",
    )
    .bind(lo)
    .bind(hi)
    .bind(who.id == lo)
    .bind(&b.lines)
    .fetch_all(&app.db)
    .await?;
    let mut sent = Vec::new();
    for (id, line, at) in rows {
        let m = |mine: bool| json!({ "id": id, "mine": mine, "text": line, "at": at.timestamp_millis() });
        app.hub.send(
            &them,
            &json!({ "t": "message", "with": who.username, "message": m(false) }),
        );
        app.hub.send(
            &who.id,
            &json!({ "t": "message", "with": name, "message": m(true) }),
        );
        sent.push(m(true));
    }
    Ok(Json(json!({ "messages": sent })))
}
