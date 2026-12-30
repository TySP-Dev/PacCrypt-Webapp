mod common;
use axum::{extract::State, http::StatusCode as S, routing, Json, Router};
use common::*;
use futures_util::{SinkExt, StreamExt};
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::{pacshare, Algorithm};
use reqwest::{multipart, Method, StatusCode};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio_tungstenite::tungstenite::Message;

fn sealed_share() -> Vec<u8> {
    let o = pacshare::Options {
        kind: "text",
        name: "",
        mime: "text/plain",
        note: "",
        sender: "pixelfox",
        pickup_password: "pick",
        encryption_password: "enc",
        release: false,
        totp: false,
        expires: 0,
        alg: Algorithm::AesGcm,
        params: Argon2Params::TEST,
        now: 1,
    };
    pacshare::create(b"meet at the arcade", &o).unwrap().bytes
}

async fn upload(u: &User, q: &str, data: Vec<u8>) -> Reply {
    let r = u
        .http
        .post(format!("{}/api/v1/shares{q}", u.url))
        .header("x-paccrypt", "1")
        .body(data);
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap())
}

async fn fetch(s: &Server, id: &str) -> (StatusCode, Vec<u8>) {
    let r = jar()
        .get(format!("{}/api/v1/shares/{id}/data", s.url))
        .send()
        .await
        .unwrap();
    (r.status(), r.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn shares_are_ciphertext_with_real_limits() {
    let s = server().await;
    let (u, other) = (s.sign_up("pixelfox").await, s.sign_up("ghostbyte").await);
    let data = sealed_share();
    assert_eq!(
        upload(&u, "", vec![b'a'; 500]).await.0,
        400,
        "plain files are refused"
    );
    assert_eq!(upload(&u, "?hours=99999", data.clone()).await.0, 400);
    let (st, v) = upload(&u, "?hours=1&maxDownloads=2", data.clone()).await;
    assert_eq!(st, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    assert!(v["url"].as_str().unwrap().ends_with(&format!("/#ps2.{id}")));
    assert_eq!(fetch(&s, &id).await, (StatusCode::OK, data.clone()));
    // Three people race for the last download: one gets it.
    let got = futures_util::future::join_all((0..3).map(|_| fetch(&s, &id))).await;
    assert_eq!(got.iter().filter(|g| g.0 == 200).count(), 1);
    assert_eq!(fetch(&s, "../../../../etc/passwd").await.0, 404);
    assert_eq!(fetch(&s, "..%2F..%2Ftmp%2Fxxxxxxxxx").await.0, 404);

    let id = upload(&u, "", data.clone()).await.1["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(other.delete(&format!("/shares/{id}")).await.0, 404, "not theirs");
    assert_eq!(u.delete(&format!("/shares/{id}")).await.0, 200);
    assert_eq!(fetch(&s, &id).await.0, 404);
    assert!(!s.app.cfg.data_dir.join("shares").join(&id).exists());

    let id = upload(&u, "", data.clone()).await.1["id"]
        .as_str()
        .unwrap()
        .to_string();
    sqlx::query("UPDATE shares SET expires_at = now() - interval '1 second'")
        .execute(&s.app.db)
        .await
        .unwrap();
    assert_eq!(fetch(&s, &id).await.0, 404, "expired");
    paccrypt_server::shares::sweep(&s.app).await.unwrap();
    assert!(!s.app.cfg.data_dir.join("shares").join(&id).exists());

    let mut set = s.app.set();
    (set.share_max_mb, set.share_quota_mb) = (1, 1);
    paccrypt_server::settings::save(&s.app, set).await.unwrap();
    let mut big = data;
    big.resize(700 * 1024, 0);
    assert_eq!(upload(&u, "", big.clone()).await.0, 200);
    assert_eq!(upload(&u, "", big.clone()).await.0, 413, "over the storage limit");
    big.resize(1024 * 1024 + 1, 0);
    assert_eq!(upload(&other, "", big).await.0, 413, "over the size limit");
}

#[tokio::test]
async fn api_keys_need_an_admin_and_do_only_what_was_allowed() {
    let s = server().await;
    let (u, admin, other) = (
        s.sign_up("pixelfox").await,
        s.sign_up("boss_fox").await,
        s.sign_up("ghostbyte").await,
    );
    let ask =
        json!({ "name": "Site", "reason": "Encrypts forms on my site", "scopes": ["encrypt", "decrypt"] });
    let id = u.post("/keys", ask).await.1["id"].as_str().unwrap().to_string();
    assert_eq!(
        u.post(&format!("/keys/{id}/claim"), json!({})).await.0,
        409,
        "not approved yet"
    );
    let decide = json!({ "decision": "approve", "scopes": ["encrypt"] });
    assert_eq!(u.post(&format!("/admin/keys/{id}"), decide.clone()).await.0, 403);
    s.make_admin(&admin).await;
    let (st, v) = admin.post(&format!("/admin/keys/{id}"), decide.clone()).await;
    assert_eq!(
        (st.as_u16(), v["error"]["code"].as_str()),
        (403, Some("needs_2fa"))
    );
    sqlx::query("UPDATE accounts SET totp_secret = 'x' WHERE username = 'boss_fox'")
        .execute(&s.app.db)
        .await
        .unwrap();
    assert_eq!(admin.post(&format!("/admin/keys/{id}"), decide).await.0, 200);
    assert_eq!(
        other.post(&format!("/keys/{id}/claim"), json!({})).await.0,
        409,
        "someone else's"
    );
    let key = u.post(&format!("/keys/{id}/claim"), json!({})).await.1["key"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        u.post(&format!("/keys/{id}/claim"), json!({})).await.0,
        409,
        "shown once"
    );

    let api = |key: String, p: &'static str, b: Value| {
        let r = jar()
            .post(format!("{}/api/v1{p}", s.url))
            .bearer_auth(key)
            .json(&b);
        async move {
            let r = r.send().await.unwrap();
            (r.status(), r.json::<Value>().await.unwrap())
        }
    };
    let (st, v) = api(
        key.clone(),
        "/encrypt/text",
        json!({ "text": "hi", "password": "pw" }),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let ct = v["ciphertext"].as_str().unwrap().to_string();
    let it = paccrypt_core::kdf::BASE_PBKDF2_ITERATIONS;
    let pt = paccrypt_core::engine::decrypt_text(Algorithm::AesGcm, &ct, "pw", it).unwrap();
    assert_eq!(pt.as_str(), "hi", "the app opens what the API makes");
    let dec = json!({ "ciphertext": ct, "password": "pw" });
    assert_eq!(
        api(key.clone(), "/decrypt/text", dec.clone()).await.0,
        403,
        "the admin left decrypt out"
    );
    assert_eq!(
        u.post("/encrypt/text", json!({ "text": "hi", "password": "pw" }))
            .await
            .0,
        403,
        "official apps encrypt on the device"
    );
    assert_eq!(
        api(key.clone(), "/keys", json!({})).await.0.as_u16() / 100,
        4,
        "a key can't ask for keys"
    );
    let r = jar()
        .get(format!("{}/api/v1/vault", s.url))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    assert_eq!(u.delete(&format!("/keys/{id}")).await.0, 200);
    assert_eq!(
        api(key, "/encrypt/text", json!({ "text": "hi", "password": "pw" }))
            .await
            .0,
        401,
        "revoked"
    );
    let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM api_keys")
        .fetch_one(&s.app.db)
        .await
        .unwrap();
    assert!(stored.is_none());
}

#[tokio::test]
async fn api_files_shares_and_the_owners_vault() {
    let s = server().await;
    let (mut u, mut other) = (s.sign_up("pixelfox").await, s.sign_up("ghostbyte").await);
    let key = s
        .key(
            &u,
            &[
                "encrypt",
                "decrypt",
                "pacshare:read",
                "pacshare:write",
                "vault:read",
                "vault:write",
            ],
        )
        .await;
    let post = |p: String, f: multipart::Form| {
        jar()
            .post(format!("{}/api/v1{p}", s.url))
            .bearer_auth(&key)
            .multipart(f)
            .send()
    };
    let file = |d: Vec<u8>, n: &'static str| multipart::Part::bytes(d).file_name(n);
    let body = vec![42u8; 600_000];
    let f = multipart::Form::new()
        .text("password", "pw")
        .part("file", file(body.clone(), "a.bin"));
    let ct = post("/encrypt/file".into(), f)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    assert_eq!(*paccrypt_core::stream::decrypt_all(&ct, "pw").unwrap(), body);
    let f = multipart::Form::new()
        .text("password", "pw")
        .part("file", file(ct.clone(), "a.bin.pcf"));
    let r = post("/decrypt/file".into(), f).await.unwrap();
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"a.bin\""
    );
    assert_eq!(r.bytes().await.unwrap().to_vec(), body);
    let f = multipart::Form::new()
        .text("password", "no")
        .part("file", file(ct, "a.pcf"));
    assert_eq!(post("/decrypt/file".into(), f).await.unwrap().status(), 400);

    let f = multipart::Form::new()
        .text("text", "secret words")
        .text("pickupPassword", "one")
        .text("encryptionPassword", "two");
    let v: Value = post("/shares/create".into(), f)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = v["id"].as_str().unwrap();
    let raw = std::fs::read(s.app.cfg.data_dir.join("shares").join(id)).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"secret"));
    let open = |rel: Value| {
        let b = json!({ "pickupPassword": "one", "encryptionPassword": "two", "releaseCode": rel });
        jar()
            .post(format!("{}/api/v1/shares/{id}/open", s.url))
            .bearer_auth(&key)
            .json(&b)
            .send()
    };
    assert_eq!(
        open(Value::Null).await.unwrap().status(),
        400,
        "needs the release code"
    );
    let r: Value = open(v["releaseCode"].clone())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["text"], "secret words");

    let (mine, theirs) = (u.seal("mine"), other.seal("theirs"));
    u.put("/vault/notes", json!({ "baseRev": 0, "data": mine })).await;
    other
        .put("/vault/notes", json!({ "baseRev": 0, "data": theirs }))
        .await;
    let get = |p: &str| jar().get(format!("{}/api/v1{p}", s.url)).bearer_auth(&key).send();
    let v: Value = get("/vault/notes").await.unwrap().json().await.unwrap();
    assert_eq!(v["data"], json!(mine), "only its owner's vault, still encrypted");
    for p in [
        "/account",
        "/admin/users",
        "/chat/friends",
        "/account/sessions",
        "/keys",
    ] {
        assert_eq!(get(p).await.unwrap().status(), 403, "{p}");
    }
    let r = jar()
        .put(format!("{}/api/v1/vault/keyring", s.url))
        .bearer_auth(&key);
    let r = r
        .json(&json!({ "baseRev": 1, "data": u.profile.keyring.to_json() }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

type Fake = Arc<Mutex<Vec<String>>>;

async fn fake_patchwork(log: Fake) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let link = format!("{url}/connect?code=BCDF-2345");
    let r = Router::new()
        .route("/api/v1/apps/paccrypt/connect", routing::post(move |Json(b): Json<Value>| async move {
            assert_eq!(b["platform"], "native");
            Json(json!({ "deviceCode": "dev", "userCode": "BCDF-2345", "url": link, "interval": 2, "expiresIn": 600 }))
        }))
        .route("/api/v1/apps/paccrypt/connect/token", routing::post(|State(l): State<Fake>| async move {
            let mut l = l.lock().unwrap();
            l.push("poll".into());
            if l.iter().filter(|x| *x == "poll").count() < 2 {
                return Json(json!({ "pending": true }));
            }
            Json(json!({ "token": "pw-token" }))
        }))
        .route("/api/v1/apps/paccrypt/call", routing::post(|h: axum::http::HeaderMap| async move {
            if h["authorization"] != "Bearer pw-token" {
                return Err(S::UNAUTHORIZED);
            }
            Ok(Json(json!({ "result": { "signedIn": true, "username": "FrogFan", "memberSince": "2026-03-14" } })))
        }))
        .route("/api/v1/apps/paccrypt/session", routing::delete(|State(l): State<Fake>| async move {
            l.lock().unwrap().push("ended".into());
            Json(json!({ "ok": true }))
        }))
        .with_state(log);
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    url
}

#[tokio::test]
async fn linking_asks_patchwork_itself_and_keeps_no_token() {
    let log: Fake = Default::default();
    let s = server_with(fake_patchwork(log.clone()).await).await;
    let u = s.sign_up("pixelfox").await;
    let (st, v) = u.post("/account/patchwork", json!({})).await;
    assert_eq!((st.as_u16(), v["userCode"].as_str()), (200, Some("BCDF-2345")));
    assert_eq!(u.get("/account/patchwork").await.1["pending"], true);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(
        u.get("/account/patchwork").await.1["linked"]["username"],
        "FrogFan"
    );
    assert_eq!(log.lock().unwrap().last().unwrap(), "ended");
    // Signing in through Patchwork finds the account, and still needs the master password.
    let url = format!("{}/api/v1/auth/login", s.url);
    let b = |a: String| json!({ "patchworkUsername": "frogfan", "authKey": a });
    assert_eq!(
        call(
            &jar(),
            Method::POST,
            url.clone(),
            Some(b(paccrypt_core::util::b64url(&[1; 32])))
        )
        .await
        .0,
        401
    );
    let (st, v) = call(&jar(), Method::POST, url, Some(b(u.auth()))).await;
    assert_eq!(
        (st.as_u16(), v["account"]["username"].as_str()),
        (200, Some("pixelfox"))
    );
    assert_eq!(u.delete("/account/patchwork").await.0, 200);
    assert!(u.get("/account").await.1["account"]["patchwork"].is_null());
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
async fn live(u: &User) -> Ws {
    let t = u.post("/chat/ticket", json!({})).await.1["ticket"]
        .as_str()
        .unwrap()
        .to_string();
    let url = format!("{}/api/v1/chat/ws?ticket={t}", u.url.replace("http", "ws"));
    let ws = tokio_tungstenite::connect_async(&url).await.unwrap().0;
    assert!(
        tokio_tungstenite::connect_async(&url).await.is_err(),
        "a ticket works once"
    );
    ws
}
async fn next(ws: &mut Ws, t: &str) -> Value {
    loop {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Text(x) = m {
            let v: Value = serde_json::from_str(&x).unwrap();
            if v["t"] == t {
                return v;
            }
        }
    }
}

#[tokio::test]
async fn chat_carries_only_ciphertext_between_friends() {
    let s = server().await;
    let (a, b, c) = (
        s.sign_up("pixelfox").await,
        s.sign_up("ghostbyte").await,
        s.sign_up("nosy_cat").await,
    );
    let line = json!({ "lines": ["PCMSG1.abc.1/1.QUJD"] });
    assert_eq!(
        a.post("/chat/with/ghostbyte", line.clone()).await.0,
        403,
        "not friends yet"
    );
    assert_eq!(
        a.post("/chat/friends", json!({ "username": "@GhostByte" }))
            .await
            .1["state"],
        "asked"
    );
    assert_eq!(b.get("/chat/friends").await.1["friends"][0]["state"], "incoming");
    assert_eq!(
        b.post("/chat/friends", json!({ "username": "pixelfox" })).await.1["state"],
        "friends"
    );
    let (mut wa, mut wb) = (live(&a).await, live(&b).await);
    for bad in ["hello there", "PCMSG1.hello there", "PCMSG1.", "PCNOPE.abc"] {
        assert_eq!(
            a.post("/chat/with/ghostbyte", json!({ "lines": [bad] })).await.0,
            400,
            "{bad}"
        );
    }
    assert_eq!(a.post("/chat/with/ghostbyte", line.clone()).await.0, 200);
    let got = next(&mut wb, "message").await;
    assert_eq!(
        (got["with"].as_str(), got["message"]["mine"].as_bool()),
        (Some("pixelfox"), Some(false))
    );
    let h = b.get("/chat/with/pixelfox").await.1;
    assert_eq!(
        (h["messages"][0]["text"].as_str(), h["more"].as_bool()),
        (Some("PCMSG1.abc.1/1.QUJD"), Some(false))
    );
    assert_eq!(c.get("/chat/with/pixelfox").await.0, 403);

    // The relay for live files.
    wa.send(Message::Text(
        json!({ "t": "room_create", "id": 1 }).to_string().into(),
    ))
    .await
    .unwrap();
    let code = next(&mut wa, "re").await["result"]["code"].clone();
    wb.send(Message::Text(
        json!({ "t": "room_join", "id": 2, "code": code })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    next(&mut wa, "room_joined").await;
    wa.send(Message::Text(
        json!({ "t": "room_send", "id": 3, "data": { "d": "x" } })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert_eq!(next(&mut wb, "room_message").await["data"]["d"], "x");
    let mut wc = live(&c).await;
    wc.send(Message::Text(
        json!({ "t": "room_join", "id": 4, "code": code })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut wc, "re").await["error"],
        "not_found",
        "a room holds two"
    );

    // Blocking ends it, and the blocked person isn't told.
    assert_eq!(
        b.post("/chat/block", json!({ "username": "pixelfox" })).await.0,
        200
    );
    assert_eq!(a.post("/chat/with/ghostbyte", line).await.0, 403);
    assert_eq!(
        a.post("/chat/friends", json!({ "username": "ghostbyte" }))
            .await
            .1["state"],
        "asked"
    );
    assert_eq!(a.get("/chat/friends").await.1["friends"], json!([]));
    assert_eq!(b.post("/auth/logout", json!({})).await.0, 200);
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(Ok(m)) = wb.next().await {
            if m.is_close() {
                return true;
            }
        }
        true
    });
    assert!(end.await.unwrap(), "signing out closes the live connection");
}

#[tokio::test]
async fn integrations_get_pacshare_only() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    sqlx::query("INSERT INTO official_apps VALUES ('signature-pdf', 'SignaturePDF', 'integration', '{}', '{https://pdf.example/back}')")
        .execute(&s.app.db).await.unwrap();
    let verifier = "v".repeat(50);
    let challenge = paccrypt_core::util::b64url(&paccrypt_server::state::hash(&verifier));
    let ask = |uri: &str| json!({ "clientId": "signature-pdf", "redirectUri": uri, "codeChallenge": challenge, "state": "s1" });
    assert_eq!(
        u.post("/oauth/approve", ask("https://evil.example/")).await.0,
        403
    );
    let to = u.post("/oauth/approve", ask("https://pdf.example/back")).await.1["redirect"]
        .as_str()
        .unwrap()
        .to_string();
    let code = to
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let swap = |v: &str| {
        let b = json!({ "code": code, "clientId": "signature-pdf", "redirectUri": "https://pdf.example/back", "codeVerifier": v });
        let url = format!("{}/api/v1/oauth/token", s.url);
        async move { call(&jar(), Method::POST, url, Some(b)).await }
    };
    let (st, v) = swap(&verifier).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(swap(&verifier).await.0, 400, "a code works once");
    let t = v["accessToken"].as_str().unwrap();
    let get = |p: &str| jar().get(format!("{}/api/v1{p}", s.url)).bearer_auth(t).send();
    assert_eq!(get("/shares").await.unwrap().status(), 200);
    for p in ["/vault", "/vault/keyring", "/account", "/keys", "/chat/friends"] {
        assert_eq!(get(p).await.unwrap().status(), 403, "{p}");
    }
}

#[tokio::test]
async fn admins_manage_accounts_but_not_their_own_and_the_smtp_password_stays_hidden() {
    let s = server().await;
    let (admin, u) = (s.sign_up("boss_fox").await, s.sign_up("pixelfox").await);
    s.make_admin(&admin).await;
    sqlx::query("UPDATE accounts SET totp_secret = 'x' WHERE username = 'boss_fox'")
        .execute(&s.app.db)
        .await
        .unwrap();
    for p in ["overview", "keys", "users", "shares", "settings", "apps", "audit"] {
        assert_eq!(admin.get(&format!("/admin/{p}")).await.0, 200, "{p}");
        assert_eq!(u.get(&format!("/admin/{p}")).await.0, 403, "{p}");
    }
    assert_eq!(
        admin
            .post(
                &format!("/admin/users/{}", admin.id),
                json!({ "action": "delete" })
            )
            .await
            .0,
        403
    );
    let act = |a: &'static str| {
        admin.post(
            Box::leak(format!("/admin/users/{}", u.id).into_boxed_str()),
            json!({ "action": a }),
        )
    };
    assert_eq!(act("suspend").await.0, 200);
    assert_eq!(
        (u.get("/account").await.0.as_u16(), u.login(None).await.0.as_u16()),
        (401, 403)
    );
    assert_eq!(act("restore").await.0, 200);
    assert_eq!(u.login(None).await.0, 200);

    let mut set = admin.get("/admin/settings").await.1;
    set["smtp"] = json!({ "host": "mail.example", "port": 587, "security": "starttls", "username": "u", "from": "p@example.com" });
    let (st, v) = admin
        .put(
            "/admin/settings",
            json!({ "settings": set, "smtpPassword": "hunter2-smtp" }),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(!v.to_string().contains("asswordEnc") && v["smtp"]["hasPassword"] == true);
    let raw: String = sqlx::query_scalar("SELECT data::text FROM settings")
        .fetch_one(&s.app.db)
        .await
        .unwrap();
    assert!(!raw.contains("hunter2"));
    set["smtp"]["host"] = json!("evil.example");
    assert_eq!(
        admin.put("/admin/settings", json!({ "settings": set })).await.0,
        400,
        "a new server needs the password again"
    );
    set["shareMaxMb"] = json!(100000);
    assert_eq!(
        admin.put("/admin/settings", json!({ "settings": set })).await.0,
        400
    );
    // Without a recent password check, risky actions ask for it.
    sqlx::query("UPDATE sessions SET confirmed_at = NULL")
        .execute(&s.app.db)
        .await
        .unwrap();
    assert_eq!(act("delete").await.1["error"]["code"], "confirm");
}

#[tokio::test]
async fn share_emails_hold_the_link_and_no_secrets() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mails: Fake = Default::default();
    let log = mails.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 test\r\n").await.unwrap();
                let (mut data, mut text) = (false, String::new());
                while let Ok(Some(x)) = lines.next_line().await {
                    if data && x != "." {
                        text += &x;
                        text.push('\n');
                        continue;
                    }
                    let re: &[u8] = if data {
                        b"250 ok\r\n"
                    } else if x == "DATA" {
                        b"354 go\r\n"
                    } else {
                        b"250 ok\r\n"
                    };
                    if data {
                        log.lock().unwrap().push(std::mem::take(&mut text));
                    }
                    data = x == "DATA";
                    w.write_all(re).await.unwrap();
                }
            });
        }
    });
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let id = upload(&u, "", sealed_share()).await.1["id"]
        .as_str()
        .unwrap()
        .to_string();
    let to = |a: Value| {
        u.post(
            Box::leak(format!("/shares/{id}/email").into_boxed_str()),
            json!({ "to": a }),
        )
    };
    assert_eq!(to(json!(["a@example.com"])).await.0, 503, "no SMTP yet");
    let mut set = s.app.set();
    set.smtp.host = "127.0.0.1".into();
    (set.smtp.port, set.smtp.security, set.smtp.from) = (port, "none".into(), "p@example.com".into());
    set.share_emails_per_day = 3;
    paccrypt_server::settings::save(&s.app, set).await.unwrap();
    assert_eq!(to(json!(["a@example.com\r\nBcc: b@example.com"])).await.0, 400);
    assert_eq!(to(json!(["a@example.com", "b@example.com"])).await.1["sent"], 2);
    let text = mails
        .lock()
        .unwrap()
        .concat()
        .replace("=\n", "")
        .replace("=3D", "=");
    assert!(text.contains(&format!("#ps2.{id}")), "{text}");
    assert_eq!(to(json!(["c@example.com", "d@example.com"])).await.0, 429);
    let token = text
        .split("#noemail.")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(u.post("/email/block", json!({ "token": token })).await.0, 200);
    assert_eq!(
        to(json!(["a@example.com"])).await.1["failed"][0],
        "a@example.com",
        "they asked for no more"
    );
}

/// The server ended this connection.
async fn closed(mut ws: Ws) -> bool {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(Ok(m)) = ws.next().await {
            if matches!(m, Message::Close(_)) {
                break;
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn ending_sessions_also_ends_live_connections_and_approvals() {
    let s = server().await;
    let mut u = s.sign_up("pixelfox").await;
    let codes = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM oauth_codes")
            .fetch_one(&s.app.db)
            .await
            .unwrap()
    };
    sqlx::query("INSERT INTO official_apps VALUES ('signature-pdf', 'SignaturePDF', 'integration', '{}', '{https://pdf.example/back}'), ('paccrypt-ext', 'Extension', 'client', '{}', '{}')")
        .execute(&s.app.db).await.unwrap();
    let ask = json!({ "clientId": "signature-pdf", "redirectUri": "https://pdf.example/back", "codeChallenge": "c".repeat(43) });
    assert_eq!(u.post("/oauth/approve", ask.clone()).await.0, 200);
    assert_eq!(codes().await, 1);

    // A new master password
    let ws = live(&u).await;
    let proof = u.auth();
    let recovery = u
        .profile
        .set_passphrase("a brand new long passphrase 77", Argon2Params::PROFILE, 9)
        .unwrap();
    let mut body = proofs(&u.profile, &recovery);
    body["proof"] = json!(proof);
    assert_eq!(u.post("/account/rekey", body).await.0, 200);
    assert!(closed(ws).await, "after a password change");
    assert_eq!(codes().await, 0, "an approval nobody has used yet ends too");

    // The recovery code
    let ws = live(&u).await;
    let start =
        json!({ "username": "pixelfox", "recoveryAuth": proofs(&u.profile, &recovery)["recoveryAuth"] });
    let (st, v) = call(
        &jar(),
        Method::POST,
        format!("{}/api/v1/auth/recover", s.url),
        Some(start),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let next_code = u
        .profile
        .set_passphrase("another good long passphrase 88", Argon2Params::PROFILE, 10)
        .unwrap();
    let mut body = proofs(&u.profile, &next_code);
    body["ticket"] = v["ticket"].clone();
    let url = format!("{}/api/v1/auth/recover/finish", s.url);
    assert_eq!(call(&u.http, Method::POST, url, Some(body)).await.0, 200);
    assert!(closed(ws).await, "after recovery");

    // An official app an admin removed
    let ws = live(&u).await;
    sqlx::query("UPDATE sessions SET kind = 'app', client_id = 'paccrypt-ext'")
        .execute(&s.app.db)
        .await
        .unwrap();
    let admin = s.sign_up("boss_fox").await;
    s.make_admin(&admin).await;
    sqlx::query("UPDATE accounts SET totp_secret = 'x' WHERE username = 'boss_fox'")
        .execute(&s.app.db)
        .await
        .unwrap();
    assert_eq!(admin.delete("/admin/apps/paccrypt-ext").await.0, 200);
    assert!(closed(ws).await, "after its app is removed");
}
