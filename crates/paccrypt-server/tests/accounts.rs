mod common;
use common::*;
use paccrypt_core::account::keyring::Keyring;
use paccrypt_core::account::profile::Profile;
use paccrypt_core::account::Binding;
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::totp;
use reqwest::Method;
use serde_json::json;

#[tokio::test]
async fn sign_up_sign_in_and_vault_revisions() {
    let s = server().await;
    let mut u = s.sign_up("pixelfox").await;
    let (_, me) = u.get("/account").await;
    assert_eq!(me["account"]["username"], "pixelfox");

    // A second device signs in, gets the keyring, and opens it with the master password.
    let laptop = jar();
    let (st, v) = u.login_with(&laptop, &u.auth(), None).await;
    assert_eq!(st, 200, "{v}");
    let b = Binding::new(
        &format!("pc:{}", u.id),
        v["account"]["createdOn"].as_str().unwrap(),
    );
    Keyring::parse(v["keyring"].as_str().unwrap())
        .unwrap()
        .unlock_passphrase(&b, PASS)
        .unwrap();

    let data = u.seal("first");
    let (st, v) = u.put("/vault/notes", json!({ "baseRev": 0, "data": data })).await;
    assert_eq!((st.as_u16(), v["rev"].as_i64()), (200, Some(1)));
    // Another device that hasn't seen revision 1 can't overwrite it.
    let data = u.seal("second");
    assert_eq!(
        u.put("/vault/notes", json!({ "baseRev": 0, "data": data }))
            .await
            .0,
        409
    );
    assert_eq!(
        u.put("/vault/notes", json!({ "baseRev": 7, "data": data }))
            .await
            .0,
        409
    );
    assert_eq!(
        u.put("/vault/notes", json!({ "baseRev": 1, "data": data }))
            .await
            .0,
        200
    );
    assert_eq!(u.get("/vault/notes").await.1["data"], json!(data));

    // Nothing but a sealed envelope for that section is stored.
    for bad in [
        json!({ "name": "plain" }).to_string(),
        data.replace("notes", "vault"),
        data.replacen('{', "{\"extra\":\"plain text\",", 1),
    ] {
        assert_eq!(
            u.put("/vault/notes", json!({ "baseRev": 2, "data": bad }))
                .await
                .0,
            400,
            "{bad}"
        );
    }
    assert_eq!(
        u.put("/vault/passwords", json!({ "baseRev": 0, "data": data }))
            .await
            .0,
        404
    );
}

#[tokio::test]
async fn sign_in_gives_nothing_away() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let pre = |n: &'static str| {
        let url = format!("{}/api/v1/auth/prelogin", s.url);
        async move {
            call(&jar(), Method::POST, url, Some(json!({ "username": n })))
                .await
                .1
        }
    };
    let (real, fake, again) = (pre("pixelfox").await, pre("nobody").await, pre("nobody").await);
    assert_eq!(fake, again, "a made-up salt stays the same");
    assert_eq!(real["kdf"]["m"], fake["kdf"]["m"]);
    assert_eq!(
        real["kdf"]["salt"].as_str().unwrap().len(),
        fake["kdf"]["salt"].as_str().unwrap().len()
    );
    let wrong = paccrypt_core::util::b64url(&[1; 32]);
    let (st, a) = u.login_with(&jar(), &wrong, None).await;
    assert_eq!(st, 401);
    let nobody = User {
        name: "nobody".into(),
        ..s.sign_up("ghostbyte").await
    };
    let (_, b) = nobody.login_with(&jar(), &wrong, None).await;
    assert_eq!(a, b, "a wrong password and an unknown name look the same");
    // Guessing is cut off.
    let mut last = 0;
    for _ in 0..12 {
        last = u.login_with(&jar(), &wrong, None).await.0.as_u16();
    }
    assert_eq!(last, 429);
}

#[tokio::test]
async fn weak_or_odd_sign_ups_are_refused() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let day = chrono::Utc::now().date_naive().to_string();
    let try_it = |name: &str, params: Argon2Params, day: &str| {
        let id = paccrypt_core::util::hex(&paccrypt_core::util::random_bytes::<16>());
        let b = Binding::new(&format!("pc:{id}"), day);
        let (kr, un, code) = Keyring::create(&b, PASS, params, 1).unwrap();
        let mut body = proofs(&Profile::new(b, kr, un, "d"), &code);
        body["id"] = json!(id);
        body["username"] = json!(name);
        body["createdOn"] = json!(day);
        let url = format!("{}/api/v1/auth/signup", s.url);
        async move { call(&jar(), Method::POST, url, Some(body)).await.0.as_u16() }
    };
    assert_eq!(
        try_it("newfox", Argon2Params::TEST, &day).await,
        400,
        "cheap key settings"
    );
    assert_eq!(
        try_it("pixelfox", Argon2Params::PROFILE, &day).await,
        409,
        "taken"
    );
    assert_eq!(
        try_it("admin", Argon2Params::PROFILE, &day).await,
        400,
        "reserved"
    );
    assert_eq!(
        try_it("Pixel Fox", Argon2Params::PROFILE, &day).await,
        400,
        "bad characters"
    );
    assert_eq!(
        try_it("newfox", Argon2Params::PROFILE, "2020-01-01").await,
        400,
        "old date"
    );
    drop(u);
}

#[tokio::test]
async fn a_password_change_is_all_or_nothing() {
    let s = server().await;
    let mut u = s.sign_up("pixelfox").await;
    let phone = jar();
    assert_eq!(u.login_with(&phone, &u.auth(), None).await.0, 200);
    let old_auth = u.auth();
    let old_keyring = u.get("/vault/keyring").await.1["data"].clone();

    let code = u
        .profile
        .set_passphrase("a brand new long passphrase 77", Argon2Params::PROFILE, 9)
        .unwrap();
    let mut body = proofs(&u.profile, &code);
    body["proof"] = json!(paccrypt_core::util::b64url(&[3; 32]));
    assert_eq!(
        u.post("/account/rekey", body.clone()).await.0,
        403,
        "needs the current password"
    );

    // The database fails after the first write: nothing may have changed.
    sqlx::query("ALTER TABLE slots ADD CONSTRAINT fail CHECK (slot <> 'keyring') NOT VALID")
        .execute(&s.app.db)
        .await
        .unwrap();
    body["proof"] = json!(old_auth);
    assert_eq!(u.post("/account/rekey", body.clone()).await.0, 500);
    sqlx::query("ALTER TABLE slots DROP CONSTRAINT fail")
        .execute(&s.app.db)
        .await
        .unwrap();
    assert_eq!(u.get("/vault/keyring").await.1["data"], old_keyring);
    assert_eq!(
        u.login_with(&jar(), &old_auth, None).await.0,
        200,
        "the old password still works"
    );

    // Swapping the keyring any other way is refused, or the password and the keys would part.
    let put = json!({ "baseRev": 1, "data": u.profile.keyring.to_json() });
    assert_eq!(u.put("/vault/keyring", put).await.0, 409);

    assert_eq!(u.post("/account/rekey", body.clone()).await.0, 200);
    assert_eq!(u.login_with(&jar(), &old_auth, None).await.0, 401);
    assert_eq!(u.login(None).await.0, 200);
    let (st, _) = call(&phone, Method::GET, format!("{}/api/v1/account", s.url), None).await;
    assert_eq!(st, 401, "other sessions end");
    assert_eq!(u.get("/account").await.0, 200, "this one stays");
    // Replaying it, or a keyring from a device that missed the change, is refused.
    body["proof"] = json!(u.auth());
    assert_eq!(u.post("/account/rekey", body).await.0, 409);
}

#[tokio::test]
async fn recovery_works_once_with_the_code() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let http = jar();
    let start = |rec: String| {
        let (http, url) = (http.clone(), format!("{}/api/v1/auth/recover", s.url));
        async move {
            call(
                &http,
                Method::POST,
                url,
                Some(json!({ "username": "pixelfox", "recoveryAuth": rec })),
            )
            .await
        }
    };
    assert_eq!(start(paccrypt_core::util::b64url(&[1; 32])).await.0, 401);
    let good = proofs(&u.profile, &u.recovery)["recoveryAuth"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, v) = start(good.clone()).await;
    assert_eq!(st, 200, "{v}");
    let b = Binding::new(&format!("pc:{}", u.id), v["createdOn"].as_str().unwrap());
    let kr = Keyring::parse(v["keyring"].as_str().unwrap()).unwrap();
    let keys = kr.unlock_recovery(&b, &u.recovery).unwrap();
    let mut p = Profile::new(b, kr, keys, "d2");
    let code = p
        .set_passphrase("another good long passphrase 88", Argon2Params::PROFILE, 9)
        .unwrap();
    let mut body = proofs(&p, &code);
    body["ticket"] = v["ticket"].clone();
    body["device"] = json!("New");
    let url = format!("{}/api/v1/auth/recover/finish", s.url);
    let mut forged = body.clone();
    forged["ticket"] = json!(format!("{}x", v["ticket"].as_str().unwrap()));
    assert_eq!(call(&http, Method::POST, url.clone(), Some(forged)).await.0, 401);
    assert_eq!(
        call(&http, Method::POST, url.clone(), Some(body.clone())).await.0,
        200
    );
    assert_eq!(
        call(&http, Method::POST, url, Some(body)).await.0,
        401,
        "a ticket works once"
    );
    assert_eq!(start(good).await.0, 401, "and so does the code");
    assert_eq!(u.login(None).await.0, 401, "the old password is gone");
    assert_eq!(u.get("/account").await.0, 401, "and every old session");
}

#[tokio::test]
async fn two_factor_codes_and_backup_codes_work_once() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let (_, v) = u.post("/account/2fa", json!({})).await;
    let key = totp::decode_secret(v["secret"].as_str().unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp() as u64;
    let code = |t: u64| totp::code_from_key(totp::HashAlg::Sha1, &key, 6, 30, t);
    let (st, v) = u.post("/account/2fa/confirm", json!({ "code": code(now) })).await;
    assert_eq!(st, 200, "{v}");
    let backup = v["backupCodes"][0].as_str().unwrap().to_string();
    assert_eq!(u.login(None).await.1["error"]["code"], "needs_code");
    assert_eq!(
        u.login(Some(&code(now))).await.1["error"]["code"],
        "bad_code",
        "already used"
    );
    assert_eq!(u.login(Some(&code(now + 30))).await.0, 200);
    assert_eq!(u.login(Some(&backup.to_lowercase())).await.0, 200);
    assert_eq!(u.login(Some(&backup)).await.1["error"]["code"], "bad_code");
    // The database holds the secret encrypted, and codes hashed.
    let raw: Vec<u8> = sqlx::query_scalar("SELECT totp_secret FROM accounts")
        .fetch_one(&s.app.db)
        .await
        .unwrap();
    assert!(!raw.windows(key.len()).any(|w| w == &key[..]));
}

#[tokio::test]
async fn other_sites_cannot_use_the_cookie() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let url = format!("{}/api/v1/auth/logout", s.url);
    let st = u.http.post(&url).send().await.unwrap().status();
    assert_eq!(st, 403, "no PacCrypt header");
    let r = u
        .http
        .post(&url)
        .header("x-paccrypt", "1")
        .header("origin", "https://evil.example");
    let r = r.send().await.unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.headers().get("access-control-allow-origin").is_none());
    assert_eq!(u.get("/account").await.0, 200);
    assert_eq!(u.post("/auth/logout", json!({})).await.0, 200);
    assert_eq!(u.get("/account").await.0, 401);
}

#[tokio::test]
async fn official_apps_get_rotating_tokens() {
    let s = server().await;
    let u = s.sign_up("pixelfox").await;
    let login = |client: &'static str| {
        let b = json!({ "username": "pixelfox", "authKey": u.auth(), "clientId": client });
        let url = format!("{}/api/v1/auth/login", s.url);
        async move { call(&jar(), Method::POST, url, Some(b)).await }
    };
    assert_eq!(login("extension").await.0, 403, "not registered");
    sqlx::query(
        "INSERT INTO official_apps VALUES ('extension', 'Extension', 'client', '{chrome-extension://abc}')",
    )
    .execute(&s.app.db)
    .await
    .unwrap();
    let (_, v) = login("extension").await;
    let (access, refresh) = (
        v["tokens"]["accessToken"].clone(),
        v["tokens"]["refreshToken"].clone(),
    );
    let vault = |t: serde_json::Value| {
        let r = jar()
            .get(format!("{}/api/v1/vault", s.url))
            .bearer_auth(t.as_str().unwrap());
        async move { r.header("origin", "chrome-extension://abc").send().await.unwrap() }
    };
    let r = vault(access.clone()).await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "chrome-extension://abc"
    );
    let swap = |t: serde_json::Value| {
        let url = format!("{}/api/v1/auth/refresh", s.url);
        async move { call(&jar(), Method::POST, url, Some(json!({ "refreshToken": t }))).await }
    };
    let (_, next) = swap(refresh.clone()).await;
    assert_eq!(vault(access).await.status(), 401, "the old access token ends");
    assert_eq!(vault(next["accessToken"].clone()).await.status(), 200);
    assert_eq!(
        swap(refresh).await.0,
        401,
        "a refresh token used twice was copied"
    );
    assert_eq!(
        vault(next["accessToken"].clone()).await.status(),
        401,
        "so the session ends"
    );
}
