//! Email, when an admin has set up SMTP. Failures never say which address was involved.

use crate::error::{Api, ApiError};
use crate::settings::Smtp;
use crate::state::App;
use lettre::message::{header::ContentType, Mailbox};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::time::Duration;

/// A bare address. Names, lists and line breaks are refused.
pub fn address(s: &str) -> Api<Mailbox> {
    let s = s.trim();
    let bad = || ApiError::invalid("That isn't an email address.");
    if s.len() > 254 {
        return Err(bad());
    }
    let a: lettre::Address = s.parse().map_err(|_| bad())?;
    Ok(Mailbox::new(None, a))
}

pub fn ready(s: &Smtp) -> bool {
    !s.host.is_empty() && !s.from.is_empty()
}

pub async fn send(app: &App, to: &str, subject: &str, text: &str) -> Api<()> {
    let s = app.set().smtp;
    if !ready(&s) {
        return Err(ApiError::unavailable("Email isn't set up on this server."));
    }
    let failed = |e: &dyn std::fmt::Display| {
        // SMTP errors can quote the recipient, so only the kind is logged.
        eprintln!(
            "error: mail: {}",
            e.to_string().split(':').next().unwrap_or("failed")
        );
        ApiError::unavailable("The email couldn't be sent.")
    };
    let mut from = address(&s.from)?;
    from.name = Some("PacCrypt".into());
    let msg = Message::builder()
        .from(from)
        .to(address(to)?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(text.to_string())
        .map_err(|e| failed(&e))?;
    type T = AsyncSmtpTransport<Tokio1Executor>;
    let mut b = match s.security.as_str() {
        "tls" => T::relay(&s.host).map_err(|e| failed(&e))?,
        "starttls" => T::starttls_relay(&s.host).map_err(|e| failed(&e))?,
        _ => T::builder_dangerous(&s.host),
    }
    .timeout(Some(Duration::from_secs(15)));
    if s.port != 0 {
        b = b.port(s.port);
    }
    if !s.username.is_empty() {
        let sealed = paccrypt_core::util::unb64url(&s.password_enc)?;
        let pw = app.open("smtp", &sealed)?;
        b = b.credentials(Credentials::new(
            s.username,
            String::from_utf8_lossy(&pw).into_owned(),
        ));
    }
    b.build().send(msg).await.map_err(|e| failed(&e))?;
    Ok(())
}

/// A security notice to the account's own address, if it has one. Never holds up the request.
pub fn notice(app: &App, account: &str, subject: &'static str, text: &'static str) {
    let (app, account) = (app.clone(), account.to_string());
    if !ready(&app.set().smtp) {
        return;
    }
    tokio::spawn(async move {
        let email: Option<Option<String>> = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
            .bind(&account)
            .fetch_optional(&app.db)
            .await
            .unwrap_or(None);
        if let Some(to) = email.flatten() {
            let body = format!("{text}\n\nPacCrypt: {}", app.cfg.origin);
            let _ = send(&app, &to, &format!("PacCrypt: {subject}"), &body).await;
        }
    });
}
