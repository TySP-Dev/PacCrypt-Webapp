use paccrypt_server::{admin, config::Config, connect, router, shares};
use std::net::SocketAddr;
use std::time::Duration;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args).await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

async fn run(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "secret") {
        println!(
            "{}",
            paccrypt_core::util::b64url(&paccrypt_core::util::random_bytes::<32>())
        );
        return Ok(());
    }
    let app = connect(Config::from_env()?).await?;
    if args.first().is_some_and(|a| a != "serve") {
        return admin::cli(&app, args).await;
    }
    let sweeper = app.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(300));
        loop {
            every.tick().await;
            if let Err(e) = shares::sweep(&sweeper).await {
                eprintln!("error: cleanup: {}", e.message);
            }
        }
    });
    let listen = app.cfg.listen.clone();
    let l = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("can't listen on {listen}: {e}"))?;
    println!("PacCrypt is listening on {listen} for {}", app.cfg.origin);
    let service = router(app).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(l, service)
        .with_graceful_shutdown(stop())
        .await
        .map_err(|e| e.to_string())
}

async fn stop() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
