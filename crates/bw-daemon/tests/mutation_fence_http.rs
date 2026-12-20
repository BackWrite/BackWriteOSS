// SPDX-License-Identifier: Apache-2.0
//! Local HTTP lease lifecycle; this does not qualify a multi-engine HA topology.
#[tokio::test]
async fn competing_local_daemons_take_over_only_after_expired_owner_stops() {
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let target = home_a.path().join("shared-target.sqlite");
    rusqlite::Connection::open(&target).unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let (base_a, task_a) = daemon(home_a.path()).await;
    let (base_b, task_b) = daemon(home_b.path()).await;
    let claim_a = json!({"target_db":target,"owner":"node-a","ttl_sec":1});
    let claim_b = json!({"target_db":target,"owner":"node-b","ttl_sec":1});
    let (response_a, response_b) = tokio::join!(
        post(
            &client,
            format!("{base_a}/claim"),
            "fixture-admin",
            claim_a.clone()
        ),
        post(
            &client,
            format!("{base_b}/claim"),
            "fixture-admin",
            claim_b.clone()
        )
    );
    let (winner, loser_base, retry, loser_task) = if response_a.status().as_u16() == 200 {
        body(response_b, 409).await;
        let winner = body(response_a, 200).await;
        task_a.abort();
        let _ = task_a.await;
        (winner, base_b, claim_b, task_b)
    } else {
        body(response_a, 409).await;
        let winner = body(response_b, 200).await;
        task_b.abort();
        let _ = task_b.await;
        (winner, base_a, claim_a, task_a)
    };
    body(
        post(
            &client,
            format!("{loser_base}/claim"),
            "fixture-admin",
            retry.clone(),
        )
        .await,
        409,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let stale = json!({"target_db":target,"fence":winner,"ttl_sec":30});
    body(
        post(
            &client,
            format!("{loser_base}/renew"),
            "fixture-admin",
            stale.clone(),
        )
        .await,
        409,
    )
    .await;
    let replacement = body(
        post(
            &client,
            format!("{loser_base}/claim"),
            "fixture-admin",
            retry,
        )
        .await,
        200,
    )
    .await;
    assert_eq!(replacement["epoch"], 2);
    assert_ne!(replacement["owner"], winner["owner"]);
    body(
        post(
            &client,
            format!("{loser_base}/release"),
            "fixture-admin",
            stale,
        )
        .await,
        409,
    )
    .await;
    loser_task.abort();
}
use bw_daemon::{build_router, DaemonState};
use serde_json::{json, Value};
use tokio::net::TcpListener;

async fn daemon(home: &std::path::Path) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "http://{}/v1/mutation-fences",
        listener.local_addr().unwrap()
    );
    let state = DaemonState::new(home, "local").with_auth_token("fixture-admin");
    let task =
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    (base, task)
}
async fn post(
    client: &reqwest::Client,
    url: String,
    token: &str,
    input: Value,
) -> reqwest::Response {
    client
        .post(url)
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(input.to_string())
        .send()
        .await
        .unwrap()
}
async fn body(response: reqwest::Response, expected: u16) -> Value {
    assert_eq!(response.status().as_u16(), expected);
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}
#[tokio::test]
async fn authenticated_leases_survive_daemon_restart_and_reject_stale_owners() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("target.sqlite");
    rusqlite::Connection::open(&target)
        .unwrap()
        .execute_batch("CREATE TABLE data(id INTEGER)")
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let (base, first) = daemon(home.path()).await;
    let request = json!({"target_db":target,"owner":"node-a","ttl_sec":60});
    body(
        post(&client, format!("{base}/claim"), "wrong", request.clone()).await,
        401,
    )
    .await;
    let claim = post(
        &client,
        format!("{base}/claim"),
        "fixture-admin",
        request.clone(),
    )
    .await;
    assert_eq!(claim.headers()["cache-control"], "no-store");
    let claim = body(claim, 200).await;
    assert_eq!(claim["epoch"], 1);
    let mut competing = request.clone();
    competing["owner"] = json!("node-b");
    body(
        post(
            &client,
            format!("{base}/claim"),
            "fixture-admin",
            competing.clone(),
        )
        .await,
        409,
    )
    .await;
    first.abort();
    let _ = first.await;
    let (base, restarted) = daemon(home.path()).await;
    let change = json!({"target_db":target,"fence":claim,"ttl_sec":120});
    body(
        post(&client, format!("{base}/renew"), "wrong", change.clone()).await,
        401,
    )
    .await;
    let mut forged = change.clone();
    forged["fence"]["owner"] = json!("node-b");
    body(
        post(&client, format!("{base}/renew"), "fixture-admin", forged).await,
        409,
    )
    .await;
    let renewed = post(
        &client,
        format!("{base}/renew"),
        "fixture-admin",
        change.clone(),
    )
    .await;
    assert_eq!(renewed.headers()["cache-control"], "no-store");
    let renewed = body(renewed, 200).await;
    assert_eq!(renewed["epoch"], claim["epoch"]);
    assert_eq!(renewed["owner"], "node-a");
    assert!(renewed["expires_at_ms"].as_i64().unwrap() > claim["expires_at_ms"].as_i64().unwrap());
    let release = json!({"target_db":target,"fence":renewed});
    body(
        post(&client, format!("{base}/release"), "wrong", release.clone()).await,
        401,
    )
    .await;
    assert_eq!(
        post(&client, format!("{base}/release"), "fixture-admin", release)
            .await
            .status()
            .as_u16(),
        204
    );
    let next = body(
        post(&client, format!("{base}/claim"), "fixture-admin", competing).await,
        200,
    )
    .await;
    assert_eq!(next["epoch"], 2);
    assert_eq!(next["owner"], "node-b");
    body(
        post(
            &client,
            format!("{base}/renew"),
            "fixture-admin",
            change.clone(),
        )
        .await,
        409,
    )
    .await;
    body(
        post(&client, format!("{base}/release"), "fixture-admin", change).await,
        409,
    )
    .await;
    restarted.abort();
}
