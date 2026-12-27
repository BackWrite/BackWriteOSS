// SPDX-License-Identifier: Apache-2.0
//! Phase 5.5 Cloud Branching Provider Integration Tests (Neon, Supabase, AWS RDS/Aurora, GCP Cloud SQL).

use bw_cow::providers::{
    AwsRdsAuroraBranchProvider, CloudBranchProvider, CloudBranchRequest, CloudProviderKind,
    GcpCloudSqlBranchProvider, NeonBranchProvider, SupabaseBranchProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_http_stub(response_body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn neon_supabase_rds_and_cloudsql_branch_lifecycle_works_end_to_end() {
    let req = CloudBranchRequest {
        branch_name: "agent-fix-42".into(),
        parent_branch_id: Some("br-main".into()),
        region: Some("us-east-1".into()),
    };

    // 1. Neon
    let neon_url = spawn_http_stub(
        r#"{"branch":{"id":"br-neon-99"},"endpoints":[{"host":"ep-cool.us-east-1.aws.neon.tech"}]}"#,
    )
    .await;
    let neon = NeonBranchProvider::new("proj-1", "neon_api_key", Some(neon_url)).unwrap();
    let h = neon.create_branch(&req).await.expect("neon create");
    assert_eq!(h.provider, CloudProviderKind::Neon);
    assert_eq!(h.branch_id, "br-neon-99");
    // Deleting a protected production branch MUST be rejected
    assert!(neon.delete_branch("br-main").await.is_err());
    // Promoting to protected branch WITHOUT an apr-* HITL approval ID MUST be rejected
    assert!(neon
        .promote_migration("br-main", "mig-001", "simwa@backwrite.dev", "", "ALTER TABLE t ADD COLUMN c INT")
        .await
        .is_err());
    let receipt = neon
        .promote_migration(
            "br-main",
            "mig-001",
            "simwa@backwrite.dev",
            "apr-hitl-9001",
            "ALTER TABLE t ADD COLUMN c INT",
        )
        .await
        .expect("promote with HITL approval");
    assert_eq!(receipt.status, "queued_for_promotion");
    assert_eq!(receipt.hitl_approval_id, "apr-hitl-9001");
    neon.delete_branch("br-neon-99").await.expect("neon delete");

    // 2. Supabase
    let supa_url = spawn_http_stub(r#"{"id":"sb-br-7","db_host":"db.sb.internal","status":"ACTIVE_HEALTHY"}"#).await;
    let supa = SupabaseBranchProvider::new("ref-abc", "sbp_token", Some(supa_url)).unwrap();
    let sh = supa.create_branch(&req).await.expect("supabase create");
    assert_eq!(sh.branch_id, "sb-br-7");
    supa.delete_branch("sb-br-7").await.expect("supabase delete");

    // 3. AWS RDS / Aurora Fast Clone
    let rds_url = spawn_http_stub(r#"<RestoreDBClusterToPointInTimeResponse/>"#).await;
    let rds = AwsRdsAuroraBranchProvider::new("prod-aurora", "us-east-1", Some(rds_url)).unwrap();
    let rh = rds.create_branch(&req).await.expect("rds create");
    assert_eq!(rh.provider, CloudProviderKind::AwsRdsAurora);
    rds.delete_branch(&rh.branch_id).await.expect("rds delete");

    // 4. Google Cloud SQL Clone
    let gcp_url = spawn_http_stub(r#"{"status":"PENDING"}"#).await;
    let gcp = GcpCloudSqlBranchProvider::new("my-proj", "prod-pg", "ya29.tok", Some(gcp_url)).unwrap();
    let gh = gcp.create_branch(&req).await.expect("gcp create");
    assert_eq!(gh.provider, CloudProviderKind::GcpCloudSql);
    gcp.delete_branch(&gh.branch_id).await.expect("gcp delete");
}
