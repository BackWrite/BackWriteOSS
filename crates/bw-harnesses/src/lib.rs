// SPDX-License-Identifier: Apache-2.0

//! Backwrite Built-In Lightweight Test Harnesses (`bw-harnesses`):
//! 1. **Mailpit / Local SMTP Catcher** (`mailpit`): RFC 5321 listener + searchable SQLite inbox
//! 2. **Webhook Sink & Replay** (`webhook`): captures outbound webhooks & replays safely to loopback
//! 3. **SMS / OTP Catcher** (`sms`): Twilio/WhatsApp stub with automatic 4–8 digit OTP extraction
//! 4. **Lightweight S3 Stub** (`s3`): local filesystem bucket/object store with SHA-256 ETags
//! 5. **Synthetic PII Seeder** (`seeder`): deterministic RFC 2606 `@example.test` fixture generator
//! 6. **Local JWT / OIDC Stub** (`jwt`): HS256 issuer/verifier + JWKS + Postgres RLS SQL helper
//! 7. **HTTP Cassette / VCR Mocker** (`cassette`): deterministic offline API record & replay
//! 8. **Shadow Query Replayer** (`shadow`): read-only branch workload latency & parity checker

pub mod cassette;
pub mod error;
pub mod jwt;
pub mod mailpit;
pub mod s3;
pub mod seeder;
pub mod shadow;
pub mod sms;
pub mod webhook;

pub use cassette::{CassetteEntry, CassetteStore, RecordCassetteInput};
pub use error::{HarnessError, HarnessResult};
pub use jwt::{IssuedTestJwt, LocalJwtStub, TestJwtClaims};
pub use mailpit::{CapturedEmail, LocalSmtpServer, MailInbox};
pub use s3::{LocalS3Stub, S3ObjectMeta};
pub use seeder::{generate_synthetic_seed, SyntheticRow, SyntheticSeedBatch};
pub use shadow::{replay_sqlite_shadow_workload, ShadowQueryOutcome, ShadowReplayReport};
pub use sms::{extract_otp_code, CapturedSms, SmsCatcher};
pub use webhook::{CapturedWebhook, WebhookReplayResult, WebhookSink};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Summary status snapshot of all 8 built-in local test harnesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessStatus {
    /// Captured email count in Mailpit/SMTP inbox.
    pub mail_count: usize,
    /// Captured outbound webhooks count.
    pub webhook_count: usize,
    /// Captured SMS/OTP messages count.
    pub sms_count: usize,
    /// Recorded HTTP cassette interactions count.
    pub cassette_count: usize,
    /// Local S3 stub root directory.
    pub s3_root: String,
    /// Active local JWT stub issuer.
    pub jwt_issuer: String,
}

/// Unified manager coordinating all 8 lightweight air-gapped test harnesses rooted at `bw_home`.
#[derive(Debug, Clone)]
pub struct HarnessSuite {
    /// Mailpit / local SMTP inbox.
    pub mail: MailInbox,
    /// Outbound webhook sink & loopback replayer.
    pub webhooks: WebhookSink,
    /// SMS / WhatsApp OTP catcher.
    pub sms: SmsCatcher,
    /// Local filesystem S3 bucket/object stub.
    pub s3: LocalS3Stub,
    /// Local HS256 JWT / OIDC RLS stub.
    pub jwt: LocalJwtStub,
    /// Deterministic HTTP VCR cassette store.
    pub cassettes: CassetteStore,
    s3_root: PathBuf,
}

impl HarnessSuite {
    /// Opens or initializes all harnesses under `bw_home` (`state/harnesses.sqlite` + `harnesses/s3/`).
    ///
    /// # Errors
    /// Returns [`HarnessError`] on directory hardening or SQLite initialization failure.
    pub fn open(bw_home: &Path) -> HarnessResult<Self> {
        let state_dir = bw_home.join("state");
        std::fs::create_dir_all(&state_dir)?;
        let db_path = state_dir.join("harnesses.sqlite");
        let mail = MailInbox::open(db_path.clone())?;
        let webhooks = WebhookSink::open(db_path.clone())?;
        let sms = SmsCatcher::open(db_path.clone())?;
        let cassettes = CassetteStore::open(db_path.clone())?;
        let s3 = LocalS3Stub::open(bw_home)?;
        let jwt = LocalJwtStub::from_seed(bw_home.to_string_lossy().as_bytes());
        harden_perms(&state_dir, &db_path)?;
        Ok(Self {
            mail,
            webhooks,
            sms,
            s3,
            jwt,
            cassettes,
            s3_root: bw_home.join("harnesses").join("s3"),
        })
    }

    /// Returns a live summary count of items across all harnesses.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on query failure.
    pub fn status(&self) -> HarnessResult<HarnessStatus> {
        Ok(HarnessStatus {
            mail_count: self.mail.list(None, None, 200)?.len(),
            webhook_count: self.webhooks.list(None, 200)?.len(),
            sms_count: self.sms.list(None, None, 200)?.len(),
            cassette_count: self.cassettes.list(None)?.len(),
            s3_root: self.s3_root.display().to_string(),
            jwt_issuer: "https://backwrite-jwt.local".to_string(),
        })
    }
}

fn harden_perms(dir: &Path, db_path: &Path) -> HarnessResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        if db_path.exists() {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
            if sidecar.exists() {
                std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, db_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn all_eight_harnesses_work_end_to_end_offline() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let suite = HarnessSuite::open(tmp.path()).expect("open suite");

        // 1. Live local RFC 5321 SMTP catcher (Mailpit-compatible)
        let smtp = LocalSmtpServer::start(0, "feat/auth".into(), suite.mail.clone())
            .await
            .expect("start smtp");
        {
            let mut sock = TcpStream::connect(smtp.addr).await.expect("connect smtp");
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await.expect("banner");
            for cmd in [
                "EHLO localhost\r\n",
                "MAIL FROM:<noreply@backwrite.local>\r\n",
                "RCPT TO:<dev@example.test>\r\n",
                "DATA\r\n",
                "Subject: Verify Backwrite Login\r\n\r\nYour code is 482910.\r\n.\r\n",
                "QUIT\r\n",
            ] {
                sock.write_all(cmd.as_bytes()).await.expect("write");
                let _ = sock.read(&mut buf).await.expect("reply");
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        smtp.stop();
        let mails = suite
            .mail
            .list(Some("feat/auth"), Some("482910"), 10)
            .expect("list mail");
        assert_eq!(mails.len(), 1);
        assert_eq!(mails[0].subject, "Verify Backwrite Login");

        // 2. Webhook Sink & SSRF guard
        let mut hdrs = BTreeMap::new();
        hdrs.insert("Authorization".into(), "Bearer super-secret".into());
        hdrs.insert("X-Event".into(), "invoice.paid".into());
        let wh = suite
            .webhooks
            .capture(
                "feat/auth",
                "POST",
                "/stripe/webhook",
                &hdrs,
                r#"{"id":"evt_1"}"#,
            )
            .expect("capture wh");
        assert_eq!(
            wh.headers.get("Authorization").map(String::as_str),
            Some("<redacted>")
        );
        let ssrf = suite
            .webhooks
            .replay(&wh.id, "https://169.254.169.254/latest/meta-data")
            .await;
        assert!(matches!(ssrf, Err(HarnessError::InvalidInput(_))));

        // 3. SMS / OTP Catcher
        let sms = suite
            .sms
            .capture(
                "feat/auth",
                "sms",
                "+15550199",
                "Backwrite",
                "Your verification code is 739204. Expires in 5m.",
            )
            .expect("sms");
        assert_eq!(sms.extracted_otp.as_deref(), Some("739204"));

        // 4. Lightweight S3 Stub + path-traversal rejection
        let meta = suite
            .s3
            .put_object("exports", "reports/q4.csv", b"id,total\n1,4200\n")
            .expect("put s3");
        assert_eq!(meta.size_bytes, 16);
        assert_eq!(
            suite
                .s3
                .get_object("exports", "reports/q4.csv")
                .expect("get s3"),
            b"id,total\n1,4200\n"
        );
        assert!(suite.s3.put_object("exports", "../escape", b"bad").is_err());

        // 5. Synthetic PII Seeder
        let batch = generate_synthetic_seed("customers", 5, "seed-42").expect("seed");
        assert_eq!(batch.rows.len(), 5);
        assert!(batch
            .rows
            .iter()
            .all(|r| r.email.ends_with("@example.test")));
        assert!(batch
            .rows
            .iter()
            .all(|r| r.ssn_placeholder.starts_with("900-")));

        // 6. Local JWT / OIDC Stub
        let jwt = suite
            .jwt
            .issue("user_7", "authenticated", "org_1", "tenant_2", 600)
            .expect("issue jwt");
        let verified = suite.jwt.verify(&jwt.token).expect("verify jwt");
        assert_eq!(verified.sub, "user_7");
        assert_eq!(verified.tenant_id, "tenant_2");

        // 7. HTTP Cassette / VCR Mocker
        let empty_hdrs = BTreeMap::new();
        suite
            .cassettes
            .record(RecordCassetteInput {
                cassette: "stripe-v1",
                method: "POST",
                url: "https://api.stripe.com/v1/charges",
                request_body: r#"{"amount":1000}"#,
                response_status: 200,
                response_headers: &empty_hdrs,
                response_body: r#"{"id":"ch_123","paid":true}"#,
            })
            .expect("record cassette");
        let hit = suite
            .cassettes
            .replay_match(
                "stripe-v1",
                "POST",
                "https://api.stripe.com/v1/charges",
                r#"{"amount":1000}"#,
            )
            .expect("replay cassette");
        assert_eq!(hit.response_status, 200);
        assert!(hit.response_body.contains("ch_123"));

        // 8. Shadow Query Replayer (read-only + rejects writes)
        let db_path = tmp.path().join("shadow.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
            conn.execute_batch(
                "CREATE TABLE customers (id INTEGER, full_name TEXT, email TEXT, phone TEXT, ssn TEXT, tenant_id TEXT);",
            )
            .expect("create");
            conn.execute_batch(&batch.insert_sql).expect("seed insert");
        }
        let report = replay_sqlite_shadow_workload(
            &db_path,
            &[
                "SELECT id, full_name FROM customers".into(),
                "DELETE FROM customers WHERE id = 1".into(),
            ],
        )
        .expect("shadow replay");
        assert_eq!(report.total_queries, 2);
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.outcomes[0].row_count, 5);
    }
}
