// SPDX-License-Identifier: Apache-2.0

//! Verified `rustls` TLS connection policy for external PostgreSQL targets
//! (Supabase, Neon, AWS RDS, Google Cloud SQL, and on-prem clusters).
//!
//! Enforces TLS (`MakeRustlsConnect` + `webpki-roots`) by default for all remote hosts
//! and refuses `sslmode=disable` on non-loopback addresses fail-closed.

use crate::error::{GitError, GitResult};
use crate::promote::redact_target_uri;
use bw_cow::importer::tls::MakeRustlsConnect;
use url::Url;

/// Resolved TLS policy for a PostgreSQL connection URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgTlsPolicy {
    /// Strict TLS 1.2/1.3 using Mozilla web PKI roots (`sslmode=require|verify-ca|verify-full` or any remote host).
    RequireTls,
    /// Attempt TLS first, falling back to plaintext strictly on loopback hosts (`localhost`, `127.0.0.1`, `::1`).
    PreferTlsLoopback,
    /// Plaintext explicitly requested via `sslmode=disable` strictly on loopback hosts.
    DisableLoopbackOnly,
}

/// Evaluates the fail-closed [`PgTlsPolicy`] for a PostgreSQL connection URI.
///
/// # Errors
/// Returns [`GitError::InvalidConfig`] if `uri` is malformed or requests `sslmode=disable`
/// against a non-loopback host.
pub fn resolve_pg_tls_policy(uri: &str) -> GitResult<PgTlsPolicy> {
    let parsed = Url::parse(uri).map_err(|e| {
        GitError::InvalidConfig(format!(
            "invalid PostgreSQL URI '{}': {e}",
            redact_target_uri(uri)
        ))
    })?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql") {
        return Err(GitError::InvalidConfig(format!(
            "unsupported PostgreSQL URI scheme '{}' (expected postgres:// or postgresql://)",
            parsed.scheme()
        )));
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");

    let sslmode = parsed
        .query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
        .map(|(_, v)| v.to_ascii_lowercase());

    match sslmode.as_deref() {
        Some("disable") => {
            if !is_loopback {
                return Err(GitError::InvalidConfig(format!(
                    "refusing sslmode=disable for non-loopback PostgreSQL host '{}' (TLS is mandatory for remote vendors)",
                    redact_target_uri(uri)
                )));
            }
            Ok(PgTlsPolicy::DisableLoopbackOnly)
        }
        Some("require" | "verify-ca" | "verify-full") => Ok(PgTlsPolicy::RequireTls),
        Some("prefer" | "allow") | None => {
            if is_loopback {
                Ok(PgTlsPolicy::PreferTlsLoopback)
            } else {
                Ok(PgTlsPolicy::RequireTls)
            }
        }
        Some(other) => Err(GitError::InvalidConfig(format!(
            "unsupported PostgreSQL sslmode '{other}'"
        ))),
    }
}

/// Connects to PostgreSQL enforcing [`resolve_pg_tls_policy`] and spawning the connection driver.
///
/// # Errors
/// Returns [`GitError::InvalidConfig`] on unsafe TLS policy or [`GitError::Introspection`] on connect failure.
pub async fn connect_postgres(uri: &str, context: &str) -> GitResult<tokio_postgres::Client> {
    let policy = resolve_pg_tls_policy(uri)?;
    let redacted = redact_target_uri(uri);

    match policy {
        PgTlsPolicy::RequireTls => {
            let tls = MakeRustlsConnect::with_webpki_roots();
            let (client, connection) =
                tokio_postgres::connect(uri, tls)
                    .await
                    .map_err(|e| GitError::Introspection {
                        context: format!("{context} ({redacted}, tls=required)"),
                        detail: e.to_string(),
                    })?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::warn!(error = %e, "postgres TLS connection closed");
                }
            });
            Ok(client)
        }
        PgTlsPolicy::PreferTlsLoopback => {
            let tls = MakeRustlsConnect::with_webpki_roots();
            match tokio_postgres::connect(uri, tls).await {
                Ok((client, connection)) => {
                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            tracing::warn!(error = %e, "postgres loopback TLS connection closed");
                        }
                    });
                    Ok(client)
                }
                Err(_) => {
                    let (client, connection) = tokio_postgres::connect(uri, tokio_postgres::NoTls)
                        .await
                        .map_err(|e| GitError::Introspection {
                            context: format!("{context} ({redacted}, loopback)"),
                            detail: e.to_string(),
                        })?;
                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            tracing::warn!(error = %e, "postgres loopback connection closed");
                        }
                    });
                    Ok(client)
                }
            }
        }
        PgTlsPolicy::DisableLoopbackOnly => {
            let (client, connection) = tokio_postgres::connect(uri, tokio_postgres::NoTls)
                .await
                .map_err(|e| GitError::Introspection {
                    context: format!("{context} ({redacted}, loopback-plaintext)"),
                    detail: e.to_string(),
                })?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::warn!(error = %e, "postgres loopback connection closed");
                }
            });
            Ok(client)
        }
    }
}
