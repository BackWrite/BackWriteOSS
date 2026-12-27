// SPDX-License-Identifier: Apache-2.0

//! Amazon DynamoDB (AWS SigV4 HTTP/JSON + PartiQL) proxy adapter.
//!
//! Inspects `X-Amz-Target: DynamoDB_20120810.<Op>`, validates AWS SigV4 headers,
//! blocks `DeleteTable`/`UpdateTable` and read-only writes, gates or caps `Scan`,
//! enforces partition-key tenant isolation (`tenant_id`), guards PartiQL
//! `ExecuteStatement`, enforces RCU/WCU budget caps, and recursively redacts
//! DynamoDB AttributeValue (`{"S": "..."}`) PII/DLP on outbound responses.

use crate::auth::{validate_sql_tenant_isolation, GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Policy governing DynamoDB proxy requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamoDbProxyPolicy {
    /// If non-empty, only these table names may be accessed.
    #[serde(default)]
    pub allowed_tables: Vec<String>,
    /// Block full-table `Scan` operations unconditionally when `true`.
    #[serde(default = "default_true")]
    pub block_scan: bool,
    /// Maximum `Limit` permitted on `Query` or allowed `Scan`.
    #[serde(default = "default_max_items")]
    pub max_items_per_request: u64,
    /// Require a valid `Authorization: AWS4-HMAC-SHA256 ...` header.
    #[serde(default = "default_true")]
    pub require_sigv4: bool,
    /// Name of the tenant partition key attribute enforced when `session.tenant_id` is set.
    #[serde(default = "default_tenant_attr")]
    pub tenant_attribute: String,
    /// Maximum consumed RCU/WCU budget per request.
    #[serde(default = "default_max_rcu")]
    pub max_rcu_per_request: f64,
}

fn default_true() -> bool {
    true
}
fn default_max_items() -> u64 {
    250
}
fn default_tenant_attr() -> String {
    "tenant_id".into()
}
fn default_max_rcu() -> f64 {
    50.0
}

impl Default for DynamoDbProxyPolicy {
    fn default() -> Self {
        Self {
            allowed_tables: Vec::new(),
            block_scan: true,
            max_items_per_request: default_max_items(),
            require_sigv4: true,
            tenant_attribute: default_tenant_attr(),
            max_rcu_per_request: default_max_rcu(),
        }
    }
}

/// Validates a DynamoDB JSON request against SigV4, table ACL, operation guardrails,
/// Scan caps, PartiQL AST rules, and partition-key tenant isolation.
pub fn guard_dynamodb_request(
    amz_target: &str,
    auth_header: Option<&str>,
    body: &Value,
    session: &SessionContext,
    policy: &DynamoDbProxyPolicy,
) -> GatewayResult<()> {
    if policy.require_sigv4 {
        let auth = auth_header.unwrap_or("");
        if !auth.starts_with("AWS4-HMAC-SHA256 ")
            || !auth.contains("Credential=")
            || !auth.contains("Signature=")
        {
            return Err(GatewayError::AuthFailed(
                "DynamoDB request missing valid AWS4-HMAC-SHA256 SigV4 Authorization header".into(),
            ));
        }
    }

    let op = amz_target
        .trim()
        .rsplit('.')
        .next()
        .unwrap_or(amz_target.trim());

    // 1. Destructive table DDL is unconditionally denied for non-Admin
    if matches!(
        op,
        "DeleteTable" | "UpdateTable" | "CreateTable" | "DeleteBackup" | "RestoreTableFromBackup"
    ) && session.role != GatewayRole::Admin
    {
        return Err(GatewayError::PolicyDenied {
            layer: "dynamodb",
            reason: format!(
                "DynamoDB DDL operation '{op}' denied for role '{}'",
                session.role.as_str()
            ),
        });
    }

    // 2. Write operations denied for read-only roles
    if matches!(
        op,
        "PutItem" | "UpdateItem" | "DeleteItem" | "BatchWriteItem" | "TransactWriteItems"
    ) && matches!(
        session.role,
        GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder
    ) {
        return Err(GatewayError::PolicyDenied {
            layer: "dynamodb",
            reason: format!(
                "DynamoDB write '{op}' denied for read-only role '{}'",
                session.role.as_str()
            ),
        });
    }

    // 3. Scan blocking / item limit cap
    if op == "Scan" {
        if policy.block_scan {
            return Err(GatewayError::PolicyDenied {
                layer: "dynamodb",
                reason: "DynamoDB full-table Scan is blocked by policy (use Query with partition key)".into(),
            });
        }
        let limit = body.get("Limit").and_then(Value::as_u64).unwrap_or(u64::MAX);
        if limit > policy.max_items_per_request {
            return Err(GatewayError::PolicyDenied {
                layer: "dynamodb",
                reason: format!(
                    "DynamoDB Scan Limit={limit} exceeds max_items_per_request={}",
                    policy.max_items_per_request
                ),
            });
        }
    }
    if op == "Query" {
        if let Some(limit) = body.get("Limit").and_then(Value::as_u64) {
            if limit > policy.max_items_per_request {
                return Err(GatewayError::PolicyDenied {
                    layer: "dynamodb",
                    reason: format!(
                        "DynamoDB Query Limit={limit} exceeds max_items_per_request={}",
                        policy.max_items_per_request
                    ),
                });
            }
        }
    }

    // 4. Table allowlist enforcement
    if !policy.allowed_tables.is_empty() {
        if let Some(table) = body.get("TableName").and_then(Value::as_str) {
            if !policy
                .allowed_tables
                .iter()
                .any(|t| t.eq_ignore_ascii_case(table))
            {
                return Err(GatewayError::PolicyDenied {
                    layer: "dynamodb",
                    reason: format!("DynamoDB table '{table}' is not in allowed_tables"),
                });
            }
        }
    }

    // 5. Partition-key tenant isolation enforcement
    if let Some(verified_tenant) = &session.tenant_id {
        let attr = &policy.tenant_attribute;
        // Check `Key.<tenant_attr>.S` or `Item.<tenant_attr>.S`
        for container_key in ["Key", "Item"] {
            if let Some(actual) = body
                .get(container_key)
                .and_then(|c| c.get(attr))
                .and_then(|v| v.get("S"))
                .and_then(Value::as_str)
            {
                if actual != verified_tenant {
                    return Err(GatewayError::PolicyDenied {
                        layer: "dynamodb",
                        reason: format!(
                            "DynamoDB cross-tenant {container_key}.{attr}='{actual}' denied (verified='{verified_tenant}')"
                        ),
                    });
                }
            }
        }
        // Check `ExpressionAttributeValues[":<tenant_attr>"].S`
        let expr_key = format!(":{attr}");
        if let Some(actual) = body
            .get("ExpressionAttributeValues")
            .and_then(|m| m.get(&expr_key))
            .and_then(|v| v.get("S"))
            .and_then(Value::as_str)
        {
            if actual != verified_tenant {
                return Err(GatewayError::PolicyDenied {
                    layer: "dynamodb",
                    reason: format!(
                        "DynamoDB cross-tenant ExpressionAttributeValues[{expr_key}]='{actual}' denied (verified='{verified_tenant}')"
                    ),
                });
            }
        }
    }

    // 6. PartiQL `ExecuteStatement` & `BatchExecuteStatement` + `TransactWriteItems` guards
    if op == "ExecuteStatement" {
        if let Some(stmt) = body.get("Statement").and_then(Value::as_str) {
            guard_partiql_statement(stmt, session)?;
        }
    } else if op == "BatchExecuteStatement" {
        if let Some(stmts) = body.get("Statements").and_then(Value::as_array) {
            for entry in stmts {
                if let Some(stmt) = entry.get("Statement").and_then(Value::as_str) {
                    guard_partiql_statement(stmt, session)?;
                }
            }
        }
    } else if op == "TransactWriteItems" {
        if let Some(items) = body.get("TransactItems").and_then(Value::as_array) {
            for item in items {
                for action_key in ["Put", "Update", "Delete", "ConditionCheck"] {
                    if let Some(action) = item.get(action_key) {
                        if !policy.allowed_tables.is_empty() {
                            if let Some(tbl) = action.get("TableName").and_then(Value::as_str) {
                                if !policy
                                    .allowed_tables
                                    .iter()
                                    .any(|t| t.eq_ignore_ascii_case(tbl))
                                {
                                    return Err(GatewayError::PolicyDenied {
                                        layer: "dynamodb",
                                        reason: format!(
                                            "DynamoDB TransactWriteItems table '{tbl}' is not allowlisted"
                                        ),
                                    });
                                }
                            }
                        }
                        if let Some(verified_tenant) = &session.tenant_id {
                            for container_key in ["Key", "Item"] {
                                if let Some(actual) = action
                                    .get(container_key)
                                    .and_then(|c| c.get(&policy.tenant_attribute))
                                    .and_then(|v| v.get("S"))
                                    .and_then(Value::as_str)
                                {
                                    if actual != verified_tenant {
                                        return Err(GatewayError::PolicyDenied {
                                            layer: "dynamodb",
                                            reason: format!(
                                                "DynamoDB TransactWriteItems cross-tenant {action_key}.{container_key}='{actual}' denied"
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn guard_partiql_statement(stmt: &str, session: &SessionContext) -> GatewayResult<()> {
    let upper = stmt.trim().to_ascii_uppercase();
    if (upper.starts_with("INSERT") || upper.starts_with("UPDATE") || upper.starts_with("DELETE"))
        && matches!(
            session.role,
            GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder
        )
    {
        return Err(GatewayError::PolicyDenied {
            layer: "dynamodb",
            reason: "PartiQL write statement denied for read-only role".into(),
        });
    }
    if let Some(verified_tenant) = &session.tenant_id {
        validate_sql_tenant_isolation(stmt, verified_tenant)?;
    }
    Ok(())
}

/// Signed upstream headers produced when Backwrite mutates a DynamoDB request body
/// (e.g., injecting `Limit` or `ReturnConsumedCapacity`) and re-signs the upstream hop
/// with vaulted AWS credentials so AWS never rejects a broken client SigV4 signature.
#[derive(Debug, Clone)]
pub struct DynamoDbSignedHeaders {
    pub authorization: String,
    pub x_amz_date: String,
    pub x_amz_target: String,
    pub x_amz_security_token: Option<String>,
}

/// Computes a fresh `AWS4-HMAC-SHA256` signature for a (potentially rewritten) DynamoDB
/// request body using vaulted upstream credentials, wiping all derived signing keys on drop.
pub fn sign_dynamodb_upstream_sigv4(
    region: &str,
    host: &str,
    amz_target: &str,
    body_bytes: &[u8],
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> GatewayResult<DynamoDbSignedHeaders> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(body_bytes));
    let canonical_headers = format!(
        "content-type:application/x-amz-json-1.0\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n"
    );
    let signed_headers = "content-type;host;x-amz-date;x-amz-target";
    let canonical_req =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/dynamodb/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_req.as_bytes()))
    );

    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + secret_access_key.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_access_key.as_bytes());
    let k_date = Zeroizing::new(hmac_sha256_bytes(&k_secret, date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256_bytes(&*k_date, region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256_bytes(&*k_region, b"dynamodb")?);
    let k_signing = Zeroizing::new(hmac_sha256_bytes(&*k_service, b"aws4_request")?);
    let sig = hmac_sha256_bytes(&*k_signing, string_to_sign.as_bytes())?;

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        hex::encode(sig)
    );
    Ok(DynamoDbSignedHeaders {
        authorization,
        x_amz_date: amz_date,
        x_amz_target: amz_target.to_string(),
        x_amz_security_token: session_token.map(String::from),
    })
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> GatewayResult<[u8; 32]> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|e| GatewayError::Crypto(e.to_string()))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Enforces RCU/WCU consumed-capacity budget ceilings on DynamoDB responses.
pub fn check_dynamodb_consumed_capacity(
    response: &Value,
    policy: &DynamoDbProxyPolicy,
) -> GatewayResult<()> {
    if let Some(units) = response
        .pointer("/ConsumedCapacity/CapacityUnits")
        .and_then(Value::as_f64)
    {
        if units > policy.max_rcu_per_request {
            return Err(GatewayError::PolicyDenied {
                layer: "dynamodb",
                reason: format!(
                    "DynamoDB ConsumedCapacity={units:.1} exceeds budget max_rcu_per_request={:.1}",
                    policy.max_rcu_per_request
                ),
            });
        }
    }
    Ok(())
}

/// Recursively redacts PII/PAN/IBAN/secrets inside DynamoDB AttributeValue `{"S": "..."}` fields.
pub fn redact_dynamodb_json(value: &mut Value) -> usize {
    let mut hits = 0usize;
    match value {
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(Value::String(s)) = map.get_mut("S") {
                    let scan = redact_content_dlp(s);
                    if !scan.findings.is_empty() {
                        *s = scan.redacted;
                        hits += scan.findings.len();
                    }
                    return hits;
                }
            }
            for v in map.values_mut() {
                hits += redact_dynamodb_json(v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += redact_dynamodb_json(item);
            }
        }
        _ => {}
    }
    hits
}
