use crate::logger::log;
use reqwest::{Client, Url, header::AUTHORIZATION};
use serde_json::{Value, json};
use std::time::Duration;

const JMAP_USING: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"];
const JMAP_SESSION_PATHS: [&str; 2] = ["/.well-known/jmap", "/jmap/session"];

/// Carries the upstream status so the HTTP layer can answer Bitwarden with
/// 401/403 instead of a blanket 500 when the API key is the problem.
#[derive(Debug)]
pub struct StalwartError {
    pub status: Option<u16>,
    pub message: String,
}

impl StalwartError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            status: None,
            message: message.into(),
        }
    }

    fn http(status: u16, message: impl Into<String>) -> Self {
        Self {
            status: Some(status),
            message: message.into(),
        }
    }
}

#[derive(Default)]
pub struct AliasOptions {
    pub email_prefix: Option<String>,
    pub for_domain: Option<String>,
    pub url: Option<String>,
}

pub struct CreatedAlias {
    pub email: String,
    pub id: String,
}

struct Session {
    api_url: String,
    account_id: Option<String>,
}

async fn discover_jmap_session(
    client: &Client,
    base_url: &Url,
    auth_header: &str,
) -> Result<Session, StalwartError> {
    let origin = base_url.origin().ascii_serialization();

    for path in JMAP_SESSION_PATHS {
        let session_url = format!("{origin}{path}");

        log(
            "STALWART REQUEST",
            &format!("GET {session_url} (JMAP session discovery)"),
            None,
        );
        // Only network-level failures (refused, DNS, timeout) and 5xx are skipped
        // here — auth failures propagate immediately.
        let resp = match client
            .get(&session_url)
            .header(AUTHORIZATION, auth_header)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            Ok(r) if r.status().as_u16() < 500 => r,
            Ok(r) => {
                log(
                    "INFO",
                    &format!(
                        "JMAP session probe failed for {session_url}: HTTP {}",
                        r.status().as_u16()
                    ),
                    None,
                );
                continue;
            }
            Err(e) => {
                log(
                    "INFO",
                    &format!("JMAP session probe failed for {session_url}: {e}"),
                    None,
                );
                continue;
            }
        };

        let status = resp.status().as_u16();
        if status == 401 || status == 403 {
            return Err(StalwartError::http(
                status,
                format!(
                    "Stalwart rejected the API key (HTTP {status}). Check that the key pasted into Bitwarden is valid, has not expired, and is not restricted to other IP addresses."
                ),
            ));
        }

        let session: Option<Value> = if status == 200 {
            resp.json().await.ok()
        } else {
            None
        };
        let Some((session, advertised)) = session.and_then(|s| {
            let api_url = s
                .get("apiUrl")?
                .as_str()
                .filter(|u| !u.is_empty())?
                .to_owned();
            Some((s, api_url))
        }) else {
            log(
                "INFO",
                &format!(
                    "JMAP session not found at {session_url} (status {status}), trying next path…"
                ),
                None,
            );
            continue;
        };

        // Rewrite Stalwart's advertised apiUrl to use our configured origin so all
        // requests go through the same host/proxy as STALWART_URL. Stalwart may
        // advertise an internal hostname or a relative path.
        let advertised_path = match Url::parse(&advertised) {
            Ok(u) => u.path().to_owned(),
            Err(_) if advertised.starts_with('/') => advertised.clone(),
            Err(_) => format!("/{advertised}"),
        };
        let api_url = format!("{origin}{advertised_path}");

        // accountId is informational only: x:MaskedEmail/set derives the owning
        // account from the credentials, so a session advertising no
        // primaryAccounts is still usable.
        let primary = |key: &str| {
            session
                .get("primaryAccounts")
                .and_then(|p| p.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let account_id = primary("urn:stalwart:jmap")
            .or_else(|| primary("urn:ietf:params:jmap:core"))
            .or_else(|| primary("urn:ietf:params:jmap:mail"))
            .or_else(|| {
                session
                    .get("accounts")
                    .and_then(Value::as_object)
                    .and_then(|a| a.keys().next().cloned())
            });

        log(
            "STALWART RESPONSE",
            &format!(
                "GET {session_url} – apiUrl: {api_url}, accountId: {}",
                account_id.as_deref().unwrap_or("(not advertised)")
            ),
            None,
        );
        return Ok(Session {
            api_url,
            account_id,
        });
    }

    Err(StalwartError::new(format!(
        "JMAP session discovery failed for all candidate paths (tried: {}). Verify that STALWART_URL points to the correct host/port and that a JMAP-enabled HTTP listener is configured in Stalwart.",
        JMAP_SESSION_PATHS
            .iter()
            .map(|p| format!("{origin}{p}"))
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// Stalwart answers request-level failures with RFC 7807 problem+json. Naming the
/// two causes that actually happen in the field — a bad API key and a key
/// without the sysMaskedEmailCreate permission — beats a generic status error.
fn describe_jmap_failure(status: u16, problem: &Value, api_url: &str) -> StalwartError {
    let detail = match problem {
        Value::String(s) => s.clone(),
        _ => {
            let parts: Vec<&str> = ["title", "detail"]
                .iter()
                .filter_map(|k| problem.get(k).and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                problem.to_string()
            } else {
                parts.join(" – ")
            }
        }
    };

    match status {
        401 => StalwartError::http(
            401,
            format!(
                "Stalwart rejected the API key (HTTP 401): {detail}. Check the key pasted into Bitwarden's API key field."
            ),
        ),
        403 => StalwartError::http(
            403,
            format!(
                "Stalwart accepted the API key but denied the request (HTTP 403): {detail}. The key needs the sysMaskedEmailCreate permission."
            ),
        ),
        _ => StalwartError::new(format!(
            "JMAP request to {api_url} failed with HTTP {status}: {detail}"
        )),
    }
}

async fn jmap_request(
    client: &Client,
    api_url: &str,
    auth_header: &str,
    method_calls: Value,
) -> Result<Value, StalwartError> {
    let request_body = json!({ "using": JMAP_USING, "methodCalls": method_calls });
    log(
        "STALWART REQUEST",
        &format!("POST {api_url}"),
        Some(&request_body),
    );

    let resp = client
        .post(api_url)
        .header(AUTHORIZATION, auth_header)
        .json(&request_body)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| StalwartError::new(format!("JMAP request to {api_url} failed: {e}")))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| StalwartError::new(format!("JMAP request to {api_url} failed: {e}")))?;
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));

    log(
        "STALWART RESPONSE",
        &format!("POST {api_url} – Status: {}", status.as_u16()),
        Some(&body),
    );

    if !status.is_success() {
        return Err(describe_jmap_failure(status.as_u16(), &body, api_url));
    }
    Ok(body)
}

fn extract_method_result(
    jmap_response: &Value,
    method_name: &str,
    call_id: &str,
) -> Result<Value, StalwartError> {
    let responses = jmap_response
        .get("methodResponses")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let find = |name: &str| {
        responses.iter().find(|r| {
            r.get(0).and_then(Value::as_str) == Some(name)
                && r.get(2).and_then(Value::as_str) == Some(call_id)
        })
    };

    if let Some(m) = find(method_name) {
        return Ok(m.get(1).cloned().unwrap_or(Value::Null));
    }
    if let Some(e) = find("error") {
        let err = e.get(1).cloned().unwrap_or(Value::Null);
        let field = |k: &str| err.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        return Err(StalwartError::new(format!(
            "JMAP error for {method_name} ({call_id}): {} – {}",
            field("type"),
            field("description")
        )));
    }
    Err(StalwartError::new(format!(
        "No JMAP response found for method '{method_name}' with callId '{call_id}'. Full response: {jmap_response}"
    )))
}

/// `domain` is always a bare domain (e.g. `example.com`), never a full address.
/// The JMAP server generates the local part.
pub async fn add_alias_to_stalwart(
    client: &Client,
    stalwart_url: Option<&str>,
    domain: &str,
    token: &str,
    description: Option<&str>,
    opts: AliasOptions,
) -> Result<CreatedAlias, StalwartError> {
    let stalwart_url = stalwart_url
        .filter(|u| !u.is_empty())
        .ok_or_else(|| StalwartError::new("STALWART_URL is not configured."))?;
    let base_url = Url::parse(stalwart_url).map_err(|_| {
        StalwartError::new(format!(
            "STALWART_URL is not a valid URL: '{stalwart_url}'. Include the protocol, e.g. https://stalwart.example.com"
        ))
    })?;

    let auth_header = format!("Bearer {token}");
    let session = discover_jmap_session(client, &base_url, &auth_header).await?;

    // No accountId argument and no createdBy field: Stalwart derives both from
    // the credentials that authenticate the request.
    let mut fields = json!({ "enabled": true, "emailDomain": domain });
    for (key, value) in [
        ("description", description),
        ("emailPrefix", opts.email_prefix.as_deref()),
        ("forDomain", opts.for_domain.as_deref()),
        ("url", opts.url.as_deref()),
    ] {
        if let Some(v) = value {
            fields[key] = json!(v);
        }
    }

    let call = json!([["x:MaskedEmail/set", { "create": { "new1": fields } }, "c1"]]);
    let result = jmap_request(client, &session.api_url, &auth_header, call)
        .await
        .and_then(|raw| extract_method_result(&raw, "x:MaskedEmail/set", "c1"))
        .inspect_err(|e| {
            log(
                "ERROR",
                &format!("Failed to create masked email: {}", e.message),
                None,
            )
        })?;

    if let Some(problem) = result.get("notCreated").and_then(|n| n.get("new1")) {
        let reason = problem
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| problem.to_string());
        return Err(StalwartError::new(format!(
            "Stalwart rejected the masked email creation for domain '{domain}': {reason}"
        )));
    }

    let created = result.get("created").and_then(|c| c.get("new1"));
    let get = |k: &str| {
        created
            .and_then(|c| c.get(k))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let (Some(email), Some(id)) = (get("email"), get("id")) else {
        return Err(StalwartError::new(format!(
            "x:MaskedEmail/set did not return a complete created object (need email and id). Full response: {result}"
        )));
    };

    log(
        "INFO",
        &format!(
            "Masked email {email} created for account {}",
            session.account_id.as_deref().unwrap_or("(server-assigned)")
        ),
        None,
    );
    Ok(CreatedAlias {
        email: email.to_owned(),
        id: id.to_owned(),
    })
}
