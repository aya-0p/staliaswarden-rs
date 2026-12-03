mod logger;
mod stalwart;

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use dotenvy::dotenv;
use logger::log;
use regex::Regex;
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use stalwart::{AliasOptions, add_alias_to_stalwart};
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, sync::LazyLock};

const BODY_LIMIT: usize = 100 * 1024;

const MISSING_TOKEN_MESSAGE: &str = "Missing Stalwart API key. Bitwarden sent no Authorization header — \
paste your Stalwart API key into the extension under \
Generator → Username → Forwarded email alias → API key.";

#[derive(Clone)]
struct AppState {
    stalwart_url: Option<String>,
    http_client: Client,
}

fn build_client() -> Client {
    Client::builder()
        .redirect(Policy::limited(5))
        .build()
        .expect("failed to build HTTP client")
}

fn build_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/aliases", post(handle_create_alias))
        .route("/api/v1/aliases", post(handle_create_alias))
        .route("/api/aliases/api/v1/aliases", post(handle_create_alias))
        .with_state(state)
        .layer(middleware::from_fn(log_request_response))
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let log_dir = env::var("LOG_DIR")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "./logs".to_owned());
    let state = Arc::new(AppState {
        stalwart_url: env::var("STALWART_URL").ok().filter(|u| !u.is_empty()),
        http_client: build_client(),
    });

    logger::init(PathBuf::from(log_dir));

    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)))
        .await
        .expect("failed to bind port");
    log(
        "INFO",
        &format!("Alias service running on port {port}"),
        None,
    );
    if let Some(file) = logger::log_file() {
        log(
            "INFO",
            &format!("Logging to file: {}", file.display()),
            None,
        );
    }

    axum::serve(listener, build_app(state)).await.unwrap();
}

fn redact_headers(headers: &HeaderMap) -> Value {
    let map = headers
        .iter()
        .map(|(name, value)| {
            let shown = if name.as_str().eq_ignore_ascii_case("authorization") {
                "[REDACTED]".to_owned()
            } else {
                value.to_str().unwrap_or("").to_owned()
            };
            (name.to_string(), Value::String(shown))
        })
        .collect();
    Value::Object(map)
}

fn body_for_log(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

async fn log_request_response(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, BODY_LIMIT).await else {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large");
    };

    let target = format!("{} {}", parts.method, parts.uri.path());
    log(
        "REQUEST",
        &target,
        Some(&json!({
            "method": parts.method.as_str(),
            "path": parts.uri.path(),
            "query": parts.uri.query(),
            "headers": redact_headers(&parts.headers),
            "body": body_for_log(&bytes),
        })),
    );

    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;

    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
    log(
        "RESPONSE",
        &format!("{target} - Status: {}", parts.status.as_u16()),
        Some(&json!({
            "status": parts.status.as_u16(),
            "body": body_for_log(&bytes),
        })),
    );
    Response::from_parts(parts, Body::from(bytes))
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(json!({ "error": message }))).into_response()
}

/// Bitwarden sends the API key with no scheme, but a reverse proxy or a user
/// pasting `Bearer <key>` can turn it into a scheme-prefixed value, and an
/// empty API key field sends either nothing or a bare `Bearer`.
fn read_bearer_token(auth_header: &str) -> Option<String> {
    let trimmed = auth_header.trim();
    let without_scheme = match trimmed.split_once(char::is_whitespace) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
        _ if trimmed.eq_ignore_ascii_case("bearer") => "",
        _ => trimmed,
    };
    (!without_scheme.is_empty()).then(|| without_scheme.to_owned())
}

static DOMAIN_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})",
    )
    .unwrap()
});

fn extract_domain_from_description(description: &str) -> Option<String> {
    DOMAIN_PATTERN
        .find(description)
        .map(|m| m.as_str().to_owned())
}

async fn handle_create_alias(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid JSON body"),
        }
    };

    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(read_bearer_token)
    else {
        return json_error(StatusCode::UNAUTHORIZED, MISSING_TOKEN_MESSAGE);
    };

    let Some(domain) = payload
        .get("domain")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
    else {
        return json_error(StatusCode::BAD_REQUEST, "Domain is required");
    };

    // Pull the site domain out of Bitwarden's boilerplate description so the
    // MaskedEmail description and forDomain fields stay clean (just the domain).
    let site_domain = payload
        .get("description")
        .and_then(Value::as_str)
        .and_then(extract_domain_from_description);

    let prefix = site_domain.as_deref().map(|d| {
        d.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect::<String>()
    });

    let opts = AliasOptions {
        for_domain: site_domain.clone(),
        url: site_domain.as_ref().map(|d| format!("https://{d}")),
        email_prefix: prefix,
    };

    let created = match add_alias_to_stalwart(
        &state.http_client,
        state.stalwart_url.as_deref(),
        domain,
        &token,
        site_domain.as_deref(),
        opts,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            log(
                "ERROR",
                &format!("Failed to create alias: {}", err.message),
                None,
            );
            let status = match err.status {
                Some(401) => StatusCode::UNAUTHORIZED,
                Some(403) => StatusCode::FORBIDDEN,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return json_error(status, &err.message);
        }
    };

    let Some((local_part, domain_part)) = created.email.split_once('@') else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stalwart returned a malformed email address",
        );
    };

    (
        StatusCode::CREATED,
        axum::Json(json!({
            "data": {
                "id": created.id,
                "email": created.email,
                "local_part": local_part,
                "domain": domain_part,
                "description": site_domain,
                "enable": true,
            }
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn extracts_domain_from_bitwarden_descriptions() {
        let f = extract_domain_from_description;
        assert_eq!(
            f("Website: example.com. Generated by Bitwarden.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            f("Webbplats: dash.cloudflare.com. Genererad av Bitwarden.").as_deref(),
            Some("dash.cloudflare.com")
        );
        assert_eq!(
            f("Website: news.ycombinator.com. Generated by Bitwarden.").as_deref(),
            Some("news.ycombinator.com")
        );
        assert_eq!(f("github.com").as_deref(), Some("github.com"));
        assert_eq!(f("No domain here"), None);
        assert_eq!(f("Generated by Bitwarden."), None);
        assert_eq!(f("Genererad av Bitwarden."), None);
    }

    #[test]
    fn bearer_token_parsing() {
        assert_eq!(read_bearer_token("abc").as_deref(), Some("abc"));
        assert_eq!(read_bearer_token("Bearer abc").as_deref(), Some("abc"));
        assert_eq!(read_bearer_token("bearer   abc ").as_deref(), Some("abc"));
        assert_eq!(read_bearer_token("Bearer"), None);
        assert_eq!(read_bearer_token("Bearer   "), None);
        assert_eq!(read_bearer_token("   "), None);
    }

    /// A fake Stalwart: serves a JMAP session and records what the JMAP POST received.
    struct Mock {
        base: String,
        posts: Arc<Mutex<Vec<(String, Value)>>>,
    }

    async fn spawn_mock(jmap_status: u16, jmap_body: Value) -> Mock {
        let posts: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let recorded = posts.clone();
        let app = Router::new()
            .route(
                "/.well-known/jmap",
                axum::routing::get(|| async {
                    // Advertises an internal hostname; the service must rewrite it.
                    axum::Json(json!({ "apiUrl": "http://internal.invalid/jmap/" }))
                }),
            )
            .route(
                "/jmap/",
                post(move |headers: HeaderMap, axum::Json(body): axum::Json<Value>| {
                    let auth = headers["authorization"].to_str().unwrap().to_owned();
                    recorded.lock().unwrap().push((auth, body));
                    let resp = jmap_body.clone();
                    async move { (StatusCode::from_u16(jmap_status).unwrap(), axum::Json(resp)) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Mock { base, posts }
    }

    async fn spawn_app(stalwart_url: Option<String>) -> String {
        let state = Arc::new(AppState {
            stalwart_url,
            http_client: build_client(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, build_app(state)).await.unwrap() });
        base
    }

    fn created_response(email: &str) -> Value {
        json!({ "methodResponses": [["x:MaskedEmail/set", { "created": { "new1": { "id": "m1", "email": email } } }, "c1"]] })
    }

    async fn post_alias(app: &str, auth: Option<&str>, body: Value) -> (u16, Value) {
        let mut req = Client::new()
            .post(format!("{app}/api/v1/aliases"))
            .json(&body);
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let resp = req.send().await.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap())
    }

    #[tokio::test]
    async fn creates_masked_email_with_site_details() {
        let mock = spawn_mock(200, created_response("kind-fox-42@mail.example.org")).await;
        let app = spawn_app(Some(mock.base.clone())).await;

        let (status, body) = post_alias(
            &app,
            Some("secret-key"),
            json!({ "domain": "mail.example.org", "description": "Website: news.ycombinator.com. Generated by Bitwarden." }),
        )
        .await;

        assert_eq!(status, 201);
        assert_eq!(body["data"]["id"], "m1");
        assert_eq!(body["data"]["email"], "kind-fox-42@mail.example.org");
        assert_eq!(body["data"]["local_part"], "kind-fox-42");
        assert_eq!(body["data"]["domain"], "mail.example.org");
        assert_eq!(body["data"]["description"], "news.ycombinator.com");

        let posts = mock.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].0, "Bearer secret-key");
        let (_, create) = &posts[0].1["methodCalls"][0]
            .as_array()
            .map(|c| (c[0].clone(), c[1]["create"]["new1"].clone()))
            .unwrap();
        assert_eq!(create["enable"], true);
        assert_eq!(create["emailDomain"], "mail.example.org");
        assert_eq!(create["emailPrefix"], "ycombinator");
        assert_eq!(create["forDomain"], "news.ycombinator.com");
        assert_eq!(create["url"], "https://news.ycombinator.com");
        assert!(create.get("createdBy").is_none());
    }

    #[tokio::test]
    async fn missing_token_and_domain_are_rejected() {
        let app = spawn_app(Some("http://127.0.0.1:1".into())).await;

        let (status, body) = post_alias(&app, None, json!({ "domain": "example.com" })).await;
        assert_eq!(status, 401);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("Missing Stalwart API key")
        );

        let (status, _) =
            post_alias(&app, Some("Bearer"), json!({ "domain": "example.com" })).await;
        assert_eq!(status, 401);

        let (status, body) = post_alias(&app, Some("key"), json!({})).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"], "Domain is required");
    }

    #[tokio::test]
    async fn stalwart_auth_failures_keep_their_status() {
        for (code, needle) in [(401, "rejected the API key"), (403, "sysMaskedEmailCreate")] {
            let mock = spawn_mock(code, json!({ "title": "Denied", "detail": "nope" })).await;
            let app = spawn_app(Some(mock.base.clone())).await;
            let (status, body) =
                post_alias(&app, Some("key"), json!({ "domain": "example.com" })).await;
            assert_eq!(status, code);
            assert!(body["error"].as_str().unwrap().contains(needle));
        }
    }

    #[tokio::test]
    async fn not_created_and_missing_config_are_server_errors() {
        let mock = spawn_mock(
            200,
            json!({ "methodResponses": [["x:MaskedEmail/set", { "notCreated": { "new1": { "type": "invalidProperties", "description": "bad domain" } } }, "c1"]] }),
        )
        .await;
        let app = spawn_app(Some(mock.base.clone())).await;
        let (status, body) =
            post_alias(&app, Some("key"), json!({ "domain": "example.com" })).await;
        assert_eq!(status, 500);
        assert!(body["error"].as_str().unwrap().contains("bad domain"));

        let app = spawn_app(None).await;
        let (status, body) =
            post_alias(&app, Some("key"), json!({ "domain": "example.com" })).await;
        assert_eq!(status, 500);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("STALWART_URL is not configured")
        );
    }
}
