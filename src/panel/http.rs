//! The panel's port: browsers, nodes and join commands, all over TLS 1.3.
use super::api::{self, Caller, Refusal, Reply};
use super::app::{App, lock};
use super::auth;
use super::hub;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use titan_core::{ctl, mgmt, pki};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;

type Body = UnsyncBoxBody<Bytes, Infallible>;
const COOKIE: &str = "titan_session";
const LARGEST: usize = 256 << 10;

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).boxed_unsync()
}

// ---------------------------------------------------------------- certificates

fn own_files() -> (std::path::PathBuf, std::path::PathBuf) {
    let d = ctl::config_dir().join("panel");
    (d.join("cert.pem"), d.join("key.pem"))
}
/// A certificate for the panel's address, for browsers that are told to trust it.
pub fn make_certificate(address: &str) -> Result<(), String> {
    let e = |e: rcgen::Error| format!("certificate generation failed: {e}");
    let key = rcgen::KeyPair::generate().map_err(e)?;
    let mut p = rcgen::CertificateParams::new(vec![address.to_string()]).map_err(e)?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, "TITAN TUNNEL panel");
    p.distinguished_name.push(rcgen::DnType::OrganizationName, "INM LABS");
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.self_signed(&key).map_err(e)?;
    let (c, k) = own_files();
    super::app::write_private(&k, key.serialize_pem().as_bytes())?;
    super::app::write_private(&c, cert.pem().as_bytes())
}

pub fn web_tls(c: &super::app::Config) -> Result<(rustls::ServerConfig, String), String> {
    let (own_c, own_k) = own_files();
    let (cf, kf) = (c.cert.clone().unwrap_or(own_c), c.key.clone().unwrap_or(own_k));
    let bad = |p: &std::path::Path, e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&cf).and_then(Iterator::collect).map_err(|e| bad(&cf, &e))?;
    if chain.is_empty() {
        return Err(format!("{} contains no certificate", cf.display()));
    }
    let key = PrivateKeyDer::from_pem_file(&kf).map_err(|e| bad(&kf, &e))?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| bad(&kf, &e))?;
    let public = signer.public_key().ok_or("this type of key is not supported")?;
    let pin = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(pki::fingerprint(&public))
    };
    let mut t = rustls::ServerConfig::builder_with_provider(pki::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("certificate and key do not fit together: {e}"))?;
    t.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((t, pin))
}
pub fn node_tls(c: &super::app::Config) -> Result<rustls::ServerConfig, String> {
    // Checked here so that a damaged file is reported at the start.
    let _ = PrivatePkcs8KeyDer::from(pki::decode(&c.identity.key.0)?);
    // Nodes are told apart after the handshake, by the identity it has proved.
    pki::server_tls(&c.identity, mgmt::ALPN, std::sync::Arc::new(|_| true))
}

// ---------------------------------------------------------------- connections

pub async fn serve(app: Arc<App>, l: TcpListener) {
    let slots = Arc::new(Semaphore::new(512));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else { return };
        let Ok((s, addr)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = s.set_nodelay(true);
            let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), s);
            let Ok(Ok(start)) = tokio::time::timeout(Duration::from_secs(10), hello).await else { return };
            let node = start.client_hello().alpn().is_some_and(|mut a| a.any(|p| p == mgmt::ALPN));
            if node {
                if let Some(secs) = lock(&app.gate).wait(addr.ip()) {
                    eprintln!(
                        "Node connection from {} dropped: too many failed attempts, {secs} seconds to wait",
                        addr.ip()
                    );
                    return;
                }
                titan_core::reverse::tune_link(&start.io);
                let Ok(Ok(s)) =
                    tokio::time::timeout(Duration::from_secs(10), start.into_stream(app.node_tls.clone())).await
                else {
                    return;
                };
                return hub::serve(app, s, addr).await;
            }
            let tls = app.web_tls();
            let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(10), start.into_stream(tls)).await else { return };
            let service = hyper::service::service_fn(move |r| {
                let app = app.clone();
                async move { Ok::<_, Infallible>(answer(&app, r, addr).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .max_buf_size(64 << 10)
                .serve_connection(TokioIo::new(s), service)
                .await;
        });
    }
}

fn plain(code: StatusCode, text: &'static str) -> Response<Body> {
    let mut r = Response::new(full(text));
    *r.status_mut() = code;
    r
}
fn typed(kind: &'static str, b: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(full(b));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    r
}
fn json_reply(code: u16, v: &Value) -> Response<Body> {
    let mut r = typed("application/json", v.to_string());
    *r.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

async fn answer(app: &Arc<App>, r: Request<Incoming>, addr: SocketAddr) -> Response<Body> {
    let mut out = pages(app, r, addr.ip().to_canonical()).await;
    let h = out.headers_mut();
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; \
             manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    out
}

async fn pages(app: &Arc<App>, r: Request<Incoming>, ip: IpAddr) -> Response<Body> {
    let uri = r.uri().clone();
    let path = uri.path();
    let not_found = || plain(StatusCode::NOT_FOUND, "");
    if let Some(rest) = path.strip_prefix("/join/") {
        return join(app, rest, ip).await;
    }
    let secret = app.config().path;
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    if !auth::same(first, &secret) {
        return not_found();
    }
    let rest = &path[1 + first.len()..];
    if rest.is_empty() {
        let mut m = plain(StatusCode::PERMANENT_REDIRECT, "");
        if let Ok(v) = HeaderValue::from_str(&format!("/{secret}/")) {
            m.headers_mut().insert(header::LOCATION, v);
        }
        return m;
    }
    if let Some(a) = rest.strip_prefix("/api/") {
        return call(app, r, a, uri.query().unwrap_or(""), ip).await;
    }
    let mut page = match rest {
        "/" => typed("text/html; charset=utf-8", &include_bytes!("web/index.html")[..]),
        "/app.js" => typed("text/javascript; charset=utf-8", &include_bytes!("web/app.js")[..]),
        "/methods.js" => typed("text/javascript; charset=utf-8", &include_bytes!("web/methods.js")[..]),
        "/server.js" => typed("text/javascript; charset=utf-8", &include_bytes!("web/server.js")[..]),
        "/app.css" => typed("text/css; charset=utf-8", &include_bytes!("web/app.css")[..]),
        "/icon.svg" => typed("image/svg+xml", &include_bytes!("web/icon.svg")[..]),
        "/sans.woff2" => typed("font/woff2", &include_bytes!("web/sans.woff2")[..]),
        "/mono.woff2" => typed("font/woff2", &include_bytes!("web/mono.woff2")[..]),
        _ => return not_found(),
    };
    if rest.ends_with("woff2") || rest.ends_with("webp") {
        page.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=604800"));
    }
    page
}

async fn join(app: &Arc<App>, rest: &str, ip: IpAddr) -> Response<Body> {
    if lock(&app.gate).wait(ip).is_some() {
        return plain(StatusCode::TOO_MANY_REQUESTS, "");
    }
    let (id, file) = rest.split_once('/').unwrap_or((rest, ""));
    let found = match file {
        "" => api::join_script(app, id).map(|s| typed("text/x-shellscript", s)),
        "amd64.tar.gz" | "arm64.tar.gz" if api::join_open(app, id) => {
            let f = api::package(&file[..5]);
            tokio::task::spawn_blocking(move || std::fs::read(f))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|b| typed("application/gzip", b))
        }
        _ => None,
    };
    found.unwrap_or_else(|| {
        lock(&app.gate).fail(ip);
        plain(StatusCode::NOT_FOUND, "")
    })
}

fn cookie(r: &Request<Incoming>) -> Option<String> {
    let all = r.headers().get(header::COOKIE)?.to_str().ok()?;
    all.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(String::from))
}
fn set_cookie(r: &mut Response<Body>, path: &str, value: &str, age: u32) {
    let c = format!("{COOKIE}={value}; Path=/{path}/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict");
    if let Ok(v) = HeaderValue::from_str(&c) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
}

async fn call(app: &Arc<App>, r: Request<Incoming>, path: &str, query: &str, ip: IpAddr) -> Response<Body> {
    let refuse = |code: u16, text: &str| json_reply(code, &json!({ "error": text }));
    let post = match r.method().as_str() {
        "GET" => false,
        "POST" => true,
        _ => return refuse(405, "method not allowed"),
    };
    let text = |k: &str| r.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let (agent, csrf, origin, host) = (text("user-agent"), text("x-titan-csrf"), text("origin"), text("host"));
    // A page of another site cannot make this browser change anything here.
    if post && !origin.is_empty() && origin != format!("https://{host}") {
        return refuse(403, "request from another site");
    }
    if post && !text("content-type").starts_with("application/json") {
        return refuse(415, "JSON expected");
    }
    let token = cookie(&r);
    // The page marks what it does by itself, so that an unattended page signs out.
    let active = text("x-titan-idle").is_empty() && path != "live";
    let read = async move {
        let b = Limited::new(r.into_body(), LARGEST).collect().await.ok()?.to_bytes();
        if b.is_empty() { Some(Value::Null) } else { serde_json::from_slice(&b).ok() }
    };
    let Ok(Some(data)) = tokio::time::timeout(Duration::from_secs(20), read).await else {
        return refuse(400, "invalid request");
    };
    if path == "login" && post {
        return login(app, &data, ip, &agent).await;
    }
    let session = token.as_ref().and_then(|t| app.db().session(t, active));
    let Some(session) = session else { return refuse(401, "sign in first") };
    if post && !auth::same(&csrf, &session.csrf) {
        return refuse(403, "the page is out of date; reload it");
    }
    match path {
        "me" => return json_reply(200, &json!({ "user": session.user, "csrf": session.csrf })),
        "logout" if post => {
            let _ = app.db().run("DELETE FROM sessions WHERE hash = ?1", [&session.hash]);
            app.db().audit(&session.user, &ip.to_string(), "signed out", "", "ok");
            let mut r = json_reply(200, &json!({}));
            set_cookie(&mut r, &app.config().path, "", 0);
            return r;
        }
        "live" => return live(app, token.unwrap_or_default()),
        _ => {}
    }
    let who = Caller { who: session.user.clone(), ip: ip.to_string(), session: Some(session) };
    let segments: Vec<&str> = path.split('/').collect();
    let method = if post { "POST" } else { "GET" };
    match api::route(app, &who, method, &segments, query, data).await {
        Ok(Reply::Json(v)) => json_reply(200, &v),
        Ok(Reply::File { name, kind, body }) => {
            let mut r = typed(kind, body);
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            r
        }
        Err(Refusal { code, text, confirm, plan }) => {
            json_reply(code, &json!({ "error": text, "confirm": confirm, "plan": plan }))
        }
    }
}

async fn login(app: &Arc<App>, data: &Value, ip: IpAddr, agent: &str) -> Response<Body> {
    if let Some(s) = lock(&app.gate).wait(ip) {
        return json_reply(
            429,
            &json!({ "error": format!("Too many attempts. Try again in {s} seconds."), "wait": s }),
        );
    }
    let text = |k: &str| data[k].as_str().unwrap_or_default().chars().take(200).collect::<String>();
    let (name, password) = (text("user"), text("password"));
    let account = app.db().account().ok().flatten();
    let good = {
        let Ok(_slot) = app.checking.acquire().await else { return json_reply(503, &json!({ "error": "busy" })) };
        let name = name.clone();
        tokio::task::spawn_blocking(move || auth::verify(account, &name, &password)).await.unwrap_or(false)
    };
    if !good {
        lock(&app.gate).fail(ip);
        app.db().audit(&name, &ip.to_string(), "sign-in", "", "wrong user name or password");
        return json_reply(401, &json!({ "error": "Wrong user name or password." }));
    }
    lock(&app.gate).good(ip);
    let made = app.db().sign_in(&ip.to_string(), agent);
    app.db().audit(&name, &ip.to_string(), "sign-in", "", "ok");
    match made {
        Ok((token, csrf)) => {
            let mut r = json_reply(200, &json!({ "user": name, "csrf": csrf }));
            set_cookie(&mut r, &app.config().path, &token, 24 * 3600);
            r
        }
        Err(e) => json_reply(500, &json!({ "error": e })),
    }
}

/// Counts an open page for as long as its stream lives.
struct Viewer(Arc<App>);
impl Drop for Viewer {
    fn drop(&mut self) {
        self.0.viewers.fetch_sub(1, Relaxed);
    }
}
/// Server-sent events: the present state whenever it changes.
fn live(app: &Arc<App>, token: String) -> Response<Body> {
    if app.viewers.fetch_add(1, Relaxed) == 0 {
        app.poke.notify_one();
    }
    let v = Viewer(app.clone());
    let mut rx = app.live.subscribe();
    rx.mark_changed();
    let stream = futures_util::stream::unfold((rx, v, token), |(mut rx, v, token)| async move {
        tokio::time::timeout(Duration::from_secs(40), rx.changed()).await.ok()?.ok()?;
        // Signed out elsewhere, or idle for too long: the stream ends.
        v.0.db().session(&token, false)?;
        let text = format!("data: {}\n\n", *rx.borrow_and_update());
        Some((Ok::<_, Infallible>(Frame::data(Bytes::from(text))), (rx, v, token)))
    });
    let mut r = Response::new(StreamBody::new(stream).boxed_unsync());
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    r
}
