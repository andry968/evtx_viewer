//! evtx_viewer — a fast, self-contained Windows Event Log viewer.
//!
//! Serves the single-page UI and every API endpoint the old Flask app exposed,
//! with the parsing and indexing done natively.

use evtx_viewer::{catalog, config, csvout, logon, mcp, model, parse, query};

use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use serde::Serialize;
use serde_json::json;
use tokio::io::AsyncWriteExt;

use crate::model::{
    DetailOut, EventsOut, LogonReport, ParseIssue, RowOut, Session, Status, SummaryOut, TopEventId,
};

const UPLOAD_DIR: &str = "/tmp/evtx_uploads";
const PER_PAGE_MAX: usize = 1000;

#[derive(Clone)]
struct AppState {
    sessions: mcp::Sessions,
    root: Arc<PathBuf>,
    mcp: Arc<mcp::McpControl>,
    catalog: &'static catalog::Catalog,
}

// ---------------------------------------------------------------------------
// Upload lifecycle
// ---------------------------------------------------------------------------

/// The upload directory must stay private even when it already exists with a
/// looser mode from an older run.
async fn prepare_upload_dir(dir: &FsPath) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
    }
    Ok(())
}

/// One file at a time: drop the old in-memory session and remove every
/// leftover `.evtx` before accepting a new upload. The MCP transport session
/// is deliberately kept: an upload is not a credential change, so a connected
/// agent should not have to re-initialize.
async fn reset_uploads(state: &AppState, dir: &FsPath) {
    state.sessions.write().unwrap().clear();
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("evtx") {
            continue;
        }
        if let Err(e) = tokio::fs::remove_file(&path).await {
            eprintln!("could not remove old upload {}: {e}", path.display());
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

fn run_parse(session: Arc<Session>) {
    {
        let mut st = session.state.write().unwrap();
        st.phase = "parsing";
    }

    let outcome = parse::parse_file(&session.path, |done, total, records| {
        if let Ok(mut st) = session.state.write() {
            let pct = (done.saturating_mul(100) / total.max(1)) as u8;
            st.percent = Some(pct.min(98));
            st.parsed = records;
        }
    });

    match outcome {
        Ok(out) => {
            let count = out.events.len() as u64;
            {
                let mut st = session.state.write().unwrap();
                st.phase = "indexing";
                st.percent = Some(99);
                st.parsed = count;
            }
            let data = parse::finalize(out.events, out.stats, &session.path);
            let mut st = session.state.write().unwrap();
            st.data = Some(Arc::new(data));
            st.parsed = count;
            st.percent = Some(100);
            st.phase = "done";
            st.status = Status::Done;
        }
        Err(e) => {
            let mut st = session.state.write().unwrap();
            st.status = Status::Error;
            st.phase = "error";
            st.percent = Some(0);
            st.error = e;
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn index(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "index.html", "text/html; charset=utf-8").await
}

/// Reads one file from the application root and returns it as a response.
async fn serve_root_file(state: &AppState, name: &str, content_type: &str) -> Response {
    match tokio::fs::read(state.root.join(name)).await {
        Ok(bytes) => Response::builder()
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Static UI assets live in `src/`. Each route names its file explicitly, so a
/// request can never reach anything else on disk.
async fn style_css(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "src/style.css", "text/css; charset=utf-8").await
}

async fn app_js(State(state): State<AppState>) -> Response {
    serve_root_file(&state, "src/app.js", "text/javascript; charset=utf-8").await
}

async fn upload(State(state): State<AppState>, mut multipart: Multipart) -> Response {
    while let Some(field) = match multipart.next_field().await {
        Ok(f) => f,
        Err(_) => return err(StatusCode::BAD_REQUEST, "Malformed upload"),
    } {
        if field.name() != Some("file") {
            continue;
        }
        let filename = field.file_name().unwrap_or("").to_string();
        if !filename.to_lowercase().ends_with(".evtx") {
            return err(StatusCode::BAD_REQUEST, "Only .evtx files allowed");
        }

        let session_id = uuid::Uuid::new_v4().to_string();
        if let Err(e) = prepare_upload_dir(FsPath::new(UPLOAD_DIR)).await {
            return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        reset_uploads(&state, FsPath::new(UPLOAD_DIR)).await;
        let filepath = FsPath::new(UPLOAD_DIR).join(format!("{session_id}.evtx"));
        // `create_new` refuses to reuse an existing path, and the file is only
        // readable by this user for as long as it lives.
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut out = match options.open(&filepath).await {
            Ok(f) => f,
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };

        let mut field = field;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = out.write_all(&chunk).await {
                        return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
                    }
                }
                Ok(None) => break,
                Err(_) => return err(StatusCode::BAD_REQUEST, "Malformed upload"),
            }
        }
        drop(out);

        let session = Arc::new(Session::new(filepath, upload_label(&filename)));
        state
            .sessions
            .write()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&session));

        tokio::task::spawn_blocking(move || run_parse(session));

        return Json(json!({ "session_id": session_id })).into_response();
    }

    err(StatusCode::BAD_REQUEST, "No file")
}

fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Keeps only the file name of an upload, so `get_current_session` can show it.
fn upload_label(filename: &str) -> String {
    let normalized = filename.replace('\\', "/");
    let base = normalized.rsplit('/').next().unwrap_or("").trim();
    let cleaned: String = base.chars().filter(|c| !c.is_control()).take(200).collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "upload.evtx".to_string()
    } else {
        cleaned
    }
}

fn get_session(state: &AppState, id: &str) -> Option<Arc<Session>> {
    state.sessions.read().unwrap().get(id).cloned()
}

#[derive(Serialize)]
struct StatusOut {
    status: &'static str,
    total: usize,
    parsed: u64,
    percent: Option<u8>,
    phase: &'static str,
    engine: &'static str,
    error: String,
    /// Number of parse problems, including those beyond the kept sample.
    parse_error_count: u64,
    /// First `MAX_PARSE_ISSUES` problems, so a broken record is diagnosable.
    parse_issues: Vec<ParseIssue>,
}

async fn status(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(session) = get_session(&state, &id) else {
        return err(StatusCode::NOT_FOUND, "Session not found");
    };
    let st = session.state.read().unwrap();
    let (status, total) = match st.status {
        Status::Parsing => ("parsing", 0),
        Status::Done => ("done", st.data.as_ref().map(|d| d.len()).unwrap_or(0)),
        Status::Error => ("error", 0),
    };
    let (parse_error_count, parse_issues) = match st.data.as_ref() {
        Some(data) => (data.errors, data.parse_issues.clone()),
        None => (0, Vec::new()),
    };
    Json(StatusOut {
        status,
        total,
        parsed: st.parsed,
        percent: st.percent,
        phase: st.phase,
        engine: "rust",
        error: st.error.clone(),
        parse_error_count,
        parse_issues,
    })
    .into_response()
}

// The error side is a ready-to-return axum response; boxing it would only add an
// allocation on a path that is already the slow (error) case.
#[allow(clippy::result_large_err)]
fn ready(state: &AppState, id: &str) -> Result<Arc<Session>, Response> {
    let Some(session) = get_session(state, id) else {
        return Err(err(StatusCode::NOT_FOUND, "Not ready"));
    };
    if session.state.read().unwrap().status != Status::Done {
        return Err(err(StatusCode::NOT_FOUND, "Not ready"));
    }
    Ok(session)
}

async fn summary(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let top_event_ids = data
        .top_event_ids
        .iter()
        .map(|(id, count)| {
            let entry = state.catalog.lookup_any(*id);
            TopEventId {
                id: *id,
                count: *count,
                label: entry.map(|e| e.title.as_str()).unwrap_or(""),
                category: entry.map(|e| e.category.as_str()).unwrap_or(""),
                triage_priority: entry
                    .map(|e| e.triage_priority.as_str())
                    .unwrap_or("unknown"),
            }
        })
        .collect();

    Json(SummaryOut {
        total: data.len(),
        errors: data.errors,
        level_counts: model::OrderedMap(&data.level_counts),
        top_sources: model::PairList(&data.top_sources),
        top_event_ids,
        timeline: &data.timeline,
    })
    .into_response()
}

fn int_param(
    params: &HashMap<String, String>,
    name: &str,
    default: usize,
    min: usize,
    max: usize,
) -> usize {
    match params.get(name).and_then(|v| v.parse::<i64>().ok()) {
        Some(v) => (v.clamp(min as i64, max as i64)) as usize,
        None => default,
    }
}

async fn events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let page = int_param(&params, "page", 1, 1, 1_000_000);
    let per_page = int_param(&params, "per_page", 100, 1, PER_PAGE_MAX);

    let idxs = query::filter_events(&data, &params);
    let total_filtered = idxs.len();
    let start = (page - 1).saturating_mul(per_page);
    let end = (start + per_page).min(total_filtered);
    let page_idxs = if start >= total_filtered {
        &[][..]
    } else {
        &idxs[start..end]
    };

    let rows = page_idxs
        .iter()
        .map(|&i| RowOut::new(&data.events[i as usize]))
        .collect();

    Json(EventsOut {
        total: total_filtered,
        page,
        per_page,
        pages: total_filtered.div_ceil(per_page.max(1)),
        events: rows,
    })
    .into_response()
}

async fn event_detail(
    State(state): State<AppState>,
    Path((id, rid)): Path<(String, String)>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };
    let Some(ev) = data.find_record(&rid) else {
        return err(StatusCode::NOT_FOUND, "Not found");
    };

    let (raw_xml, raw_xml_error) = match parse::render_record(&data.filepath, ev.chunk, ev.rec_no) {
        Ok(xml) => (xml, None),
        Err(e) => (String::new(), Some(e)),
    };

    Json(DetailOut {
        record_id: &ev.record_id,
        event_id: ev.event_id,
        level: ev.level.as_str(),
        time: &ev.time,
        ts: ev.ts,
        source: &ev.source,
        channel: &ev.channel,
        computer: &ev.computer,
        task: &ev.task,
        message: &ev.message,
        data: model::OrderedMap(&ev.data),
        notable: ev.notable,
        raw_xml,
        raw_xml_error,
    })
    .into_response()
}

async fn logon_sessions(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    if let Some(report) = session.logon.read().unwrap().as_ref() {
        return Json(Arc::clone(report)).into_response();
    }

    let report: Arc<LogonReport> = Arc::new(logon::build_logon_sessions(&data.events, 1000));
    *session.logon.write().unwrap() = Some(Arc::clone(&report));
    Json(report).into_response()
}

async fn export_csv(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let session = match ready(&state, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(data) = session.ready() else {
        return err(StatusCode::NOT_FOUND, "Not ready");
    };

    let idxs = query::filter_events(&data, &params);
    let body = csvout::render_csv(&data, &idxs);

    Response::builder()
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=evtx_events.csv"),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
}

// ---------------------------------------------------------------------------
// MCP endpoints: gate + enable/disable/rotate/reveal, no restart required
// ---------------------------------------------------------------------------

fn persist_mcp(state: &AppState) {
    let cfg = config::McpConfig {
        mcp_enabled: state.mcp.is_enabled(),
        mcp_token: state.mcp.token(),
    };
    if let Err(e) = config::save(&cfg) {
        eprintln!("evtx_viewer: cannot save MCP config: {e}");
    }
}

async fn mcp_status(State(state): State<AppState>) -> Response {
    Json(state.mcp.status()).into_response()
}

/// The control endpoints change state, so they get the same Origin rule as
/// `/mcp`: a hostile page on `127.0.0.1:5000` must not be able to toggle the
/// agent gateway. Requests without `Origin` (curl, tests) are allowed.
fn cross_origin(headers: &HeaderMap, control: &mcp::McpControl) -> bool {
    !control.origin_allowed(headers)
}

fn forbidden_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "cross-origin request rejected"})),
    )
        .into_response()
}

async fn mcp_enable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if cross_origin(&headers, &state.mcp) {
        return forbidden_origin();
    }
    if let Some(reason) = state.mcp.blocked_reason {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "MCP cannot be enabled on this bind address", "blocked_reason": reason})),
        )
            .into_response();
    }
    // Keep an existing token; only create one when there is none yet.
    let mut token = state.mcp.token();
    if token.is_empty() {
        token = config::generate_token();
        state.mcp.set_token(token.clone());
    }
    state.mcp.set_enabled(true);
    persist_mcp(&state);
    Json(json!({"enabled": true, "url": state.mcp.url(), "token": token})).into_response()
}

async fn mcp_disable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if cross_origin(&headers, &state.mcp) {
        return forbidden_origin();
    }
    state.mcp.set_enabled(false);
    // Existing SSE streams would otherwise keep reading the logs.
    state.mcp.clear_sessions();
    persist_mcp(&state);
    Json(json!({"enabled": false})).into_response()
}

async fn mcp_rotate(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if cross_origin(&headers, &state.mcp) {
        return forbidden_origin();
    }
    if let Some(reason) = state.mcp.blocked_reason {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "MCP cannot be enabled on this bind address", "blocked_reason": reason})),
        )
            .into_response();
    }
    let token = config::generate_token();
    state.mcp.set_token(token.clone());
    // A new token means new sessions: every session id issued under the old one
    // is dropped, so a leaked token cannot keep an established stream alive.
    state.mcp.clear_sessions();
    persist_mcp(&state);
    Json(json!({"enabled": state.mcp.is_enabled(), "url": state.mcp.url(), "token": token}))
        .into_response()
}

/// Re-show the persisted token without changing it. Rotate is the only action
/// that issues a new token and drops established sessions; reveal is safe after
/// a browser reload, where the UI only remembers the masked value.
async fn mcp_reveal(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if cross_origin(&headers, &state.mcp) {
        return forbidden_origin();
    }
    Json(json!({"token": state.mcp.token(), "enabled": state.mcp.is_enabled()})).into_response()
}

async fn mcp_entry(
    state: AppState,
    service: Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>>,
    req: Request,
) -> Response {
    // Off looks like nothing is there at all.
    if !state.mcp.is_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.mcp.token_ok(req.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"evtx-viewer\"")],
            Json(json!({"error": "invalid or missing MCP token"})),
        )
            .into_response();
    }
    if !state.mcp.origin_allowed(req.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // A session id from before a disable/rotate is no longer valid; the agent
    // has to run `initialize` again (that request carries no session header).
    if !state.mcp.session_allowed(req.headers()) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"evtx-viewer\"")],
            Json(json!({
                "error": "unknown or expired MCP session; disconnect and initialize again"
            })),
        )
            .into_response();
    }

    let response = service.handle(req).await.map(Body::new).into_response();
    if let Some(id) = response
        .headers()
        .get(mcp::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        state.mcp.note_session(id);
    }
    response
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

fn new_mcp_service(
    sessions: &mcp::Sessions,
) -> Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>> {
    let sessions = Arc::clone(sessions);
    Arc::new(
        StreamableHttpService::<mcp::EvtxMcp, LocalSessionManager>::new(
            move || Ok(mcp::EvtxMcp::new(Arc::clone(&sessions))),
            Arc::new(LocalSessionManager::default()),
            StreamableHttpServerConfig::default(),
        ),
    )
}

fn build_app(
    state: AppState,
    mcp_service: Arc<StreamableHttpService<mcp::EvtxMcp, LocalSessionManager>>,
) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/style.css", get(style_css))
        .route("/app.js", get(app_js))
        .route("/upload", post(upload))
        .route("/status/{id}", get(status))
        .route("/summary/{id}", get(summary))
        .route("/events/{id}", get(events))
        .route("/event_detail/{id}/{rid}", get(event_detail))
        .route("/logon_sessions/{id}", get(logon_sessions))
        .route("/export/{id}", get(export_csv))
        .route("/api/mcp/status", get(mcp_status))
        .route("/api/mcp/enable", post(mcp_enable))
        .route("/api/mcp/disable", post(mcp_disable))
        .route("/api/mcp/rotate", post(mcp_rotate))
        .route("/api/mcp/reveal", post(mcp_reveal))
        .route(
            "/mcp",
            any(move |State(state): State<AppState>, req: Request| {
                let service = Arc::clone(&mcp_service);
                async move { mcp_entry(state, service, req).await }
            }),
        )
        // Event logs are routinely hundreds of MB; the upload is streamed to
        // disk, so the default 2 MB extractor limit does not apply here.
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    let root = std::env::var("EVTX_VIEWER_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());

    // MCP config: file first, then the environment overrides.
    let mut cfg = config::load();
    if let Ok(v) = std::env::var("EVTX_MCP") {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => cfg.mcp_enabled = true,
            "0" | "false" | "off" | "no" => cfg.mcp_enabled = false,
            _ => {}
        }
    }
    if let Ok(v) = std::env::var("EVTX_MCP_TOKEN") {
        if !v.trim().is_empty() {
            cfg.mcp_token = v.trim().to_string();
        }
    }

    // DNS-rebinding defence: loopback binds only, unless explicitly overridden.
    let allow_remote = std::env::var("EVTX_MCP_ALLOW_REMOTE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
    let blocked_reason = if loopback || allow_remote {
        None
    } else {
        Some("non_loopback_host")
    };

    if cfg.mcp_enabled && cfg.mcp_token.is_empty() {
        cfg.mcp_token = config::generate_token();
        if let Err(e) = config::save(&cfg) {
            eprintln!("evtx_viewer: cannot save MCP config: {e}");
        }
    }

    let state = AppState {
        sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
        root: Arc::new(root),
        mcp: Arc::new(mcp::McpControl::new(
            cfg.mcp_enabled,
            cfg.mcp_token,
            blocked_reason,
            port,
        )),
        catalog: catalog::Catalog::bundled(),
    };

    let mcp_service = new_mcp_service(&state.sessions);
    let app = build_app(state, mcp_service);

    let addr = format!("{host}:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    print_startup_banner(&addr);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

const BANNER: &str = r#"
 ███████╗██╗   ██╗████████╗██╗  ██╗   ██╗   ██╗██╗███████╗██╗    ██╗███████╗██████╗
 ██╔════╝██║   ██║╚══██╔══╝╚██╗██╔╝   ██║   ██║██║██╔════╝██║    ██║██╔════╝██╔══██╗
 █████╗  ██║   ██║   ██║    ╚███╔╝    ██║   ██║██║█████╗  ██║ █╗ ██║█████╗  ██████╔╝
 ██╔══╝  ╚██╗ ██╔╝   ██║    ██╔██╗    ╚██╗ ██╔╝██║██╔══╝  ██║███╗██║██╔══╝  ██╔══██╗
 ███████╗ ╚████╔╝    ██║   ██╔╝ ██╗    ╚████╔╝ ██║███████╗╚███╔███╔╝███████╗██║  ██║
 ╚══════╝  ╚═══╝     ╚═╝   ╚═╝  ╚═╝     ╚═══╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚══════╝╚═╝  ╚═╝
"#;

/// Startup banner: the title, the URL to open, and how to get there.
/// Colour is only emitted on a terminal so redirected output stays plain text.
fn print_startup_banner(addr: &str) {
    let url = format!("http://{addr}");
    let (green_bold, reset) = if std::io::stdout().is_terminal() {
        ("\x1b[1;32m", "\x1b[0m")
    } else {
        ("", "")
    };
    println!("{BANNER}");
    println!("  {green_bold}Listening on {url}{reset}");
    println!();
    println!("  Open your browser, then copy and paste this URL:");
    println!("    {url}");
    println!();
    println!("  Press Ctrl+C to stop the server.");
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_state(enabled: bool) -> AppState {
        AppState {
            sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
            root: Arc::new(PathBuf::from(".")),
            mcp: Arc::new(mcp::McpControl::new(
                enabled,
                "evtx_testtoken".to_string(),
                None,
                5000,
            )),
            catalog: catalog::Catalog::bundled(),
        }
    }

    fn test_app(state: AppState) -> Router {
        let service = new_mcp_service(&state.sessions);
        build_app(state, service)
    }

    fn request(
        method: &str,
        uri: &str,
        token: Option<&str>,
        origin: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn mcp_off_looks_absent() {
        let app = test_app(test_state(false));
        let response = app
            .oneshot(request("POST", "/mcp", Some("evtx_testtoken"), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_without_token_is_401_with_challenge() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("POST", "/mcp", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(challenge.contains("Bearer"), "challenge was {challenge:?}");
        assert!(challenge.contains("realm=\"evtx-viewer\""));
    }

    #[tokio::test]
    async fn mcp_with_wrong_token_is_401() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("POST", "/mcp", Some("evtx_wrong"), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_with_foreign_origin_is_403() {
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request(
                "POST",
                "/mcp",
                Some("evtx_testtoken"),
                Some("http://evil.example"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn control_endpoints_reject_cross_origin_posts() {
        for uri in [
            "/api/mcp/enable",
            "/api/mcp/disable",
            "/api/mcp/rotate",
            "/api/mcp/reveal",
        ] {
            let app = test_app(test_state(true));
            let response = app
                .oneshot(request("POST", uri, None, Some("http://evil.example")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        }
    }

    #[tokio::test]
    async fn control_endpoints_accept_native_clients() {
        // No Origin header is a native client (curl, the test itself), so the
        // status endpoint must stay reachable.
        let app = test_app(test_state(true));
        let response = app
            .oneshot(request("GET", "/api/mcp/status", None, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn reveal_returns_the_existing_token_without_rotating_or_dropping_sessions() {
        let state = test_state(true);
        state.mcp.note_session("live-session");

        for _ in 0..2 {
            let app = test_app(state.clone());
            let response = app
                .oneshot(request("POST", "/api/mcp/reveal", None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["token"], "evtx_testtoken");
            assert_eq!(body["enabled"], true);
        }
        assert_eq!(state.mcp.token(), "evtx_testtoken");
        assert_eq!(state.mcp.session_count(), 1);
    }

    #[tokio::test]
    async fn stale_mcp_session_is_rejected() {
        let state = test_state(true);
        state.mcp.note_session("current-session");
        state.mcp.clear_sessions();
        let app = test_app(state);

        let builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, "Bearer evtx_testtoken")
            .header(mcp::SESSION_HEADER, "stale-session");
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn upload_dir_is_private() {
        let dir = std::env::temp_dir().join(format!("viewer_dir_test_{}", uuid::Uuid::new_v4()));
        prepare_upload_dir(&dir).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn new_upload_drops_old_data_session_and_files_but_keeps_the_mcp_session() {
        let dir = std::env::temp_dir().join(format!("viewer_reset_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old.evtx");
        let orphan = dir.join("orphan.evtx");
        let other = dir.join("notes.txt");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&orphan, b"orphan").unwrap();
        std::fs::write(&other, b"keep").unwrap();

        let state = test_state(true);
        state.mcp.note_session("old-session");
        state.sessions.write().unwrap().insert(
            "old-data-session".to_string(),
            Arc::new(Session::new(old.clone(), "old.evtx".to_string())),
        );
        reset_uploads(&state, &dir).await;

        assert!(
            state.sessions.read().unwrap().is_empty(),
            "old parsed session should be dropped"
        );
        assert_eq!(
            state.mcp.session_count(),
            1,
            "an upload must not disconnect the agent"
        );
        assert!(!old.exists(), "old upload should be removed");
        assert!(!orphan.exists(), "orphaned upload should be removed");
        assert!(other.exists(), "unrelated files are not ours to delete");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upload_label_keeps_only_the_file_name() {
        assert_eq!(upload_label("C:\\logs\\SECURITY.evtx"), "SECURITY.evtx");
        assert_eq!(upload_label("../../etc/passwd"), "passwd");
        assert_eq!(upload_label(""), "upload.evtx");
        assert_eq!(upload_label(".."), "upload.evtx");
    }

    /// The UI is split into `index.html`, `src/style.css` and `src/app.js`;
    /// these routes are what the browser fetches, so they must keep working.
    #[tokio::test]
    async fn ui_assets_are_served_with_the_right_type() {
        let mut state = test_state(false);
        // `cargo test` runs from `native/`; the UI lives one level up.
        state.root = Arc::new(PathBuf::from(".."));
        let app = test_app(state);

        for (uri, content_type) in [
            ("/", "text/html"),
            ("/style.css", "text/css"),
            ("/app.js", "text/javascript"),
        ] {
            let response = app
                .clone()
                .oneshot(request("GET", uri, None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let got = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            assert!(got.starts_with(content_type), "{uri} served {got:?}");
        }
    }

    #[tokio::test]
    async fn unknown_asset_is_404() {
        let mut state = test_state(false);
        state.root = Arc::new(PathBuf::from(".."));
        let app = test_app(state);
        for uri in ["/secrets.txt", "/src/app.js", "/index.html"] {
            let response = app
                .clone()
                .oneshot(request("GET", uri, None, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }
}
