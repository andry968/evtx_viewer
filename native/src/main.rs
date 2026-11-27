//! evtx_viewer — a fast, self-contained Windows Event Log viewer.
//!
//! Serves the single-page UI and every API endpoint the old Flask app exposed,
//! with the parsing and indexing done natively.

mod config;
mod csvout;
mod logon;
mod mcp;
mod model;
mod parse;
mod query;
mod timeline;

use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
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
    security_label, DetailOut, EventsOut, LogonReport, RowOut, Session, Status, SummaryOut,
    TopEventId,
};

const UPLOAD_DIR: &str = "/tmp/evtx_uploads";
const PER_PAGE_MAX: usize = 1000;

#[derive(Clone)]
struct AppState {
    sessions: mcp::Sessions,
    root: Arc<PathBuf>,
    mcp: Arc<mcp::McpControl>,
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
            let data = parse::finalize(out.events, out.errors, &session.path);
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
    match tokio::fs::read(state.root.join("index.html")).await {
        Ok(bytes) => Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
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
        if let Err(e) = tokio::fs::create_dir_all(UPLOAD_DIR).await {
            return err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        let filepath = FsPath::new(UPLOAD_DIR).join(format!("{session_id}.evtx"));
        let mut out = match tokio::fs::File::create(&filepath).await {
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

/// Keeps only the file name of an upload, so `list_sessions` can show it.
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
    Json(StatusOut {
        status,
        total,
        parsed: st.parsed,
        percent: st.percent,
        phase: st.phase,
        engine: "rust",
        error: st.error.clone(),
    })
    .into_response()
}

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
        .map(|(id, count)| TopEventId {
            id: *id,
            count: *count,
            label: security_label(*id).unwrap_or(""),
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

fn int_param(params: &HashMap<String, String>, name: &str, default: usize, min: usize, max: usize) -> usize {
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

    let raw_xml = parse::render_record(&data.filepath, ev.chunk, ev.rec_no).unwrap_or_default();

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
// MCP endpoints: gate + enable/disable/rotate, no restart required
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

async fn mcp_enable(State(state): State<AppState>) -> Response {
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

async fn mcp_disable(State(state): State<AppState>) -> Response {
    state.mcp.set_enabled(false);
    persist_mcp(&state);
    Json(json!({"enabled": false})).into_response()
}

async fn mcp_rotate(State(state): State<AppState>) -> Response {
    if let Some(reason) = state.mcp.blocked_reason {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "MCP cannot be enabled on this bind address", "blocked_reason": reason})),
        )
            .into_response();
    }
    let token = config::generate_token();
    state.mcp.set_token(token.clone());
    persist_mcp(&state);
    Json(json!({"enabled": state.mcp.is_enabled(), "url": state.mcp.url(), "token": token}))
        .into_response()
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
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({"error": "invalid or missing MCP token"})),
        )
            .into_response();
    }
    if !state.mcp.origin_allowed(req.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    service.handle(req).await.map(Body::new).into_response()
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
    };

    let mcp_service = Arc::new(StreamableHttpService::<mcp::EvtxMcp, LocalSessionManager>::new(
        {
            let sessions = Arc::clone(&state.sessions);
            move || Ok(mcp::EvtxMcp::new(Arc::clone(&sessions)))
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    ));

    let app = Router::new()
        .route("/", get(index))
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
        .route(
            "/mcp",
            any(
                move |State(state): State<AppState>, req: Request| {
                    let service = Arc::clone(&mcp_service);
                    async move { mcp_entry(state, service, req).await }
                },
            ),
        )
        // Event logs are routinely hundreds of MB; the upload is streamed to
        // disk, so the default 2 MB extractor limit does not apply here.
        .layer(DefaultBodyLimit::disable())
        .with_state(state);

    let addr = format!("{host}:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    println!("evtx_viewer listening on http://{addr}");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
