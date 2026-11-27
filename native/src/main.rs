//! evtx_viewer — a fast, self-contained Windows Event Log viewer.
//!
//! Serves the single-page UI and every API endpoint the old Flask app exposed,
//! with the parsing and indexing done natively.

mod csvout;
mod logon;
mod model;
mod parse;
mod query;
mod timeline;

use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, RwLock};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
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
    sessions: Arc<RwLock<HashMap<String, Arc<Session>>>>,
    root: Arc<PathBuf>,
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

        let session = Arc::new(Session::new(filepath));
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

    let state = AppState {
        sessions: Arc::new(RwLock::new(HashMap::new())),
        root: Arc::new(root),
    };

    let app = Router::new()
        .route("/", get(index))
        .route("/upload", post(upload))
        .route("/status/{id}", get(status))
        .route("/summary/{id}", get(summary))
        .route("/events/{id}", get(events))
        .route("/event_detail/{id}/{rid}", get(event_detail))
        .route("/logon_sessions/{id}", get(logon_sessions))
        .route("/export/{id}", get(export_csv))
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
