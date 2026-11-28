const state = {
  sessionId: null,
  page: 1,
  totalPages: 1,
  totalFiltered: 0,
  perPage: 100,
  search: "",
  levelFilter: [],
  noLevels: false,
  eidFilter: "",
  srcFilter: "",
  notableOnly: false,
  query: null,
  timeFrom: null,
  timeTo: null,
  timeline: null,
  selectedEvent: null,
  selectedFull: null,
  logonSessions: null,
  activeTab: "general",
  allEvents: [], // current page events for export
  summaryData: null,
};

let searchTimeout = null;

// UPLOAD
const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});
dropZone.addEventListener("dragleave", () =>
  dropZone.classList.remove("drag-over"),
);
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  const f = e.dataTransfer.files[0];
  if (f && f.name.endsWith(".evtx")) uploadFile(f);
});
fileInput.addEventListener("change", () => {
  if (fileInput.files[0]) uploadFile(fileInput.files[0]);
});

function openNewFile() {
  fileInput.value = "";
  document.getElementById("upload-overlay").style.display = "flex";
}

function setProgress(pct, indeterminate) {
  const fill = document.getElementById("progress-fill");
  const label = document.getElementById("progress-pct");
  if (indeterminate) {
    fill.classList.add("indeterminate");
    label.textContent = "...";
    return;
  }
  fill.classList.remove("indeterminate");
  const v = Math.max(0, Math.min(100, Math.round(pct)));
  fill.style.width = v + "%";
  label.textContent = v + "%";
}

function uploadFile(file) {
  document.getElementById("upload-overlay").style.display = "none";
  const prog = document.getElementById("progress-overlay");
  prog.style.display = "flex";
  document.getElementById("progress-title").textContent =
    "Reading Event Log";
  document.getElementById("progress-msg").textContent =
    `Uploading ${file.name}...`;
  document.getElementById("title-file-info").textContent = file.name;
  setProgress(0, false);

  const fd = new FormData();
  fd.append("file", file);

  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/upload");

  // Real upload progress: file -> server.
  xhr.upload.onprogress = (e) => {
    if (!e.lengthComputable) return;
    const pct = (e.loaded / e.total) * 100;
    setProgress(pct, false);
    document.getElementById("progress-msg").textContent =
      `Uploading ${file.name}... ${(e.loaded / 1048576).toFixed(1)} / ${(e.total / 1048576).toFixed(1)} MB`;
  };

  xhr.onerror = () => {
    prog.style.display = "none";
    alert("Upload failed: network error");
  };

  xhr.onload = () => {
    let j = {};
    try {
      j = JSON.parse(xhr.responseText || "{}");
    } catch (e) {}
    if (xhr.status < 200 || xhr.status >= 300 || j.error) {
      prog.style.display = "none";
      alert("Upload failed: " + (j.error || xhr.status));
      return;
    }
    state.sessionId = j.session_id;
    document.getElementById("progress-title").textContent =
      "Parsing Event Log";
    document.getElementById("progress-msg").textContent =
      "Starting parser...";
    startPolling(j.session_id, prog, file.name);
  };

  xhr.send(fd);
}

function resetViewForNewFile() {
  state.page = 1;
  state.totalPages = 1;
  state.totalFiltered = 0;
  state.search = "";
  state.query = null;
  state.levelFilter = [];
  state.noLevels = false;
  state.eidFilter = "";
  state.srcFilter = "";
  state.notableOnly = false;
  state.timeFrom = null;
  state.timeTo = null;
  state.selectedEvent = null;
  state.selectedFull = null;
  state.logonSessions = null;
  state.allEvents = [];
  state.timeline = null;
  state.activeTab = "general";

  document.getElementById("search-input").value = "";
  document.querySelectorAll(".lvl-check").forEach((c) => {
    c.checked = true;
  });
  document.getElementById("eid-filter").value = "";
  document.getElementById("src-filter").value = "";
  document.getElementById("notable-filter").checked = false;
  document.getElementById("event-tbody").innerHTML = "";
  document.getElementById("query-chips").innerHTML = "";
  document.getElementById("query-chips").style.display = "none";
  document.getElementById("tb-count").textContent = "— events";
  document.getElementById("sv-errors-stat").style.display = "none";
  document.getElementById("detail-content").innerHTML =
    '<div style="color:var(--text-dim);font-size:12px;margin-top:8px;">Select an event to view details.</div>';
  closeLogonSessions();
  document.getElementById("sessions-body").innerHTML = "";
  document
    .querySelectorAll(".dtab")
    .forEach((t, i) => t.classList.toggle("active", i === 0));

  document
    .getElementById("event-table-wrap")
    .classList.remove("is-loading");
  sortCol = "";
  sortDir = 1;
  updateSortIndicators();

  hideSuggestions();
  resetTimeRangeUI();
}

function startPolling(sid, prog, fname) {
  setProgress(0, true);
  let lastTotal = 0;
  const interval = setInterval(async () => {
    try {
      const r = await fetch(`/status/${sid}`);
      const j = await r.json();

      if (j.status === "parsing") {
        const hasPct = j.percent !== null && j.percent !== undefined;
        const pct = hasPct ? j.percent : 0;
        const parsed = j.parsed || 0;
        setProgress(pct, !hasPct);
        document.getElementById("progress-msg").textContent = hasPct
          ? `${j.engine === "rust" ? "Fast parser — " : ""}${parsed.toLocaleString()} events — ${pct}%`
          : `${parsed.toLocaleString()} events parsed...`;
        lastTotal = parsed;
      } else if (j.status === "done") {
        clearInterval(interval);
        setProgress(100, false);
        document.getElementById("progress-msg").textContent =
          `${(j.total || lastTotal).toLocaleString()} events — ready`;
        // Let the 100% frame paint before swapping views.
        setTimeout(async () => {
          prog.style.display = "none";
          resetViewForNewFile();
          await loadSummary(sid);
          await loadEvents();
        }, 220);
      } else if (j.status === "error") {
        clearInterval(interval);
        prog.style.display = "none";
        alert("Parse error: " + (j.error || "unknown error"));
      }
    } catch (e) {
      /* retry */
    }
  }, 300);
}

async function loadSummary(sid) {
  const r = await fetch(`/summary/${sid}`);
  const j = await r.json();
  state.summaryData = j;

  const parseErrors = j.errors || 0;
  document.getElementById("sv-errors").textContent =
    parseErrors.toLocaleString();
  document.getElementById("sv-errors-stat").style.display =
    parseErrors > 0 ? "" : "none";

  document.getElementById("sv-total").textContent =
    j.total.toLocaleString();
  document.getElementById("sv-crit").textContent = (
    j.level_counts["Critical"] || 0
  ).toLocaleString();
  document.getElementById("sv-err").textContent = (
    j.level_counts["Error"] || 0
  ).toLocaleString();
  document.getElementById("sv-warn").textContent = (
    j.level_counts["Warning"] || 0
  ).toLocaleString();
  document.getElementById("sv-info").textContent = (
    j.level_counts["Information"] || 0
  ).toLocaleString();

  // New file: drop any previous time range, then draw the histogram
  resetTimeRangeUI();
  renderTimeline(j.timeline);

  // Top sources (horizontal bars)
  const ul = document.getElementById("top-sources-list");
  ul.innerHTML = "";
  const maxSrc = Math.max(1, ...j.top_sources.map(([, c]) => c));
  j.top_sources.forEach(([src, cnt]) => {
    const li = document.createElement("li");
    const shortSrc = shortSource(src);
    li.innerHTML =
      `<span class="src-bar" style="width:${((cnt / maxSrc) * 100).toFixed(1)}%"></span>` +
      `<span class="src-name" title="${escHtml(src)}">${escHtml(shortSrc)}</span>` +
      `<span class="src-cnt">${cnt.toLocaleString()}</span>`;
    li.onclick = () => {
      document.getElementById("src-filter").value = shortSrc;
      applyFilters();
    };
    ul.appendChild(li);
  });
  document.getElementById("top-sources-section").style.display = "";

  // Top event IDs (horizontal bars, with known descriptions)
  const eul = document.getElementById("top-events-list");
  eul.innerHTML = "";
  const topIds = j.top_event_ids || [];
  const maxEid = Math.max(1, ...topIds.map((x) => x.count));
  topIds.forEach((item) => {
    const li = document.createElement("li");
    const label = item.label ? ` · ${item.label}` : "";
    li.innerHTML =
      `<span class="src-bar" style="width:${((item.count / maxEid) * 100).toFixed(1)}%"></span>` +
      `<span class="src-name" title="${escHtml(item.id + label)}">${item.id}${escHtml(label)}</span>` +
      `<span class="src-cnt">${item.count.toLocaleString()}</span>`;
    li.onclick = () => {
      document.getElementById("eid-filter").value = item.id;
      applyFilters();
    };
    eul.appendChild(li);
  });
  document.getElementById("top-events-section").style.display = "";
}

// TIMELINE
function fmtTs(epoch) {
  if (epoch == null) return "";
  return (
    new Date(epoch * 1000).toISOString().slice(0, 19).replace("T", " ") +
    " UTC"
  );
}

function renderTimeline(tl) {
  state.timeline = tl || null;
  const bars = document.getElementById("tl-bars");
  bars.innerHTML = "";

  if (!tl || !tl.buckets || !tl.buckets.length) {
    applyVolumeVisibility();
    return;
  }

  const max = Math.max(...tl.buckets.map((b) => b.total), 1);
  tl.buckets.forEach((b) => {
    const col = document.createElement("div");
    col.className = "tl-bucket";

    const neutral = (b.info || 0) + (b.verb || 0);
    const segs = [
      ["seg-neutral", neutral],
      ["seg-warn", b.warn || 0],
      ["seg-err", b.err || 0],
      ["seg-crit", b.crit || 0],
    ];
    segs.forEach(([cls, v]) => {
      if (!v) return;
      const seg = document.createElement("div");
      seg.className = "tl-seg " + cls;
      seg.style.height = (v / max) * 100 + "%";
      seg.style.minHeight = "1px";
      col.appendChild(seg);
    });

    col.setAttribute(
      "aria-label",
      `${fmtTs(b.t)} — ${fmtTs(b.t + tl.bucket)}: ${b.total} events`,
    );
    bars.appendChild(col);
  });

  applyVolumeVisibility();
  hideHover();
}

function updateTimeRangeUI() {
  const rangeEl = document.getElementById("tl-range");
  const resetEl = document.getElementById("tl-reset");

  if (state.timeFrom != null && state.timeTo != null) {
    rangeEl.textContent = `${fmtTs(state.timeFrom)} → ${fmtTs(state.timeTo)}`;
    resetEl.style.display = "";
    const tl = state.timeline;
    if (tl && tl.end > tl.start) {
      const span = tl.end - tl.start;
      drawSelection(
        (state.timeFrom - tl.start) / span,
        (state.timeTo - tl.start) / span,
      );
    }
  } else {
    rangeEl.textContent = "";
    resetEl.style.display = "none";
    tlSelection.style.display = "none";
  }
  syncRangeBar();
}

function resetTimeRangeUI() {
  state.timeFrom = null;
  state.timeTo = null;
  updateTimeRangeUI();
}

function clearTimeRange() {
  resetTimeRangeUI();
  state.page = 1;
  loadEvents();
}

// timeline brush + hover readout
const timelineEl = document.getElementById("timeline");
const tlSelection = document.getElementById("tl-selection");
const tlCursor = document.getElementById("tl-cursor");
const tlTip = document.getElementById("tl-tip");
let brushStartRatio = null;
let hoverBucketIdx = -1;
let hoverTipW = 160;
let hoverTipH = 22;

function tlRatio(clientX) {
  const rect = timelineEl.getBoundingClientRect();
  if (!rect.width) return 0;
  return Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
}

function drawSelection(a, b) {
  const lo = Math.max(0, Math.min(1, Math.min(a, b)));
  const hi = Math.max(0, Math.min(1, Math.max(a, b)));
  tlSelection.style.display = "block";
  tlSelection.style.left = lo * 100 + "%";
  tlSelection.style.width = (hi - lo) * 100 + "%";
}

function bucketIndexAt(clientX) {
  const tl = state.timeline;
  if (!tl || !tl.buckets || !tl.buckets.length) return -1;
  const rect = timelineEl.getBoundingClientRect();
  if (!rect.width) return -1;
  const r = Math.max(
    0,
    Math.min(0.999999, (clientX - rect.left) / rect.width),
  );
  return Math.min(
    tl.buckets.length - 1,
    Math.floor(r * tl.buckets.length),
  );
}

function showHover(clientX) {
  const tl = state.timeline;
  const idx = bucketIndexAt(clientX);
  if (!tl || idx < 0) {
    hideHover();
    return;
  }

  const rect = timelineEl.getBoundingClientRect();
  const x = Math.max(0, Math.min(rect.width, clientX - rect.left));

  // Only touch the DOM when the bucket changes; positioning is one style write.
  if (idx !== hoverBucketIdx) {
    hoverBucketIdx = idx;
    const b = tl.buckets[idx];
    tlTip.innerHTML =
      `<span class="tl-tip-when">${fmtTs(b.t)} — ${fmtTs(b.t + tl.bucket)}</span>` +
      `<span class="tl-tip-total">${b.total.toLocaleString()} events</span>`;
    tlTip.style.display = "block";
    hoverTipW = tlTip.offsetWidth || 160;
    hoverTipH = tlTip.offsetHeight || 22;
  }

  tlTip.style.display = "block";
  tlCursor.style.display = "block";
  tlCursor.style.transform = `translateX(${x}px)`;
  const tipLeft = Math.max(
    4,
    Math.min(
      window.innerWidth - hoverTipW - 4,
      rect.left + x - hoverTipW / 2,
    ),
  );
  // Above the cursor (and the strip), clamped so it never leaves the viewport.
  const tipTop = Math.max(4, rect.top - hoverTipH - 8);
  tlTip.style.transform = `translate(${tipLeft}px, ${tipTop}px)`;
}

function hideHover() {
  hoverBucketIdx = -1;
  if (tlTip) tlTip.style.display = "none";
  if (tlCursor) tlCursor.style.display = "none";
}

// A native drag on the histogram steals the pointer and shows a ghost image.
timelineEl.addEventListener("dragstart", (e) => e.preventDefault());

timelineEl.addEventListener("pointerdown", (e) => {
  if (!state.timeline || e.button !== 0) return;
  e.preventDefault();
  hideHover();
  brushStartRatio = tlRatio(e.clientX);
  timelineEl.classList.add("brushing");
  timelineEl.setPointerCapture(e.pointerId);
  drawSelection(brushStartRatio, brushStartRatio);
});

timelineEl.addEventListener("pointermove", (e) => {
  if (brushStartRatio !== null) {
    drawSelection(brushStartRatio, tlRatio(e.clientX));
    return;
  }
  showHover(e.clientX);
});

timelineEl.addEventListener("pointerleave", () => {
  if (brushStartRatio === null) hideHover();
});

timelineEl.addEventListener("pointerup", (e) => {
  if (brushStartRatio === null) return;
  const endRatio = tlRatio(e.clientX);
  const lo = Math.min(brushStartRatio, endRatio);
  const hi = Math.max(brushStartRatio, endRatio);
  brushStartRatio = null;
  timelineEl.classList.remove("brushing");
  hideHover();

  if (hi - lo < 0.005) {
    clearTimeRange();
    return;
  }

  const tl = state.timeline;
  const span = tl.end - tl.start;
  state.timeFrom = Math.floor(tl.start + lo * span);
  state.timeTo = Math.ceil(tl.start + hi * span);
  updateTimeRangeUI();
  state.page = 1;
  loadEvents();
});

timelineEl.addEventListener("pointercancel", () => {
  brushStartRatio = null;
  timelineEl.classList.remove("brushing");
  hideHover();
});

// EVENTS LOAD
let eventsReqSeq = 0;
let eventsAbortCtrl = null;

function buildEventParams() {
  const qf = state.query ? state.query.filters : null;
  const eventIds =
    qf && qf.event_ids.length ? qf.event_ids.join(",") : state.eidFilter;
  const sources =
    qf && qf.sources.length ? qf.sources.join(",") : state.srcFilter;
  const notable =
    state.query && state.query.notable !== null
      ? state.query.notable
      : state.notableOnly;

  let levelParam = "";
  if (qf && qf.levels.length) levelParam = qf.levels.join(",");
  else if (state.noLevels) levelParam = "__none__";
  else levelParam = state.levelFilter.join(",");

  const params = new URLSearchParams({
    page: state.page,
    per_page: state.perPage,
    search: state.search,
    level: levelParam,
    event_id: eventIds,
    source: sources,
    notable: notable ? "1" : "0",
  });

  if (qf) {
    if (qf.computers.length)
      params.set("computer", qf.computers.join(","));
    if (qf.channels.length) params.set("channel", qf.channels.join(","));
    if (qf.users.length) params.set("user", qf.users.join(","));
    if (qf.ips.length) params.set("ip", qf.ips.join(","));
  }

  if (state.timeFrom != null && state.timeTo != null) {
    params.set("from", state.timeFrom);
    params.set("to", state.timeTo);
  }

  if (sortCol) {
    params.set("sort", sortCol);
    params.set("dir", sortDir === 1 ? "asc" : "desc");
  }

  return params;
}

async function loadEvents() {
  if (!state.sessionId) return;

  const params = buildEventParams();

  const tableWrap = document.getElementById("event-table-wrap");
  tableWrap.classList.add("is-loading");
  document.getElementById("tb-count").textContent = "Loading…";

  // Discard stale responses: abort the previous request and ignore out-of-order replies.
  const seq = ++eventsReqSeq;
  if (eventsAbortCtrl) eventsAbortCtrl.abort();
  const ctrl = new AbortController();
  eventsAbortCtrl = ctrl;

  let j;
  try {
    const r = await fetch(`/events/${state.sessionId}?${params}`, {
      signal: ctrl.signal,
    });
    j = await r.json();
    if (!r.ok || !Array.isArray(j.events)) {
      tableWrap.classList.remove("is-loading");
      document.getElementById("tb-count").textContent =
        j.error || "Session unavailable — reopen the file";
      return;
    }
  } catch (e) {
    if (ctrl.signal.aborted || seq !== eventsReqSeq) return;
    tableWrap.classList.remove("is-loading");
    document.getElementById("tb-count").textContent =
      "Failed to load events";
    return;
  }
  if (seq !== eventsReqSeq) return;

  tableWrap.classList.remove("is-loading");
  state.totalFiltered = j.total;
  state.totalPages = j.pages || 1;
  state.allEvents = j.events;

  renderTable(j.events);
  updatePagination();
  document.getElementById("tb-count").textContent =
    `${j.total.toLocaleString()} events`;

  const tbl = document.getElementById("event-table");
  const empty = document.getElementById("empty-state");
  if (j.events.length === 0) {
    tbl.style.display = "none";
    empty.style.display = "flex";
  } else {
    tbl.style.display = "";
    empty.style.display = "none";
  }
}

function renderTable(events) {
  const tbody = document.getElementById("event-tbody");
  tbody.innerHTML = "";
  events.forEach((ev) => {
    const tr = document.createElement("tr");
    tr.dataset.level = ev.level;
    if (ev.notable) tr.classList.add("notable");
    tr.innerHTML = `
<td><span class="lvl lvl-${ev.level}"><span class="lvl-dot lvl-dot-${ev.level}"></span>${ev.level}</span></td>
<td><span class="eid-val">${ev.event_id}</span></td>
<td class="c-time">${ev.time}</td>
<td class="c-source" title="${escHtml(ev.source)}">${escHtml(shortSource(ev.source))}</td>
<td data-col-cell="computer" class="c-computer" title="${escHtml(ev.computer || "")}">${escHtml(ev.computer || "—")}</td>
<td data-col-cell="channel" class="c-channel" title="${escHtml(ev.channel || "")}">${escHtml(ev.channel || "—")}</td>
<td class="c-message" title="${escHtml(ev.message)}">${escHtml(ev.message)}</td>
    `;
    tr.onclick = () => selectEvent(ev, tr);
    tbody.appendChild(tr);
  });
}

function shortSource(s) {
  if (!s) return "—";
  const parts = s.split("-");
  return parts.length > 2 ? parts.slice(-2).join("-") : s;
}

function escHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// DETAIL
async function selectEvent(ev, tr) {
  // highlight row
  document
    .querySelectorAll("#event-tbody tr")
    .forEach((r) => r.classList.remove("selected"));
  tr.classList.add("selected");
  state.selectedEvent = ev;

  // fetch full detail
  const r = await fetch(
    `/event_detail/${state.sessionId}/${ev.record_id}`,
  );
  const full = r.ok ? await r.json() : ev;
  state.selectedFull = full;
  renderDetail(full);
}

function switchTab(e, tab) {
  state.activeTab = tab;
  document
    .querySelectorAll(".dtab")
    .forEach((t) => t.classList.remove("active"));
  if (e && e.currentTarget) e.currentTarget.classList.add("active");
  if (state.selectedFull) renderDetail(state.selectedFull);
}

// ---- pivots: turn a detail value into a filter or a time window ----
const USER_PIVOT_KEYS = new Set(["targetusername", "subjectusername"]);
const IP_PIVOT_KEYS = new Set([
  "ipaddress",
  "sourceip",
  "destinationip",
  "clientaddress",
]);

function pivotBtn(token, label) {
  return (
    `<button type="button" class="pivot-btn" data-pivot="${escHtml(token)}" ` +
    `title="Pivot: ${escHtml(token)}">${label}</button>`
  );
}

function timePivotBtn(minutes) {
  return (
    `<button type="button" class="pivot-btn" data-pivot-minutes="${minutes}" ` +
    `title="Show events within ±${minutes} minutes of this event">±${minutes}m</button>`
  );
}

function dataPivot(key, value) {
  if (!value || value === "-") return "";
  const lk = key.toLowerCase();
  if (USER_PIVOT_KEYS.has(lk)) return pivotBtn(`user:"${value}"`, "user");
  if (IP_PIVOT_KEYS.has(lk)) return pivotBtn(`ip:"${value}"`, "ip");
  if (lk === "workstationname") return pivotBtn(`"${value}"`, "search");
  return "";
}

function pivotQuery(token) {
  const input = document.getElementById("search-input");
  if (input.value.includes(token)) return;
  input.value = (input.value.trim() + " " + token).trim();
  hideSuggestions();
  applyQuery();
}

function pivotTimeRange(minutes) {
  const ev = state.selectedFull || state.selectedEvent;
  if (!ev || ev.ts == null) return;
  state.timeFrom = ev.ts - minutes * 60;
  state.timeTo = ev.ts + minutes * 60;
  state.page = 1;
  updateTimeRangeUI();
  loadEvents();
}

document
  .getElementById("detail-content")
  .addEventListener("click", (e) => {
    const btn = e.target.closest("[data-pivot], [data-pivot-minutes]");
    if (!btn) return;
    if (btn.dataset.pivotMinutes) {
      pivotTimeRange(Number(btn.dataset.pivotMinutes));
      return;
    }
    pivotQuery(btn.dataset.pivot);
  });

// Logon session rows pivot into the main table, then close the overlay.
document
  .getElementById("sessions-body")
  .addEventListener("click", (e) => {
    const row = e.target.closest("[data-pivot]");
    if (!row) return;
    closeLogonSessions();
    pivotQuery(row.dataset.pivot);
  });

document
  .getElementById("sessions-overlay")
  .addEventListener("click", (e) => {
    if (e.target.id === "sessions-overlay") closeLogonSessions();
  });

document.addEventListener("keydown", (e) => {
  if (
    e.key === "Escape" &&
    document.getElementById("sessions-overlay").classList.contains("open")
  ) {
    closeLogonSessions();
  }
});

function renderDetail(ev) {
  const dc = document.getElementById("detail-content");
  if (state.activeTab === "general") {
    const notableBadge = ev.notable
      ? `<span class="notable-badge">NOTABLE</span>`
      : "";
    let dataRows = "";
    if (ev.data && Object.keys(ev.data).length > 0) {
      dataRows =
        `<div class="data-table">` +
        Object.entries(ev.data)
          .map(
            ([k, v]) =>
              `<div class="data-table-row"><div class="data-key">${escHtml(k)}</div><div class="data-val">${escHtml(v || "—")}${dataPivot(k, v)}</div></div>`,
          )
          .join("") +
        `</div>`;
    }
    const eidPivot = ev.event_id
      ? pivotBtn(`event_id:${ev.event_id}`, "filter")
      : "";
    const timePivot =
      ev.ts != null ? timePivotBtn(5) + timePivotBtn(30) : "";
    dc.innerHTML = `<div class="detail-general">
<div class="field-row"><span class="field-key">Event ID</span><span class="field-val">${ev.event_id}${notableBadge} ${eidPivot}</span></div>
<div class="field-row"><span class="field-key">Level</span><span class="field-val">${ev.level}</span></div>
<div class="field-row"><span class="field-key">Date and Time (UTC)</span><span class="field-val">${ev.time} ${timePivot}</span></div>
<div class="field-row"><span class="field-key">Source</span><span class="field-val">${escHtml(ev.source)} ${ev.source ? pivotBtn(`source:"${ev.source}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Channel</span><span class="field-val">${escHtml(ev.channel || "—")} ${ev.channel ? pivotBtn(`channel:"${ev.channel}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Computer</span><span class="field-val">${escHtml(ev.computer || "—")} ${ev.computer ? pivotBtn(`computer:"${ev.computer}"`, "filter") : ""}</span></div>
<div class="field-row"><span class="field-key">Task Category</span><span class="field-val">${escHtml(ev.task || "—")}</span></div>
<div class="field-row"><span class="field-key">Record ID</span><span class="field-val">${ev.record_id || "—"}</span></div>
<div class="field-row"><span class="field-key">Message</span><span class="field-val">${escHtml(ev.message)}</span></div>
${dataRows ? `<div class="field-row" style="align-items:start"><span class="field-key">Event Data</span><span class="field-val">${dataRows}</span></div>` : ""}
    </div>`;
  } else {
    const raw = ev.raw_xml || "XML not available";
    dc.innerHTML = `<div id="xml-view">${syntaxXml(raw)}</div>`;
  }
}

// ---- 4624 / 4634 logon session correlation ----
function fmtDuration(sec) {
  const s = Math.max(0, Math.round(sec || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${r}s`;
  return `${r}s`;
}

function openLogonSessions() {
  document.getElementById("sessions-overlay").classList.add("open");
  loadLogonSessions();
}

function closeLogonSessions() {
  document.getElementById("sessions-overlay").classList.remove("open");
}

function loadLogonSessions() {
  const dc = document.getElementById("sessions-body");
  if (!state.sessionId) {
    dc.innerHTML =
      '<div class="detail-empty">Open an .evtx file to build logon sessions.</div>';
    return;
  }
  if (state.logonSessions) {
    renderLogonSessions(state.logonSessions);
    return;
  }

  dc.innerHTML =
    '<div class="detail-empty">Pairing 4624 logons with 4634 logoffs…</div>';
  fetch(`/logon_sessions/${state.sessionId}`)
    .then(async (r) => {
      // A server started before this route existed answers with an HTML 404;
      // parse as text first so that shows a real message, not a JSON.parse error.
      const body = await r.text();
      let j;
      try {
        j = JSON.parse(body);
      } catch (e) {
        throw new Error(
          "the server did not return JSON — restart it (Ctrl+C, then ./run.sh)",
        );
      }
      if (!r.ok) throw new Error(j.error || "Session unavailable");
      return j;
    })
    .then((j) => {
      state.logonSessions = j;
      renderLogonSessions(j);
    })
    .catch((err) => {
      dc.innerHTML = `<div class="detail-empty">Could not load logon sessions: ${escHtml(err.message)}</div>`;
    });
}

function renderLogonSessions(j) {
  const dc = document.getElementById("sessions-body");
  const list = j.sessions || [];
  const summary =
    `${(j.paired || 0).toLocaleString()} paired · ${(j.open || 0).toLocaleString()} still open` +
    (j.truncated ? " · showing latest 1,000" : "");

  if (!list.length) {
    dc.innerHTML =
      `<div class="sess-summary">${summary}</div>` +
      '<div class="detail-empty">No 4624/4634 pairs found. Logoff events may be missing or use a different logon ID.</div>';
    return;
  }

  const rows = list
    .map((s) => {
      const user = escHtml(s.user || "—");
      const pivot = s.user
        ? ` data-pivot="${escHtml(`user:"${s.user}"`)}"`
        : "";
      return (
        `<tr class="sess-row"${pivot} title="Filter by ${user}">` +
        `<td>${user}</td>` +
        `<td>${escHtml(s.logon_id)}</td>` +
        `<td>${escHtml(s.logon_type || "—")}</td>` +
        `<td>${escHtml(s.computer || "—")}</td>` +
        `<td>${escHtml(s.ip || "—")}</td>` +
        `<td>${escHtml(s.start_time || "—")}</td>` +
        `<td>${escHtml(s.end_time || "—")}</td>` +
        `<td>${fmtDuration(s.duration)}</td>` +
        "</tr>"
      );
    })
    .join("");

  dc.innerHTML =
    `<div class="sess-summary">${summary} · click a row to filter by that user</div>` +
    '<div class="sess-wrap"><table class="sess-table"><thead><tr>' +
    "<th>User</th><th>Logon ID</th><th>Type</th><th>Computer</th><th>IP</th>" +
    "<th>Logon (UTC)</th><th>Logoff (UTC)</th><th>Duration</th>" +
    `</tr></thead><tbody>${rows}</tbody></table></div>`;
}

function syntaxXml(xml) {
  return escHtml(xml)
    .replace(/(&lt;\/?[\w:]+)/g, '<span class="xml-tag">$1</span>')
    .replace(/(&gt;)/g, '<span class="xml-tag">$1</span>')
    .replace(
      /([\w:]+)=&quot;([^&]*)&quot;/g,
      '<span class="xml-attr">$1</span>=<span class="xml-val">&quot;$2&quot;</span>',
    );
}

// FILTERS
function getCheckedLevels() {
  return [...document.querySelectorAll(".lvl-check:checked")].map(
    (c) => c.value,
  );
}

function syncLevelState() {
  state.levelFilter = getCheckedLevels();
  state.noLevels = state.levelFilter.length === 0;
}

// Level checkboxes apply immediately; Apply Filters stays for the other controls.
function onLevelCheckboxChange() {
  stripQueryKeys(["level"]);
  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;
  syncLevelState();
  renderQueryChips(parsed.chips);
  hideSuggestions();
  state.page = 1;
  loadEvents();
}

document.querySelectorAll(".lvl-check").forEach((cb) => {
  cb.addEventListener("change", onLevelCheckboxChange);
});

// QUERY SYNTAX
const LEVEL_ALIASES = {
  crit: "Critical",
  critical: "Critical",
  err: "Error",
  error: "Error",
  warn: "Warning",
  warning: "Warning",
  info: "Information",
  information: "Information",
  verb: "Verbose",
  verbose: "Verbose",
};

const QUERY_HELP = [
  ["level", "critical · error · warning · information · verbose"],
  ["event_id", "e.g. 4624, 4625"],
  ["source", "provider name"],
  ["computer", "hostname"],
  ["channel", "e.g. Security"],
  ["user", "TargetUserName / SubjectUserName"],
  ["ip", "IpAddress"],
  ["notable", "1 / 0"],
];

const QUERY_KEYS = new Set(QUERY_HELP.map(([k]) => k).concat(["eid"]));

function tokenizeQuery(text) {
  const tokens = [];
  const free = [];
  const re = /(\w+):(?:"([^"]*)"|(\S+))|"([^"]*)"|(\S+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[1]) {
      const key = m[1].toLowerCase();
      const value = m[2] !== undefined ? m[2] : m[3];
      if (QUERY_KEYS.has(key)) tokens.push({ key, value, raw: m[0] });
      else free.push(m[0]);
    } else if (m[4] !== undefined) {
      free.push(m[4]);
    } else {
      free.push(m[5]);
    }
  }
  return { tokens, free };
}

function parseQuery(text) {
  const { tokens, free } = tokenizeQuery(text);
  const filters = {
    levels: [],
    event_ids: [],
    sources: [],
    computers: [],
    channels: [],
    users: [],
    ips: [],
  };
  let notable = null;

  tokens.forEach((t) => {
    const key = t.key === "eid" ? "event_id" : t.key;
    if (key === "level") {
      t.value.split(",").forEach((v) => {
        const lv = LEVEL_ALIASES[v.trim().toLowerCase()];
        if (lv && !filters.levels.includes(lv)) filters.levels.push(lv);
      });
    } else if (key === "event_id") {
      t.value.split(",").forEach((v) => {
        v = v.trim();
        if (/^\d+$/.test(v) && !filters.event_ids.includes(v))
          filters.event_ids.push(v);
      });
    } else if (key === "notable") {
      notable = !/^(0|false|no)$/i.test(t.value);
    } else if (key === "source") filters.sources.push(t.value);
    else if (key === "computer") filters.computers.push(t.value);
    else if (key === "channel") filters.channels.push(t.value);
    else if (key === "user") filters.users.push(t.value);
    else if (key === "ip") filters.ips.push(t.value);
  });

  return { filters, freeText: free.join(" "), notable, chips: tokens };
}

function syncSidebarFromQuery(f) {
  if (f.levels.length) {
    document.querySelectorAll(".lvl-check").forEach((c) => {
      c.checked = f.levels.includes(c.value);
    });
  }
  if (f.event_ids.length)
    document.getElementById("eid-filter").value = f.event_ids[0];
  if (f.sources.length)
    document.getElementById("src-filter").value = f.sources[0];
}

function stripQueryKeys(keys) {
  const input = document.getElementById("search-input");
  input.value = input.value
    .replace(/(\w+):(?:"[^"]*"|\S+)/g, (m, k) =>
      keys.includes(k.toLowerCase()) ? "" : m,
    )
    .replace(/\s+/g, " ")
    .trim();
}

function renderQueryChips(chips) {
  const wrap = document.getElementById("query-chips");
  wrap.innerHTML = "";
  if (!chips || !chips.length) {
    wrap.style.display = "none";
    return;
  }
  wrap.style.display = "flex";
  chips.forEach((t) => {
    const chip = document.createElement("span");
    chip.className = "qchip";
    const label = document.createElement("span");
    label.textContent = `${t.key}:${t.value}`;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "×";
    btn.setAttribute("aria-label", `Remove filter ${t.key}:${t.value}`);
    btn.onclick = () => removeQueryToken(t.raw);
    chip.appendChild(label);
    chip.appendChild(btn);
    wrap.appendChild(chip);
  });
}

function removeQueryToken(raw) {
  const input = document.getElementById("search-input");
  const idx = input.value.indexOf(raw);
  if (idx >= 0) {
    input.value = (
      input.value.slice(0, idx) + input.value.slice(idx + raw.length)
    )
      .replace(/\s+/g, " ")
      .trim();
  }
  applyQuery();
}

function applyQuery() {
  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;

  syncSidebarFromQuery(parsed.filters);
  if (parsed.notable !== null) {
    document.getElementById("notable-filter").checked = parsed.notable;
  }

  // Keep the sidebar-derived fallback in sync with what is visible
  syncLevelState();
  state.eidFilter = document.getElementById("eid-filter").value.trim();
  state.srcFilter = document.getElementById("src-filter").value.trim();
  state.notableOnly = document.getElementById("notable-filter").checked;

  renderQueryChips(parsed.chips);
  state.page = 1;
  loadEvents();
}

function applyFilters() {
  // Explicit sidebar action wins: drop its tokens, keep the visible controls
  stripQueryKeys(["level", "event_id", "eid", "source"]);

  const parsed = parseQuery(
    document.getElementById("search-input").value,
  );
  state.query = parsed;
  state.search = parsed.freeText;
  renderQueryChips(parsed.chips);

  syncLevelState();
  state.eidFilter = document.getElementById("eid-filter").value.trim();
  state.srcFilter = document.getElementById("src-filter").value.trim();
  state.notableOnly = document.getElementById("notable-filter").checked;
  hideSuggestions();
  state.page = 1;
  loadEvents();
}

function debounceSearch() {
  clearTimeout(searchTimeout);
  searchTimeout = setTimeout(applyQuery, 350);
}

// AUTOCOMPLETE
let suggestItems = [];
let suggestIndex = -1;
let suggestRange = null;

function onSearchInput() {
  showSuggestions();
  debounceSearch();
}

function currentFragment() {
  const input = document.getElementById("search-input");
  const pos = input.selectionStart ?? input.value.length;
  const before = input.value.slice(0, pos);
  const m = before.match(/(\S*)$/);
  const frag = m ? m[1] : "";
  return { frag, start: pos - frag.length, end: pos };
}

function showSuggestions() {
  const box = document.getElementById("query-suggest");
  const { frag, start, end } = currentFragment();
  suggestRange = { start, end };

  if (!frag) {
    hideSuggestions();
    return;
  }

  let items = [];
  const kv = frag.match(/^(\w+):(.*)$/);

  if (kv) {
    const key = kv[1].toLowerCase();
    const q = kv[2].toLowerCase();
    if (key === "level") {
      const seen = new Set();
      items = Object.entries(LEVEL_ALIASES)
        .filter(([alias]) => alias.startsWith(q))
        .filter(([, lv]) => {
          if (seen.has(lv)) return false;
          seen.add(lv);
          return true;
        })
        .map(([alias, lv]) => ({
          label: `level:${alias}`,
          hint: lv,
          insert: `level:${alias}`,
        }));
    } else if (key === "source" && state.summaryData) {
      items = state.summaryData.top_sources
        .map(([s]) => s)
        .filter((s) => s.toLowerCase().includes(q))
        .slice(0, 8)
        .map((s) => ({
          label: `source:"${s}"`,
          insert: `source:"${s}"`,
        }));
    } else if (key === "event_id" && state.summaryData) {
      items = (state.summaryData.top_event_ids || [])
        .filter(
          (x) =>
            String(x.id).startsWith(q) ||
            (x.label || "").toLowerCase().includes(q),
        )
        .slice(0, 8)
        .map((x) => ({
          label: `event_id:${x.id}`,
          hint: x.label,
          insert: `event_id:${x.id}`,
        }));
    }
  } else {
    items = QUERY_HELP.filter(([k]) =>
      k.startsWith(frag.toLowerCase()),
    ).map(([k, hint]) => ({ label: `${k}:`, hint, insert: `${k}:` }));
  }

  if (!items.length) {
    hideSuggestions();
    return;
  }

  suggestItems = items;
  suggestIndex = -1;
  box.innerHTML = "";
  items.forEach((it) => {
    const el = document.createElement("div");
    el.className = "qs-item";
    const lab = document.createElement("span");
    lab.className = "qs-label";
    lab.textContent = it.label;
    el.appendChild(lab);
    if (it.hint) {
      const h = document.createElement("span");
      h.className = "qs-hint";
      h.textContent = it.hint;
      el.appendChild(h);
    }
    el.addEventListener("mousedown", (ev) => {
      ev.preventDefault();
      applySuggestion(it);
    });
    box.appendChild(el);
  });
  box.style.display = "block";
}

function hideSuggestions() {
  const box = document.getElementById("query-suggest");
  if (box) box.style.display = "none";
  suggestItems = [];
  suggestIndex = -1;
}

function hideSuggestionsSoon() {
  setTimeout(hideSuggestions, 120);
}

function applySuggestion(it) {
  const input = document.getElementById("search-input");
  if (!suggestRange) return;
  const v = input.value;
  input.value =
    v.slice(0, suggestRange.start) +
    it.insert +
    " " +
    v.slice(suggestRange.end);
  const pos = suggestRange.start + it.insert.length + 1;
  input.focus();
  input.setSelectionRange(pos, pos);
  hideSuggestions();
  applyQuery();
}

function onSearchKeydown(e) {
  const box = document.getElementById("query-suggest");
  if (!box || box.style.display === "none" || !suggestItems.length)
    return;
  if (e.key === "ArrowDown") {
    e.preventDefault();
    suggestIndex = (suggestIndex + 1) % suggestItems.length;
    highlightSuggestion();
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    suggestIndex =
      (suggestIndex - 1 + suggestItems.length) % suggestItems.length;
    highlightSuggestion();
  } else if (e.key === "Enter" && suggestIndex >= 0) {
    e.preventDefault();
    applySuggestion(suggestItems[suggestIndex]);
  } else if (e.key === "Escape") {
    hideSuggestions();
  }
}

function highlightSuggestion() {
  [...document.querySelectorAll(".qs-item")].forEach((el, i) => {
    el.classList.toggle("active", i === suggestIndex);
  });
}

// SORT (server-side across the whole filtered result set)
// Only Level and Date/Time are sortable. The default order is record order
// (oldest first), so the first Date/Time click goes newest-first to be visible.
const SORT_COLS = ["level", "time"];
const SORT_FIRST_DIR = { level: 1, time: -1 };
let sortCol = "",
  sortDir = 1;

function sortBy(col) {
  if (!SORT_COLS.includes(col)) return;
  if (sortCol === col) sortDir *= -1;
  else {
    sortCol = col;
    sortDir = SORT_FIRST_DIR[col] || 1;
  }
  state.page = 1;
  updateSortIndicators();
  loadEvents();
}

function updateSortIndicators() {
  document.querySelectorAll("thead th[data-col]").forEach((th) => {
    const active = th.dataset.col === sortCol;
    th.classList.toggle("sorted", active);
    const arrow = th.querySelector(".sort-arrow");
    if (arrow)
      arrow.textContent = active ? (sortDir === 1 ? "↑" : "↓") : "↕";
    if (active) {
      th.setAttribute(
        "aria-sort",
        sortDir === 1 ? "ascending" : "descending",
      );
    } else {
      th.removeAttribute("aria-sort");
    }
  });
}

// DETAIL PANEL RESIZE
const splitter = document.getElementById("detail-splitter");
const detailPanel = document.getElementById("detail-panel");
let isDragging = false;

function detailMaxHeight() {
  return Math.min(window.innerHeight * 0.72, window.innerHeight - 200);
}

function setDetailHeight(h) {
  h = Math.max(160, Math.min(h, detailMaxHeight()));
  detailPanel.classList.remove("collapsed");
  document.documentElement.style.setProperty("--detail-h", h + "px");
  localStorage.setItem("evtxDetailH", String(Math.round(h)));
  return h;
}

(function restoreDetailHeight() {
  const saved = parseInt(localStorage.getItem("evtxDetailH") || "", 10);
  if (!isNaN(saved)) {
    const h = Math.max(160, Math.min(saved, detailMaxHeight()));
    document.documentElement.style.setProperty("--detail-h", h + "px");
  }
})();

splitter.addEventListener("pointerdown", (e) => {
  isDragging = true;
  splitter.classList.add("dragging");
  splitter.setPointerCapture(e.pointerId);
  document.body.style.userSelect = "none";
  document.body.style.cursor = "row-resize";
});

splitter.addEventListener("pointermove", (e) => {
  if (!isDragging) return;
  setDetailHeight(window.innerHeight - e.clientY);
});

function endDrag() {
  if (!isDragging) return;
  isDragging = false;
  splitter.classList.remove("dragging");
  document.body.style.userSelect = "";
  document.body.style.cursor = "";
}
splitter.addEventListener("pointerup", endDrag);
splitter.addEventListener("pointercancel", endDrag);

splitter.addEventListener("dblclick", () => {
  if (detailPanel.classList.contains("collapsed")) {
    const saved = parseInt(
      localStorage.getItem("evtxDetailH") || "300",
      10,
    );
    detailPanel.classList.remove("collapsed");
    document.documentElement.style.setProperty(
      "--detail-h",
      saved + "px",
    );
  } else {
    detailPanel.classList.add("collapsed");
  }
});

splitter.addEventListener("keydown", (e) => {
  if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    e.preventDefault();
    const cur = detailPanel.classList.contains("collapsed")
      ? 160
      : detailPanel.getBoundingClientRect().height;
    setDetailHeight(cur + (e.key === "ArrowUp" ? 24 : -24));
  }
});

// PAGINATION
function updatePagination() {
  document.getElementById("pg-info").textContent =
    `Page ${state.page} / ${state.totalPages}`;
  const jump = document.getElementById("pg-jump");
  jump.max = state.totalPages;
  jump.disabled = state.totalPages <= 1;
  document.getElementById("pg-first").disabled = state.page <= 1;
  document.getElementById("pg-prev").disabled = state.page <= 1;
  document.getElementById("pg-next").disabled =
    state.page >= state.totalPages;
  document.getElementById("pg-last").disabled =
    state.page >= state.totalPages;
}

function goPage(p) {
  if (!Number.isFinite(p)) return;
  p = Math.max(1, Math.min(p, state.totalPages));
  if (p === state.page) return;
  state.page = p;
  loadEvents();
}

// EXPORT CSV (whole filtered result set, streamed by the server)
function exportCSV() {
  if (!state.sessionId || state.totalFiltered === 0) return;
  const params = buildEventParams();
  params.delete("page");
  params.delete("per_page");
  window.location.href = `/export/${state.sessionId}?${params.toString()}`;
}

// VOLUME GRAPH visibility
const TL_VIS_KEY = "evtxVolumeVisible";
let volumeVisible = true;

function loadVolumePref() {
  try {
    const saved = localStorage.getItem(TL_VIS_KEY);
    if (saved !== null) volumeVisible = saved === "1";
  } catch (e) {
    /* ignore malformed prefs */
  }
  const cb = document.getElementById("tl-toggle");
  if (cb) cb.checked = volumeVisible;
}

function applyVolumeVisibility() {
  const panel = document.getElementById("timeline-panel");
  const hasData = !!(
    state.timeline &&
    state.timeline.buckets &&
    state.timeline.buckets.length
  );
  panel.style.display = volumeVisible && hasData ? "" : "none";

  const btn = document.getElementById("tl-btn");
  if (btn) btn.classList.toggle("muted", !volumeVisible);

  syncRangeBar();
}

// When the graph is hidden an active time range has nowhere to show its
// "Reset range" control, so surface a compact strip instead.
function syncRangeBar() {
  const bar = document.getElementById("range-bar");
  const label = document.getElementById("range-bar-label");
  if (!bar) return;
  const active =
    !volumeVisible && state.timeFrom != null && state.timeTo != null;
  if (!active) {
    bar.style.display = "none";
    return;
  }
  label.textContent = `${fmtTs(state.timeFrom)} → ${fmtTs(state.timeTo)}`;
  bar.style.display = "flex";
}

function toggleVolumeMenu(e) {
  e.stopPropagation();
  const menu = document.getElementById("tl-menu");
  const open = menu.style.display !== "block";
  menu.style.display = open ? "block" : "none";
  document
    .getElementById("tl-btn")
    .setAttribute("aria-expanded", open ? "true" : "false");
}

document.getElementById("tl-toggle").addEventListener("change", (ev) => {
  volumeVisible = ev.target.checked;
  try {
    localStorage.setItem(TL_VIS_KEY, volumeVisible ? "1" : "0");
  } catch (e) {
    /* ignore */
  }
  applyVolumeVisibility();
  const menu = document.getElementById("tl-menu");
  if (menu) menu.style.display = "none";
  document
    .getElementById("tl-btn")
    .setAttribute("aria-expanded", "false");
});

// COLUMNS
const COL_PREFS_KEY = "evtxColumns";
let visibleColumns = { computer: true, channel: true };

function loadColumnPrefs() {
  try {
    const saved = JSON.parse(localStorage.getItem(COL_PREFS_KEY) || "{}");
    Object.keys(visibleColumns).forEach((k) => {
      if (typeof saved[k] === "boolean") visibleColumns[k] = saved[k];
    });
  } catch (e) {
    /* ignore malformed prefs */
  }
}

function applyColumnVisibility() {
  const table = document.getElementById("event-table");
  Object.entries(visibleColumns).forEach(([col, visible]) => {
    table.classList.toggle("hide-" + col, !visible);
  });
  document
    .querySelectorAll("#col-menu input[data-col-toggle]")
    .forEach((cb) => {
      cb.checked = !!visibleColumns[cb.dataset.colToggle];
    });
}

function toggleColumnMenu(e) {
  e.stopPropagation();
  const menu = document.getElementById("col-menu");
  const open = menu.style.display !== "block";
  menu.style.display = open ? "block" : "none";
  document
    .getElementById("col-btn")
    .setAttribute("aria-expanded", open ? "true" : "false");
}

document
  .querySelectorAll("#col-menu input[data-col-toggle]")
  .forEach((cb) => {
    cb.addEventListener("change", () => {
      visibleColumns[cb.dataset.colToggle] = cb.checked;
      localStorage.setItem(COL_PREFS_KEY, JSON.stringify(visibleColumns));
      applyColumnVisibility();
    });
  });

document.addEventListener("click", (e) => {
  if (!e.target.closest("#col-menu-wrap")) {
    const menu = document.getElementById("col-menu");
    if (menu) {
      menu.style.display = "none";
      document
        .getElementById("col-btn")
        .setAttribute("aria-expanded", "false");
    }
  }
  if (!e.target.closest("#tl-menu-wrap")) {
    const menu = document.getElementById("tl-menu");
    if (menu) {
      menu.style.display = "none";
      document
        .getElementById("tl-btn")
        .setAttribute("aria-expanded", "false");
    }
  }
});

// ---- MCP server control ----
let mcpState = {
  enabled: false,
  url: "",
  token_masked: "",
  tool_count: 9,
  blocked_reason: null,
};
let mcpToken = ""; // full token, memory only: set by enable/rotate
let mcpRevealed = false;
let mcpTab = "opencode";

async function loadMcpStatus() {
  try {
    const r = await fetch("/api/mcp/status", { cache: "no-store" });
    if (r.ok) mcpState = await r.json();
  } catch (e) {
    /* server unreachable; keep the last known state */
  }
  renderMcpState();
}

// Returns { text, path, cli? } for the selected client. Shapes follow each
// client's current docs (OpenCode v2 uses mcp.servers, not mcp.<name>).
function mcpSnippet() {
  const url =
    mcpState.url || `http://127.0.0.1:${location.port || 5000}/mcp`;
  const token = mcpToken || "<token>";
  const auth = `Bearer ${token}`;
  if (mcpTab === "claudecode") {
    return {
      path: "~/.mcp.json (project) or ~/.claude.json (user)",
      text: JSON.stringify(
        {
          mcpServers: {
            "evtx-viewer": {
              type: "http",
              url,
              headers: { Authorization: auth },
            },
          },
        },
        null,
        2,
      ),
      cli: `claude mcp add --transport http evtx-viewer ${url} --header "Authorization: ${auth}"`,
    };
  }
  if (mcpTab === "claude") {
    return {
      path: "claude_desktop_config.json — bridge via npx mcp-remote (works on every build)",
      text: JSON.stringify(
        {
          mcpServers: {
            "evtx-viewer": {
              command: "npx",
              args: ["-y", "mcp-remote", url, "--header", `Authorization: ${auth}`],
            },
          },
        },
        null,
        2,
      ),
    };
  }
  if (mcpTab === "openclaw") {
    return {
      path: "~/.openclaw/openclaw.json",
      text: JSON.stringify(
        {
          mcp: {
            servers: {
              "evtx-viewer": {
                transport: "streamable-http",
                url,
                headers: { Authorization: auth },
              },
            },
          },
        },
        null,
        2,
      ),
      cli: `openclaw mcp add evtx-viewer --url ${url.replace(/^https?:\/\//, "")} --transport streamable-http`,
    };
  }
  if (mcpTab === "codex") {
    return {
      path: "~/.codex/config.toml (or project .codex/config.toml)",
      text:
        `[mcp_servers.evtx-viewer]\n` +
        `url = "${url}"\n` +
        `http_headers = { Authorization = "${auth}" }\n`,
    };
  }
  return {
    path: "opencode.json (project) or ~/.config/opencode/opencode.json",
    text: JSON.stringify(
      {
        mcp: {
          servers: {
            "evtx-viewer": {
              type: "remote",
              url,
              headers: { Authorization: auth },
            },
          },
        },
      },
      null,
      2,
    ),
    cli: `opencode mcp add evtx-viewer --url ${url} --header "Authorization=${auth}"`,
  };
}

function renderMcpState() {
  const btn = document.getElementById("mcp-btn");
  if (!btn) return;
  const on = !!mcpState.enabled;
  const blocked = mcpState.blocked_reason;
  btn.classList.toggle("on", on);
  btn.classList.toggle("blocked", !!blocked);
  btn.setAttribute("aria-pressed", on ? "true" : "false");
  document.getElementById("mcp-state").textContent = on
    ? "MCP on"
    : "MCP off";
  btn.title = blocked
    ? "MCP is unavailable on a non-loopback bind address (EVTX_MCP_ALLOW_REMOTE=1 overrides)"
    : on
      ? "MCP server is on — click to turn it off"
      : "MCP server is off — click to turn it on";

  const status = document.getElementById("mcp-panel-status");
  if (status) {
    status.textContent = blocked
      ? `blocked (${blocked})`
      : on
        ? "on — agents can connect"
        : "off";
  }
  const switchEl = document.getElementById("mcp-switch");
  if (switchEl) switchEl.checked = on;
  const endpoint = document.getElementById("mcp-endpoint");
  if (endpoint) endpoint.textContent = mcpState.url || "—";
  const tokenEl = document.getElementById("mcp-token");
  if (tokenEl) {
    tokenEl.textContent =
      (mcpRevealed && mcpToken) || mcpState.token_masked || "—";
  }
  const revealBtn = document.getElementById("mcp-reveal-btn");
  if (revealBtn) revealBtn.textContent = mcpRevealed ? "Hide" : "Reveal";
  const snippet = mcpSnippet();
  const snippetEl = document.getElementById("mcp-snippet");
  if (snippetEl) snippetEl.textContent = snippet.text;
  const hintEl = document.getElementById("mcp-snippet-hint");
  if (hintEl) {
    hintEl.textContent =
      "File: " + snippet.path + (snippet.cli ? " · or: " + snippet.cli : "");
  }
}

async function toggleMcp() {
  if (mcpState.blocked_reason) {
    openMcpPanel();
    return;
  }
  const enable = !mcpState.enabled;
  try {
    const r = await fetch(enable ? "/api/mcp/enable" : "/api/mcp/disable", {
      method: "POST",
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "MCP request failed");
      return;
    }
    mcpToken = enable ? body.token || "" : "";
    mcpRevealed = false;
    await loadMcpStatus();
    if (enable) openMcpPanel();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

function onMcpSwitch(checked) {
  if (checked !== !!mcpState.enabled) toggleMcp();
}

async function rotateMcpToken() {
  try {
    const r = await fetch("/api/mcp/rotate", { method: "POST" });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "Token rotation failed");
      return;
    }
    mcpToken = body.token || "";
    mcpRevealed = false;
    await loadMcpStatus();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

async function revealMcpToken() {
  if (mcpToken && mcpRevealed) {
    mcpRevealed = false;
    renderMcpState();
    return;
  }
  try {
    const r = await fetch("/api/mcp/reveal", { method: "POST" });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      alert(body.error || "Reveal failed");
      return;
    }
    mcpToken = body.token || "";
    mcpRevealed = !!mcpToken;
    renderMcpState();
  } catch (e) {
    alert("Cannot reach the server");
  }
}

async function copyMcpToken() {
  if (!mcpToken) await revealMcpToken();
  const value = mcpToken;
  const out = document.getElementById("mcp-copy-out");
  if (!value) {
    if (out) out.textContent = "Nothing to copy — enable MCP first";
    return;
  }
  try {
    await navigator.clipboard.writeText(value);
    if (out) out.textContent = "Token copied";
  } catch (e) {
    if (out) out.textContent = "Copy failed — reveal and select it";
  }
}

async function copyMcpSnippet() {
  const out = document.getElementById("mcp-copy-out");
  try {
    await navigator.clipboard.writeText(mcpSnippet().text);
    if (out) out.textContent = "Config copied";
  } catch (e) {
    if (out) out.textContent = "Copy failed — select it manually";
  }
}

async function testMcp() {
  const out = document.getElementById("mcp-test-out");
  if (!out) return;
  if (!mcpToken) await revealMcpToken();
  if (!mcpToken) {
    out.textContent = "Enable MCP first, then test";
    return;
  }
  out.textContent = "Testing…";
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 6000);
  try {
    const r = await fetch("/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${mcpToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "evtx-viewer-ui", version: "1" },
        },
      }),
      signal: ctl.signal,
    });
    out.textContent = r.ok
      ? `OK — HTTP ${r.status}`
      : `Failed — HTTP ${r.status}`;
  } catch (e) {
    out.textContent =
      "Failed — " + (e.name === "AbortError" ? "timeout" : "network error");
  } finally {
    clearTimeout(timer);
    ctl.abort();
  }
}

function openMcpPanel() {
  document.getElementById("mcp-overlay").classList.add("open");
  renderMcpState();
  loadMcpStatus();
}

function closeMcpPanel() {
  document.getElementById("mcp-overlay").classList.remove("open");
}

function selectMcpTab(tab) {
  mcpTab = tab;
  document.querySelectorAll("[data-mcp-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mcpTab === tab);
  });
  renderMcpState();
}

document.getElementById("mcp-overlay").addEventListener("click", (e) => {
  if (e.target.id === "mcp-overlay") closeMcpPanel();
});

document.addEventListener("keydown", (e) => {
  if (
    e.key === "Escape" &&
    document.getElementById("mcp-overlay").classList.contains("open")
  ) {
    closeMcpPanel();
  }
});

// INIT
loadMcpStatus();
loadColumnPrefs();
applyColumnVisibility();
loadVolumePref();
applyVolumeVisibility();
updateSortIndicators();
document.getElementById("upload-overlay").style.display = "flex";
