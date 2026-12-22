"use strict";

/*
 * AI Storage Triage review console.
 *
 * Safety rule for this file: filenames, paths, LLM reasons, and batch ids are
 * untrusted data. They are only ever assigned through textContent or used as
 * text nodes. No markup sinks are used anywhere in this file.
 */

const VERDICTS = new Set(["keep", "quarantine", "review", "unassigned"]);
const BADGE_KINDS = new Set([
  "keep",
  "review",
  "quarantine",
  "unassigned",
  "neutral",
  "applied",
]);
const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];
const PAGE_SIZE = 25;

const state = {
  page: 1,
  totalPages: 0,
  total: 0,
  summary: null,
  drivesKey: "",
  categoriesKey: "",
  lastQueue: null,
  selected: new Map(),
  preview: null,
};

const els = {
  dbName: document.getElementById("db-name"),
  statusDot: document.getElementById("status-dot"),
  statusText: document.getElementById("status-text"),
  refresh: document.getElementById("refresh"),
  summaryCards: document.getElementById("summary-cards"),
  summarySplit: document.getElementById("summary-split"),
  summaryRoute: document.getElementById("summary-route"),
  queue: document.getElementById("queue"),
  queueCount: document.getElementById("queue-count"),
  filters: document.getElementById("filters"),
  filterVerdict: document.getElementById("filter-verdict"),
  filterDrive: document.getElementById("filter-drive"),
  filterCategory: document.getElementById("filter-category"),
  filterMin: document.getElementById("filter-min"),
  filterMax: document.getElementById("filter-max"),
  filterSearch: document.getElementById("filter-search"),
  filterReset: document.getElementById("filter-reset"),
  pagePrev: document.getElementById("page-prev"),
  pageNext: document.getElementById("page-next"),
  pageLabel: document.getElementById("page-label"),
  bulkCount: document.getElementById("bulk-count"),
  bulkKeep: document.getElementById("bulk-keep"),
  bulkQuarantine: document.getElementById("bulk-quarantine"),
  bulkReview: document.getElementById("bulk-review"),
  bulkClear: document.getElementById("bulk-clear"),
  previewGroup: document.getElementById("preview-group"),
  previewRefresh: document.getElementById("preview-refresh"),
  previewMeta: document.getElementById("preview-meta"),
  previewBuckets: document.getElementById("preview-buckets"),
  previewGroups: document.getElementById("preview-groups"),
  batches: document.getElementById("batches"),
  batchesRefresh: document.getElementById("batches-refresh"),
  toast: document.getElementById("toast"),
};

let searchTimer = null;
let toastTimer = null;

/* ------------------------------------------------------------------ */
/* DOM helpers                                                         */
/* ------------------------------------------------------------------ */

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function append(parent, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined) {
      continue;
    }
    parent.appendChild(
      typeof child === "string" ? document.createTextNode(child) : child,
    );
  }
  return parent;
}

function clear(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function badge(kind, text) {
  const safeKind = BADGE_KINDS.has(kind) ? kind : "neutral";
  return element("span", `badge badge--${safeKind}`, text);
}

function actionButton(label, className, handler, disabled) {
  const button = element("button", `button ${className}`, label);
  button.type = "button";
  button.disabled = Boolean(disabled);
  button.addEventListener("click", handler);
  return button;
}

function guard(task) {
  return async (event) => {
    const button = event && event.currentTarget ? event.currentTarget : null;
    if (button && button.tagName === "BUTTON") {
      button.disabled = true;
    }
    try {
      await task();
    } catch (error) {
      setStatus("error", "Request failed");
      showToast(error && error.message ? error.message : "Request failed", "error");
    } finally {
      if (button && button.isConnected) {
        button.disabled = false;
      }
    }
  };
}

/* ------------------------------------------------------------------ */
/* Formatting                                                          */
/* ------------------------------------------------------------------ */

function formatBytes(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) {
    return "—";
  }
  let size = number;
  let unit = 0;
  while (size >= 1024 && unit < BYTE_UNITS.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const digits = unit === 0 || size >= 100 ? 0 : size >= 10 ? 1 : 2;
  return `${size.toFixed(digits)} ${BYTE_UNITS[unit]}`;
}

function formatNumber(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) {
    return "—";
  }
  return new Intl.NumberFormat().format(number);
}

function formatPercent(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) {
    return "—";
  }
  return `${Math.round(Math.max(0, Math.min(1, number)) * 100)}%`;
}

function formatAge(days) {
  if (days === null || days === undefined || !Number.isFinite(Number(days))) {
    return "age unknown";
  }
  const value = Number(days);
  if (value < 1) {
    return "today";
  }
  if (value < 60) {
    return `${Math.round(value)} days old`;
  }
  if (value < 730) {
    return `${(value / 365).toFixed(1)} years old`;
  }
  return `${Math.round(value / 365)} years old`;
}

function formatDate(value) {
  if (!value) {
    return "unknown";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toLocaleString();
}

function sourceLabel(source) {
  if (source === "llm") {
    return "LLM reason";
  }
  if (source === "operator") {
    return "Operator note";
  }
  return "Rule reason";
}

/* ------------------------------------------------------------------ */
/* Status and toast                                                    */
/* ------------------------------------------------------------------ */

function setStatus(kind, text) {
  if (els.statusDot) {
    els.statusDot.className =
      kind === "ok"
        ? "status-dot status-dot--ok"
        : kind === "error"
          ? "status-dot status-dot--error"
          : "status-dot";
  }
  if (els.statusText) {
    els.statusText.textContent = text;
  }
}

function showToast(message, kind) {
  if (!els.toast) {
    return;
  }
  clear(els.toast);
  els.toast.textContent = String(message);
  els.toast.className =
    kind === "error" ? "toast toast--error" : kind === "ok" ? "toast toast--ok" : "toast";
  els.toast.hidden = false;
  if (toastTimer) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    els.toast.hidden = true;
  }, 6000);
}

/* ------------------------------------------------------------------ */
/* API                                                                 */
/* ------------------------------------------------------------------ */

async function api(path, options) {
  const settings = options || {};
  const headers = { Accept: "application/json" };
  if (settings.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, {
    method: settings.method || "GET",
    headers,
    body: settings.body === undefined ? undefined : JSON.stringify(settings.body),
    cache: "no-store",
    credentials: "same-origin",
  });
  const contentType = response.headers.get("content-type") || "";
  let payload = null;
  if (contentType.indexOf("application/json") !== -1) {
    payload = await response.json();
  }
  if (!response.ok) {
    const errorName = payload && payload.error ? payload.error : `HTTP ${response.status}`;
    const detail = payload && payload.detail ? `: ${payload.detail}` : "";
    const error = new Error(`${errorName}${detail}`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

/* ------------------------------------------------------------------ */
/* Summary                                                             */
/* ------------------------------------------------------------------ */

function summaryCard(label, value, hint, accent) {
  const card = element(
    "div",
    accent ? "summary-card summary-card--accent" : "summary-card",
  );
  append(
    card,
    element("p", "summary-card__label", label),
    element("p", "summary-card__value", value),
    element("p", "summary-card__hint", hint),
  );
  return card;
}

function splitCard(title, rows, emptyText) {
  const card = element("div", "split-card");
  card.appendChild(element("h3", null, title));
  const list = element("div", "mini-list");
  if (!rows.length) {
    list.appendChild(element("p", "muted", emptyText));
  } else {
    const highest = Math.max(1, ...rows.map((row) => row.value));
    for (const row of rows) {
      const line = element("div", "mini-row");
      const bar = element("div", "mini-row__bar");
      const fill = element("span", "mini-row__fill");
      fill.style.width = `${Math.round((row.value / highest) * 100)}%`;
      bar.appendChild(fill);
      append(
        line,
        element("span", "mini-row__label", row.label),
        element("span", "mini-row__value", row.display),
        bar,
      );
      list.appendChild(line);
    }
  }
  card.appendChild(list);
  return card;
}

function renderSummary(data) {
  state.summary = data;
  const totals = data.totals || {};
  clear(els.summaryCards);
  append(
    els.summaryCards,
    summaryCard("Active files", formatNumber(totals.active_files), "indexed and not missing"),
    summaryCard("Scanned", formatBytes(totals.scanned_bytes), "active file bytes"),
    summaryCard(
      "Reclaimable",
      formatBytes(totals.reclaimable_bytes),
      "duplicate copies above one",
      true,
    ),
    summaryCard(
      "Quarantined",
      formatBytes(totals.quarantined_bytes),
      `${formatNumber(totals.quarantined_files)} files restorable`,
    ),
    summaryCard(
      "Pending review",
      formatNumber(totals.pending_review),
      "waiting for a human",
    ),
    summaryCard("Decisions", formatNumber(totals.decisions), "rule, LLM, and operator"),
  );

  const verdictOrder = ["review", "quarantine", "keep", "unassigned"];
  const verdictRows = verdictOrder.map((verdict) => ({
    label: verdict,
    value: Number((data.by_verdict || {})[verdict] || 0),
    display: formatNumber((data.by_verdict || {})[verdict] || 0),
  }));
  const categoryRows = Object.entries(data.by_category || {}).map(([key, value]) => ({
    label: key,
    value: Number(value) || 0,
    display: formatNumber(value),
  }));
  const driveRows = (data.by_drive || []).map((row) => ({
    label: `Drive ${row.drive}`,
    value: Number(row.bytes) || 0,
    display: formatBytes(row.bytes),
  }));

  clear(els.summarySplit);
  append(
    els.summarySplit,
    splitCard("Verdicts", verdictRows, "No decisions yet."),
    splitCard("Categories", categoryRows, "No categories yet."),
    splitCard("Bytes by drive", driveRows, "No active files yet."),
  );

  const latest = data.latest_scan;
  if (latest) {
    els.summaryRoute.textContent = `Run #${latest.run_id} · ${latest.status} · ${
      latest.finished_at ? formatDate(latest.finished_at) : formatDate(latest.started_at)
    } · ${formatNumber(latest.files_scanned)} files / ${formatBytes(latest.bytes_scanned)}`;
  } else {
    els.summaryRoute.textContent = "No inventory pass yet.";
  }

  updateFilterOptions(data);
}

function fillSelect(select, values, placeholder) {
  const previous = select.value;
  clear(select);
  const all = element("option", null, placeholder);
  all.value = "";
  select.appendChild(all);
  for (const value of values) {
    const option = element("option", null, value);
    option.value = value;
    select.appendChild(option);
  }
  if (values.indexOf(previous) !== -1) {
    select.value = previous;
  } else {
    select.value = "";
  }
}

function updateFilterOptions(data) {
  const drives = (data.by_drive || []).map((row) => row.drive).filter(Boolean);
  const drivesKey = drives.join("|");
  if (drivesKey !== state.drivesKey) {
    state.drivesKey = drivesKey;
    fillSelect(els.filterDrive, drives, "All drives");
  }
  const categories = Object.keys(data.by_category || {});
  const categoriesKey = categories.join("|");
  if (categoriesKey !== state.categoriesKey) {
    state.categoriesKey = categoriesKey;
    fillSelect(els.filterCategory, categories, "All categories");
  }
}

/* ------------------------------------------------------------------ */
/* Queue                                                               */
/* ------------------------------------------------------------------ */

function renderBadges(item) {
  const badges = element("div", "badges");
  const verdict = VERDICTS.has(item.verdict) ? item.verdict : "unassigned";
  badges.appendChild(badge(verdict, item.verdict || "unassigned"));
  badges.appendChild(badge("neutral", `${formatPercent(item.confidence)} confidence`));
  if (item.category) {
    badges.appendChild(badge("neutral", item.category));
  }
  badges.appendChild(badge("neutral", item.decision_source || "source"));
  if (item.decision_status && item.decision_status !== "pending") {
    badges.appendChild(
      badge(
        item.decision_status === "applied" ? "applied" : "neutral",
        item.decision_status,
      ),
    );
  }
  if (item.file_status && item.file_status !== "active") {
    badges.appendChild(badge("unassigned", `file ${item.file_status}`));
  }
  return badges;
}

function renderDuplicateGroup(group) {
  const copies = Array.isArray(group.copies) ? group.copies : [];
  if (!copies.length) {
    return null;
  }
  const details = element("details", "duplicates");
  const kept = copies.filter((copy) => copy.kept).length;
  const summary = element(
    "summary",
    null,
    `Compare ${copies.length} copies · ${formatBytes(group.reclaimable_bytes)} reclaimable · ${
      kept ? `${kept} canonical` : "no canonical copy"
    }`,
  );
  const grid = element("div", "duplicate-grid");
  for (const copy of copies) {
    const card = element(
      "article",
      copy.kept ? "duplicate-copy duplicate-copy--kept" : "duplicate-copy",
    );
    const badges = element("div", "badges");
    badges.appendChild(badge(VERDICTS.has(copy.verdict) ? copy.verdict : "unassigned", copy.verdict));
    if (copy.kept) {
      badges.appendChild(badge("keep", "canonical"));
    }
    badges.appendChild(badge("neutral", formatBytes(copy.size_bytes)));
    badges.appendChild(badge("neutral", `Drive ${copy.drive || "?"}`));
    append(
      card,
      element("p", "duplicate-copy__filename", copy.filename),
      element("p", "duplicate-copy__path", copy.abs_path),
      badges,
      element(
        "p",
        "duplicate-copy__reason",
        copy.reason || "No reason recorded for this copy.",
      ),
    );
    grid.appendChild(card);
  }
  append(details, summary, grid);
  return details;
}

async function overrideDecision(decisionId, verdict, filename) {
  if (verdict === "quarantine") {
    const confirmed = window.confirm(
      `Queue "${filename}" for quarantine?\n\n` +
        "The executor still re-checks the deny-list and confidence gate before moving anything.",
    );
    if (!confirmed) {
      return;
    }
  }
  await api(`/api/decisions/${encodeURIComponent(String(decisionId))}/override`, {
    method: "POST",
    body: { verdict, reason: "web console override" },
  });
  showToast(`Decision #${decisionId} set to ${verdict}.`, "ok");
  await Promise.all([loadSummary(), loadQueue(), loadPreview()]);
}

function updateBulkBar() {
  const count = state.selected.size;
  if (els.bulkCount) {
    els.bulkCount.textContent =
      count === 0 ? "No decisions selected" : `${count} pending decision(s) selected`;
  }
  const disabled = count === 0;
  for (const button of [els.bulkKeep, els.bulkQuarantine, els.bulkReview, els.bulkClear]) {
    if (button) {
      button.disabled = disabled;
    }
  }
}

function sameReviewBinding(left, right) {
  if (!left || !right) {
    return false;
  }
  return (
    left.content_generation === right.content_generation &&
    left.source_content_generation === right.source_content_generation &&
    left.source_content_identity_sha256 === right.source_content_identity_sha256 &&
    left.decision_updated_at === right.decision_updated_at
  );
}

async function bulkOverride(verdict) {
  const selections = Array.from(state.selected.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([decisionId, binding]) => ({
      decision_id: decisionId,
      content_generation: binding.content_generation,
      source_content_generation: binding.source_content_generation,
      source_content_identity_sha256: binding.source_content_identity_sha256,
      decision_updated_at: binding.decision_updated_at,
    }));
  if (!selections.length) {
    return;
  }
  // The server refuses these selections if any content generation, decision
  // binding, or update timestamp changed since the queue was reviewed.
  if (verdict === "quarantine") {
    const confirmed = window.confirm(
      `Queue ${selections.length} selected pending decision(s) for quarantine?\n\n` +
        "This only writes pending operator decisions for the content you reviewed; " +
        "the separate CLI execute --apply still re-checks guardrails and preview " +
        "freshness before moving anything.",
    );
    if (!confirmed) {
      return;
    }
  }
  const data = await api("/api/decisions/bulk-override", {
    method: "POST",
    body: {
      selections,
      verdict,
      reason: "web console bulk override",
    },
  });
  const count = Number(data && data.count ? data.count : selections.length);
  state.selected.clear();
  updateBulkBar();
  showToast(`${count} decision(s) set to ${verdict}. No files were moved.`, "ok");
  await Promise.all([loadSummary(), loadQueue(), loadPreview()]);
}

function renderQueueItem(item) {
  const verdict = VERDICTS.has(item.verdict) ? item.verdict : "unassigned";
  const card = element("article", `queue-item queue-item--${verdict}`);

  const head = element("div", "queue-item__head");
  const titleWrap = element("div", "queue-item__title-wrap");
  append(
    titleWrap,
    element("h3", "queue-item__filename", item.filename || "(unnamed)"),
    element("p", "queue-item__path", item.abs_path),
    renderBadges(item),
  );
  const sizeBox = element("div", "queue-item__size");
  append(
    sizeBox,
    element("strong", null, formatBytes(item.size_bytes)),
    element("span", null, formatAge(item.age_days)),
  );
  append(head, titleWrap, sizeBox);

  const reason = element("p", "queue-item__reason");
  append(
    reason,
    element("span", "reason-label", sourceLabel(item.decision_source)),
    item.reason || "No reason recorded.",
  );

  const meta = element("dl", "queue-item__meta");
  const metaRow = (label, value) => {
    const wrap = element("div");
    append(wrap, element("dt", null, label), element("dd", null, value));
    meta.appendChild(wrap);
  };
  metaRow("Drive", `${item.drive || "?"}${item.drive_label ? ` · ${item.drive_label}` : ""}`);
  metaRow("Category", item.category || "uncategorized");
  metaRow("Decision", `#${item.decision_id} · ${item.decision_source} · ${item.decision_status}`);
  metaRow(
    "Group",
    item.group ? `#${item.group.group_id} · ${item.group.file_count} copies` : "—",
  );
  metaRow("Modified", formatDate(item.mtime_utc));

  const actions = element("div", "queue-item__actions");
  const locked = item.decision_status === "applied" || item.file_status === "quarantined";
  if (!locked && item.decision_status === "pending") {
    const selectLabel = element("label", "select-toggle");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = state.selected.has(item.decision_id);
    checkbox.disabled = !item.review_binding;
    checkbox.setAttribute(
      "aria-label",
      `Select decision ${item.decision_id} for a bulk operator choice`,
    );
    checkbox.addEventListener("change", () => {
      if (checkbox.checked && item.review_binding) {
        state.selected.set(item.decision_id, { ...item.review_binding });
      } else {
        state.selected.delete(item.decision_id);
      }
      updateBulkBar();
    });
    append(selectLabel, checkbox, element("span", null, "Select"));
    actions.appendChild(selectLabel);
  }
  actions.appendChild(
    actionButton(
      "Keep",
      "button--ghost button--small",
      guard(async () => {
        await overrideDecision(item.decision_id, "keep", item.filename);
      }),
      locked,
    ),
  );
  actions.appendChild(
    actionButton(
      "Queue quarantine",
      "button--warn button--small",
      guard(async () => {
        await overrideDecision(item.decision_id, "quarantine", item.filename);
      }),
      locked,
    ),
  );
  actions.appendChild(
    actionButton(
      "Back to review",
      "button--ghost button--small",
      guard(async () => {
        await overrideDecision(item.decision_id, "review", item.filename);
      }),
      locked,
    ),
  );

  append(card, head, reason, meta, actions);

  if (item.quarantine) {
    append(
      card,
      element(
        "p",
        "quarantine-note",
        `In quarantine · batch ${item.quarantine.batch_id} · ${formatDate(
          item.quarantine.moved_at,
        )} · ${item.quarantine.quarantine_path}`,
      ),
    );
  }

  if (item.group) {
    const duplicates = renderDuplicateGroup(item.group);
    if (duplicates) {
      card.appendChild(duplicates);
    }
  }
  return card;
}

function renderQueue(data) {
  state.lastQueue = data;
  state.page = data.page;
  state.total = data.total;
  state.totalPages = data.total_pages;
  const pendingBindings = new Map(
    data.items
      .filter(
        (item) =>
          item.decision_status === "pending" &&
          item.file_status !== "quarantined" &&
          item.review_binding,
      )
      .map((item) => [item.decision_id, item.review_binding]),
  );
  state.selected = new Map(
    Array.from(state.selected.entries()).filter(([decisionId, binding]) => {
      const current = pendingBindings.get(decisionId);
      return current !== undefined && sameReviewBinding(binding, current);
    }),
  );
  updateBulkBar();
  clear(els.queue);

  els.queueCount.textContent = `${formatNumber(data.total)} matching`;
  if (!data.items.length) {
    const empty = element("div", "queue-empty");
    append(
      empty,
      element("h3", null, "Nothing in this queue"),
      element(
        "p",
        null,
        "Try another verdict or filter, or run scan → analyze → triage first.",
      ),
    );
    els.queue.appendChild(empty);
  } else {
    for (const item of data.items) {
      els.queue.appendChild(renderQueueItem(item));
    }
  }

  els.pageLabel.textContent =
    data.total === 0 ? "No matches" : `Page ${data.page} of ${data.total_pages}`;
  els.pagePrev.disabled = data.page <= 1;
  els.pageNext.disabled = data.total_pages === 0 || data.page >= data.total_pages;
}

function currentQuery() {
  const params = new URLSearchParams();
  const values = {
    verdict: els.filterVerdict.value,
    drive: els.filterDrive.value,
    category: els.filterCategory.value,
    min_confidence: els.filterMin.value.trim(),
    max_confidence: els.filterMax.value.trim(),
    q: els.filterSearch.value.trim(),
    page: String(state.page),
    page_size: String(PAGE_SIZE),
    sort: "confidence",
    order: "desc",
  };
  for (const [key, value] of Object.entries(values)) {
    if (value !== "") {
      params.set(key, value);
    }
  }
  return params.toString();
}

async function loadQueue() {
  setStatus("busy", "Loading queue…");
  try {
    const data = await api(`/api/queue?${currentQuery()}`);
    renderQueue(data);
    setStatus("ok", `${formatNumber(data.total)} decisions`);
  } catch (error) {
    clear(els.queue);
    const empty = element("div", "queue-empty");
    append(
      empty,
      element("h3", null, "Could not load the queue"),
      element("p", null, error && error.message ? error.message : "Request failed"),
    );
    els.queue.appendChild(empty);
    setStatus("error", "Queue unavailable");
    throw error;
  }
}

async function loadSummary() {
  const data = await api("/api/summary");
  renderSummary(data);
  return data;
}

/* ------------------------------------------------------------------ */
/* Grouped cleanup preview                                             */
/* ------------------------------------------------------------------ */

const PREVIEW_BUCKETS = [
  { key: "move", label: "Moves", badge: "quarantine" },
  { key: "stay", label: "Stays", badge: "keep" },
  { key: "stale", label: "Stale", badge: "review" },
  { key: "already_applied", label: "Already applied", badge: "applied" },
  { key: "blocked", label: "Blocked", badge: "unassigned" },
];

const PREVIEW_BUCKET_META = Object.fromEntries(
  PREVIEW_BUCKETS.map((entry) => [entry.key, entry]),
);

function previewBucketCard(bucket, totals) {
  const info = totals[bucket.key] || { count: 0, bytes: 0 };
  const card = element("div", `preview-bucket preview-bucket--${bucket.key}`);
  append(
    card,
    element("span", "preview-bucket__label", bucket.label),
    element(
      "strong",
      "preview-bucket__count",
      `${formatNumber(info.count)} · ${formatBytes(info.bytes)}`,
    ),
  );
  return card;
}

function renderPreviewItem(item) {
  const meta = PREVIEW_BUCKET_META[item.bucket] || {
    label: item.bucket || "item",
    badge: "neutral",
  };
  const row = element("div", "preview-item");
  const head = element("div", "preview-item__head");
  append(
    head,
    badge(meta.badge, meta.label),
    element("span", "preview-item__size", formatBytes(item.size_bytes)),
    element("span", "preview-item__source", item.decision_source || "source"),
  );
  append(
    row,
    head,
    element("p", "preview-item__path", item.abs_path || "(no path)"),
    element("p", "preview-item__reason", item.reason || "No reason recorded."),
  );
  return row;
}

function renderPreviewGroups() {
  if (!els.previewGroups) {
    return;
  }
  clear(els.previewGroups);
  const data = state.preview;
  if (!data) {
    return;
  }
  const dimension = els.previewGroup ? els.previewGroup.value : "folder";
  const entries = ((data.groups || {})[dimension] || []).slice();
  if (!entries.length) {
    els.previewGroups.appendChild(
      element("p", "muted", "No decisions to group for this preview."),
    );
    return;
  }
  for (const entry of entries) {
    const details = element("details", "preview-group");
    details.open = true;
    const counts = entry.counts || {};
    const bytes = entry.bytes || {};
    const summary = element(
      "summary",
      "preview-group__summary",
      `${entry.label} · ${formatNumber(entry.items.length)} decision(s) · ` +
        `move ${formatNumber(counts.move || 0)} (${formatBytes(bytes.move || 0)}) · ` +
        `stay ${formatNumber(counts.stay || 0)} · stale ${formatNumber(counts.stale || 0)} · ` +
        `applied ${formatNumber(counts.already_applied || 0)} · blocked ${formatNumber(
          counts.blocked || 0,
        )}`,
    );
    const list = element("div", "preview-group__items");
    for (const item of entry.items) {
      list.appendChild(renderPreviewItem(item));
    }
    append(details, summary, list);
    els.previewGroups.appendChild(details);
  }
}

function renderPreview(data) {
  state.preview = data;
  if (!els.previewBuckets || !els.previewMeta) {
    return;
  }
  const totals = data.buckets || {};
  const total = data.total || { decisions: 0, bytes: 0 };
  const shortId = data.preview_id ? String(data.preview_id).slice(0, 12) : "unknown";
  els.previewMeta.textContent =
    `Dry run · zero writes · ${formatNumber(total.decisions)} decision(s) · ` +
    `${formatBytes(total.bytes)} total · preview ${shortId}…`;
  clear(els.previewBuckets);
  for (const bucket of PREVIEW_BUCKETS) {
    els.previewBuckets.appendChild(previewBucketCard(bucket, totals));
  }
  renderPreviewGroups();
}

async function loadPreview() {
  try {
    const data = await api("/api/preview");
    renderPreview(data);
    return data;
  } catch (error) {
    if (els.previewMeta) {
      els.previewMeta.textContent =
        `Preview unavailable: ${error && error.message ? error.message : "request failed"}`;
    }
    throw error;
  }
}

/* ------------------------------------------------------------------ */
/* Quarantine batches                                                  */
/* ------------------------------------------------------------------ */

function renderActionRow(action) {
  const row = element("div", "action-row");
  const main = element("div");
  append(
    main,
    element("p", "action-row__path", action.original_path),
    element(
      "p",
      "action-row__meta",
      `#${action.action_id} · ${formatBytes(action.size_bytes)} · ${
        action.decision_source
      } · ${formatPercent(action.confidence)} · ${action.status} · moved ${formatDate(
        action.moved_at,
      )}`,
    ),
  );
  const side = element("div", "action-row__side");
  side.appendChild(
    badge(
      action.status === "quarantined"
        ? "quarantine"
        : action.status === "restored"
          ? "keep"
          : "neutral",
      action.status,
    ),
  );
  if (action.status === "quarantined") {
    side.appendChild(
      actionButton(
        "Restore file",
        "button--ghost button--small",
        guard(async () => {
          const confirmed = window.confirm(
            `Restore this file to its original path?\n\n${action.original_path}`,
          );
          if (!confirmed) {
            return;
          }
          const data = await api(
            `/api/quarantine/actions/${encodeURIComponent(String(action.action_id))}/rollback`,
            { method: "POST", body: { dry_run: false, confirm: true } },
          );
          const counts = (data.result && data.result.counts) || {};
          showToast(`Restored ${counts.restored || 0} file(s).`, "ok");
          await Promise.all([loadBatches(), loadSummary(), loadQueue()]);
        }),
      ),
    );
  }
  append(row, main, side);
  return row;
}

async function loadBatchItems(batchId, details) {
  if (details.dataset.loaded === "1") {
    return;
  }
  details.dataset.loaded = "1";
  const status = element("p", "muted", "Loading files…");
  details.appendChild(status);
  try {
    const data = await api(
      `/api/quarantine/batches/${encodeURIComponent(String(batchId))}`,
    );
    status.remove();
    const list = element("div", "batch__items");
    for (const action of data.actions) {
      list.appendChild(renderActionRow(action));
    }
    details.appendChild(list);
  } catch (error) {
    status.textContent = error && error.message ? error.message : "Could not load files.";
  }
}

async function rollbackBatch(batch, apply) {
  if (apply) {
    const confirmed = window.confirm(
      `Restore every live file in batch ${batch.batch_id}?\n\n` +
        `${batch.live_count} file(s), ${formatBytes(batch.live_bytes)}. ` +
        "Existing files at the original path are never overwritten.",
    );
    if (!confirmed) {
      return;
    }
  }
  const data = await api(
    `/api/quarantine/batches/${encodeURIComponent(String(batch.batch_id))}/rollback`,
    {
      method: "POST",
      body: apply
        ? { dry_run: false, confirm: true }
        : { dry_run: true, confirm: false },
    },
  );
  const counts = (data.result && data.result.counts) || {};
  if (apply) {
    showToast(
      `Restore finished: ${counts.restored || 0} restored, ${counts.blocked || 0} blocked, ${
        counts.failed || 0
      } failed.`,
      "ok",
    );
    await Promise.all([loadBatches(), loadSummary(), loadQueue()]);
  } else {
    showToast(
      `Dry run: ${counts.planned || 0} restorable, ${counts.blocked || 0} blocked, ${
        counts.missing || 0
      } missing. No files were moved.`,
      "ok",
    );
  }
}

function renderBatch(batch) {
  const card = element("article", "batch");
  const head = element("div", "batch__head");
  const identity = element("div", "batch__identity");
  append(
    identity,
    element("h3", "batch__id", `Batch ${batch.batch_id}`),
    element(
      "p",
      "batch__meta",
      `${formatNumber(batch.live_count)} live · ${formatBytes(batch.live_bytes)} · moved ${formatDate(
        batch.first_moved_at,
      )} → ${formatDate(batch.last_moved_at)}`,
    ),
  );
  const actions = element("div", "batch__actions");
  const disabled = Number(batch.live_count) === 0;
  actions.appendChild(
    actionButton(
      "Dry-run restore",
      "button--ghost button--small",
      guard(async () => {
        await rollbackBatch(batch, false);
      }),
      disabled,
    ),
  );
  actions.appendChild(
    actionButton(
      "Restore batch",
      "button--warn button--small",
      guard(async () => {
        await rollbackBatch(batch, true);
      }),
      disabled,
    ),
  );
  append(head, identity, actions);

  const details = element("details", "batch__items");
  const summary = element("summary", null, "Show quarantined files");
  details.appendChild(summary);
  details.addEventListener("toggle", () => {
    if (details.open) {
      loadBatchItems(batch.batch_id, details).catch((error) => {
        showToast(error && error.message ? error.message : "Could not load files.", "error");
      });
    }
  });

  append(card, head, details);
  return card;
}

function renderBatches(data) {
  clear(els.batches);
  const batches = data.batches || [];
  if (!batches.length) {
    const empty = element("div", "queue-empty");
    append(
      empty,
      element("h3", null, "No quarantine batches"),
      element("p", null, "Run the executor with --apply to create one."),
    );
    els.batches.appendChild(empty);
    return;
  }
  for (const batch of batches) {
    els.batches.appendChild(renderBatch(batch));
  }
}

async function loadBatches() {
  setStatus("busy", "Loading batches…");
  try {
    const data = await api("/api/quarantine/batches");
    renderBatches(data);
    setStatus("ok", "Console ready");
  } catch (error) {
    clear(els.batches);
    const empty = element("div", "queue-empty");
    append(
      empty,
      element("h3", null, "Could not load quarantine batches"),
      element("p", null, error && error.message ? error.message : "Request failed"),
    );
    els.batches.appendChild(empty);
    setStatus("error", "Batches unavailable");
    throw error;
  }
}

/* ------------------------------------------------------------------ */
/* Wiring                                                              */
/* ------------------------------------------------------------------ */

function resetFilters() {
  els.filterVerdict.value = "review";
  els.filterDrive.value = "";
  els.filterCategory.value = "";
  els.filterMin.value = "";
  els.filterMax.value = "";
  els.filterSearch.value = "";
  state.page = 1;
}

function wire() {
  els.filters.addEventListener("submit", (event) => {
    event.preventDefault();
    state.page = 1;
    loadQueue().catch((error) => showToast(error.message, "error"));
  });

  els.filterReset.addEventListener("click", () => {
    resetFilters();
    loadQueue().catch((error) => showToast(error.message, "error"));
  });

  els.filterSearch.addEventListener("input", () => {
    if (searchTimer) {
      window.clearTimeout(searchTimer);
    }
    searchTimer = window.setTimeout(() => {
      state.page = 1;
      loadQueue().catch((error) => showToast(error.message, "error"));
    }, 300);
  });

  els.pagePrev.addEventListener("click", () => {
    if (state.page > 1) {
      state.page -= 1;
      loadQueue().catch((error) => showToast(error.message, "error"));
    }
  });

  els.pageNext.addEventListener("click", () => {
    if (state.page < state.totalPages) {
      state.page += 1;
      loadQueue().catch((error) => showToast(error.message, "error"));
    }
  });

  els.refresh.addEventListener("click", () => {
    refreshAll().catch((error) => showToast(error.message, "error"));
  });

  els.bulkKeep.addEventListener(
    "click",
    guard(async () => {
      await bulkOverride("keep");
    }),
  );
  els.bulkQuarantine.addEventListener(
    "click",
    guard(async () => {
      await bulkOverride("quarantine");
    }),
  );
  els.bulkReview.addEventListener(
    "click",
    guard(async () => {
      await bulkOverride("review");
    }),
  );
  els.bulkClear.addEventListener("click", () => {
    state.selected.clear();
    renderQueue(state.lastQueue || { items: [], page: state.page, total: state.total, total_pages: state.totalPages });
  });

  els.previewGroup.addEventListener("change", () => {
    renderPreviewGroups();
  });
  els.previewRefresh.addEventListener(
    "click",
    guard(async () => {
      await loadPreview();
    }),
  );

  els.batchesRefresh.addEventListener("click", () => {
    loadBatches().catch((error) => showToast(error.message, "error"));
  });
}

async function refreshAll() {
  setStatus("busy", "Refreshing…");
  const results = await Promise.allSettled([
    loadSummary(),
    loadQueue(),
    loadPreview(),
    loadBatches(),
  ]);
  const failure = results.find((result) => result.status === "rejected");
  if (failure) {
    throw failure.reason;
  }
  setStatus("ok", "Console ready");
}

async function init() {
  wire();
  try {
    const health = await api("/api/health");
    if (health && health.database && els.dbName) {
      els.dbName.textContent = health.database;
    }
  } catch (error) {
    // The summary call below surfaces a useful error if the server is unavailable.
  }
  try {
    await refreshAll();
  } catch (error) {
    setStatus("error", "Console unavailable");
    showToast(error && error.message ? error.message : "Request failed", "error");
  }
}

init();
