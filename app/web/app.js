"use strict";

// The key lives only in this variable. It is never written to browser storage,
// so a page reload asks for it again.
const state = { apiKey: "", current: null };

const $ = (id) => document.getElementById(id);

function setStatus(message, isError = false) {
  const box = $("status");
  box.textContent = message;
  box.className = isError ? "status error" : "status";
}

function reportError(error) {
  setStatus(error.message, true);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "X-API-Key": state.apiKey },
    cache: "no-store",
  });
  if (response.status === 401) {
    state.apiKey = "";
    throw new Error("The key was rejected. Enter it again.");
  }
  if (response.status === 429) {
    throw new Error("Too many requests. Wait a minute, then try again.");
  }
  if (response.status === 404) {
    throw new Error("That analysis no longer exists. Refresh the list.");
  }
  if (!response.ok) {
    throw new Error(`The server returned an error (${response.status}).`);
  }
  if (response.status === 204) return null;
  return response.json();
}

// Every value from a report is inserted with textContent, never innerHTML,
// so report text (for example a scanner's alert title) cannot run as HTML.
function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text === null || text === undefined ? "" : String(text);
  if (className) td.className = className;
  return td;
}

function severityName(value) {
  if (value && typeof value === "object") return value.name ?? "";
  return value ?? "";
}

function addField(parent, label, value) {
  if (value === null || value === undefined || value === "") return;
  const line = document.createElement("div");
  const name = document.createElement("span");
  name.className = "label";
  name.textContent = `${label}: `;
  line.append(name, document.createTextNode(String(value)));
  parent.append(line);
}

function hideDetail() {
  state.current = null;
  $("detail").hidden = true;
  $("findings").replaceChildren();
}

async function loadList() {
  const data = await api("/analyses?limit=50");
  const rows = $("rows");
  rows.replaceChildren();
  for (const item of data.items) {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.addEventListener("click", () => showDetail(item.analysis_id).catch(reportError));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter") showDetail(item.analysis_id).catch(reportError);
    });
    const level = String(item.overall_risk_level || "").toLowerCase();
    row.append(
      cell(item.created_at),
      cell(item.source_type),
      cell(item.overall_risk_level, `risk-${level}`),
      cell(item.total_risk_score),
      cell(item.total_findings),
    );
    rows.append(row);
  }
  setStatus(`${data.total} saved analyses. Showing ${data.items.length}.`);
}

async function showDetail(id) {
  const record = await api(`/analyses/${encodeURIComponent(id)}`);
  state.current = record;
  const summary = record.summary || {};
  $("detail-title").textContent = `Analysis ${record.analysis_id}`;
  $("detail-meta").textContent =
    `${record.created_at} · ${record.source_type} · ${summary.overall_risk_level ?? "unknown"} · score ${summary.total_risk_score ?? "unknown"}`;

  const list = $("findings");
  list.replaceChildren();
  const findings = record.vulnerabilities || [];
  if (findings.length === 0) {
    const none = document.createElement("li");
    none.textContent = "No findings in this analysis.";
    list.append(none);
  }
  for (const vuln of findings) {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = vuln.title || "(untitled)";
    item.append(title);
    addField(item, "Severity", severityName(vuln.severity));
    addField(item, "Asset", vuln.affected_asset);
    addField(item, "Confidence", vuln.confidence);
    addField(item, "CVSS", vuln.cvss_score);
    addField(item, "CWE", vuln.cwe_id);
    addField(item, "Description", vuln.description);
    addField(item, "Recommendation", vuln.recommendation);
    list.append(item);
  }
  $("detail").hidden = false;
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadCurrent() {
  const record = state.current;
  if (!record) return;
  const blob = new Blob([JSON.stringify(record, null, 2)], { type: "application/json" });
  saveBlob(blob, `analysis-${record.analysis_id}.json`);
}

async function downloadPdf() {
  const record = state.current;
  if (!record) return;
  const response = await fetch(`/analyses/${encodeURIComponent(record.analysis_id)}/report.pdf`, {
    headers: { "X-API-Key": state.apiKey },
    cache: "no-store",
  });
  if (response.status === 401) {
    state.apiKey = "";
    throw new Error("The key was rejected. Enter it again.");
  }
  if (!response.ok) {
    throw new Error(`The PDF could not be created (${response.status}).`);
  }
  saveBlob(await response.blob(), `analysis-${record.analysis_id}.pdf`);
}

async function deleteCurrent() {
  const record = state.current;
  if (!record) return;
  if (!window.confirm("Delete this analysis? This cannot be undone.")) return;
  await api(`/analyses/${encodeURIComponent(record.analysis_id)}`, { method: "DELETE" });
  hideDetail();
  await loadList();
}

$("key-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  state.apiKey = $("api-key").value.trim();
  $("api-key").value = "";
  hideDetail();
  try {
    await loadList();
  } catch (error) {
    reportError(error);
  }
});

$("refresh").addEventListener("click", () => {
  if (!state.apiKey) {
    setStatus("Enter your API key first.", true);
    return;
  }
  hideDetail();
  loadList().catch(reportError);
});

$("download").addEventListener("click", downloadCurrent);
$("download-pdf").addEventListener("click", () => downloadPdf().catch(reportError));
$("delete").addEventListener("click", () => deleteCurrent().catch(reportError));

$("forget").addEventListener("click", () => {
  state.apiKey = "";
  $("rows").replaceChildren();
  hideDetail();
  setStatus("Key forgotten. Enter it again to load your analyses.");
});

setStatus("Enter your API key to load your saved analyses.");
