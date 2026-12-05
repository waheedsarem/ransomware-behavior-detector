"use strict";

const byId = (id) => document.getElementById(id);
const levels = { normal: "Normal", suspicious: "Suspicious", high: "High risk" };
const timeFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });
let lastEvent;
let lastAlert;
let incidentSignature = "";
const incidentRequests = new WeakMap();

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
}

function formatTime(timestamp) {
  return timeFormat.format(new Date(timestamp * 1000));
}

function updateText(id, value) {
  const node = byId(id);
  if (node.textContent !== String(value)) node.textContent = value;
}

function renderStatus(status) {
  byId("risk-panel").dataset.level = status.level;
  updateText("risk", levels[status.level]);
  for (const key of ["score", "writes", "renames", "entropy_changes"]) {
    updateText(key, status[key]);
  }
  byId("connection").dataset.health = status.healthy ? "live" : "error";
  byId("connection").title = status.error || "";
  updateText("connection", status.healthy ? "Monitoring live" : "Monitor needs attention");
}

function renderChart(points, now) {
  const start = Math.floor(now) - 59;
  const counts = new Map(points.map(({ second, count }) => [second, count]));
  const recent = Array.from({ length: 60 }, (_, i) => counts.get(start + i) || 0);
  const max = Math.max(1, ...recent);
  const total = recent.reduce((sum, count) => sum + count, 0);
  const chart = byId("chart");
  updateText("chart-max", max);
  updateText("event-total", total === 1 ? "1 event" : `${total} events`);
  chart.setAttribute("aria-label", `${total} events in the past minute. Peak ${Math.max(...recent)} events per second.`);
  chart.replaceChildren(...recent.map((count, index) => {
    const bar = element("div", undefined, "bar");
    bar.style.height = `${count / max * 100}%`;
    bar.title = `${formatTime(start + index)} · ${count} events`;
    return bar;
  }));
}

function renderAlerts(alerts) {
  if (alerts[0]?.id === lastAlert) return;
  lastAlert = alerts[0]?.id;
  const container = byId("alerts");
  const expanded = new Set(Array.from(container.querySelectorAll("details[open]"), (item) => item.dataset.id));
  if (!alerts.length) {
    container.replaceChildren(element("p", "No alerts recorded.", "empty"));
    return;
  }
  container.replaceChildren(...alerts.map((alert) => {
    const details = element("details");
    details.dataset.id = alert.id;
    details.open = expanded.has(String(alert.id));
    const summary = element("summary");
    const label = element("span", `${levels[alert.level]} · ${alert.score} points`, "alert-level");
    label.dataset.level = alert.level;
    const time = element("time", formatTime(alert.timestamp));
    time.dateTime = new Date(alert.timestamp * 1000).toISOString();
    summary.append(label, time);
    details.append(summary);
    for (const signal of alert.signals) {
      const block = element("div", undefined, "signal");
      block.append(element("strong", `${signal.label} · ${signal.count} files · +${signal.weight}`));
      const files = element("ul");
      files.append(...signal.files.map((file) => element("li", file)));
      block.append(files);
      details.append(block);
    }
    return details;
  }));
}

function renderEvents(events) {
  if (events[0]?.id === lastEvent) return;
  lastEvent = events[0]?.id;
  const body = byId("events");
  if (!events.length) {
    const row = element("tr");
    const cell = element("td", "Waiting for file activity.", "empty");
    cell.colSpan = 4;
    row.append(cell);
    body.replaceChildren(row);
    return;
  }
  body.replaceChildren(...events.map((event) => {
    const row = element("tr");
    const names = event.destination ? `${event.path} → ${event.destination}` : event.path;
    const compared = event.entropy_before !== null && event.entropy_after !== null;
    const delta = compared ? event.entropy_after - event.entropy_before : 0;
    const entropy = compared ? `${delta >= 0 ? "+" : ""}${delta.toFixed(2)} bits/byte` : "—";
    row.append(
      element("td", formatTime(event.timestamp)),
      element("td", event.kind),
      element("td", names),
      element("td", entropy, delta > 0 ? "entropy-rise" : undefined)
    );
    return row;
  }));
}

async function loadIncident(id, body) {
  const request = Symbol();
  incidentRequests.set(body, request);
  try {
    const response = await fetch(`/api/incidents/${id}`, { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error("Could not load the incident timeline.");
    const incident = await response.json();
    if (incidentRequests.get(body) !== request) return;
    const timeline = element("div", undefined, "file-timelines");
    const files = new Map();
    for (const event of incident.events) {
      const key = event.file_id || event.path;
      if (!files.has(key)) files.set(key, []);
      files.get(key).push(event);
    }
    for (const events of files.values()) {
      const file = element("section", undefined, "file-timeline");
      const last = events.at(-1);
      file.append(element("h3", last.destination || last.path));
      const entries = element("ol");
      for (const event of events) {
        const rename = event.destination ? ` → ${event.destination}` : "";
        const delta = event.entropy_before !== null && event.entropy_after !== null
          ? ` · entropy ${event.entropy_before.toFixed(2)} → ${event.entropy_after.toFixed(2)} bits/byte`
          : "";
        const canary = event.canary_change ? ` · Canary ${event.canary_change}: ${event.canary_path}` : "";
        entries.append(element("li", `${formatTime(event.timestamp)} · ${event.kind} ${event.path}${rename}${delta}${canary}`));
      }
      file.append(entries);
      timeline.append(file);
    }
    const rules = element("ul", undefined, "incident-rules");
    for (const rule of incident.signals) {
      rules.append(element("li", `${rule.label} · ${rule.count} files · +${rule.weight} points`));
    }
    const limit = incident.timeline_truncated ? " · Showing the latest 200 events" : "";
    body.replaceChildren(
      element("p", `${incident.file_count} files observed · Last event ${formatTime(incident.last_seen_at)}${limit}`, "incident-meta"),
      rules,
      timeline
    );
  } catch {
    if (incidentRequests.get(body) !== request) return;
    body.replaceChildren(element("p", "Could not load the timeline. Close and reopen the incident to retry.", "empty"));
  }
}

function renderIncidents(incidents) {
  const signature = incidents.map((item) => [item.id, item.last_event_id, item.closed_at].join(":")).join(",");
  if (signature === incidentSignature) return;
  incidentSignature = signature;
  const container = byId("incidents");
  const existing = new Map(Array.from(container.querySelectorAll("details"), (item) => [item.dataset.id, item]));
  const items = incidents.map((incident) => {
    const id = String(incident.id);
    const details = existing.get(id) || element("details");
    if (!existing.has(id)) {
      details.dataset.id = id;
      const body = element("div", undefined, "incident-body");
      details.append(element("summary"), body);
      details.addEventListener("toggle", () => {
        if (details.open) loadIncident(id, body);
      });
    }
    const summary = details.firstElementChild;
    const label = element("span", levels[incident.level], "alert-level");
    label.dataset.level = incident.level;
    const state = incident.closed_at === null ? "Active" : "Closed";
    summary.replaceChildren(label, ` · ${incident.peak_score} points · ${state} · ${formatTime(incident.started_at)}`);
    if (details.open && details.dataset.eventId !== String(incident.last_event_id)) {
      loadIncident(id, details.lastElementChild);
    }
    details.dataset.eventId = incident.last_event_id;
    return details;
  });
  for (const [index, item] of items.entries()) {
    if (container.children[index] !== item) container.insertBefore(item, container.children[index] || null);
  }
  while (container.children.length > items.length) container.lastElementChild.remove();
  if (!items.length) container.append(element("p", "No incidents recorded.", "empty"));
}

async function refresh() {
  try {
    const response = await fetch("/api/status", { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error(`Dashboard request failed (${response.status})`);
    const data = await response.json();
    renderStatus(data.status);
    renderChart(data.activity, data.now);
    renderAlerts(data.alerts);
    renderIncidents(data.incidents);
    renderEvents(data.events);
  } catch (error) {
    byId("connection").dataset.health = "error";
    byId("connection").title = error.message;
    updateText("connection", "Dashboard disconnected");
  } finally {
    window.setTimeout(refresh, 1000);
  }
}

refresh();
