"use strict";

const STAT_KEYS = [
  "total_requests", "accepted_requests", "rejected_requests", "replay_attempts",
  "invalid_signatures", "expired_requests", "future_timestamps",
  "missing_or_malformed", "backend_errors",
];
const REFRESH_MS = 2000;

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text == null ? "" : String(text); // textContent: never inject HTML
  if (className) td.className = className;
  return td;
}

function renderEvents(events) {
  const tbody = document.getElementById("events");
  tbody.replaceChildren();
  if (events.length === 0) {
    const tr = document.createElement("tr");
    const td = cell("No requests yet.");
    td.colSpan = 9;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const ev of events) {
    const tr = document.createElement("tr");
    tr.appendChild(cell(new Date(ev.created_at * 1000).toLocaleTimeString()));
    const decision = cell("");
    const badge = document.createElement("span");
    badge.className = "badge " + ev.decision;
    badge.textContent = ev.decision;
    decision.appendChild(badge);
    tr.appendChild(decision);
    tr.appendChild(cell(ev.category));
    tr.appendChild(cell(ev.status_code));
    tr.appendChild(cell(ev.method));
    tr.appendChild(cell(ev.path, "mono"));
    tr.appendChild(cell(ev.nonce ? ev.nonce.slice(0, 12) + "..." : "-", "mono"));
    tr.appendChild(cell(ev.client_ip));
    tr.appendChild(cell(ev.detail, "detail"));
    tbody.appendChild(tr);
  }
}

async function refresh() {
  const health = document.getElementById("health");
  try {
    const [stats, events] = await Promise.all([
      fetch("/gateway/stats").then(r => r.json()),
      fetch("/gateway/events?limit=25").then(r => r.json()),
    ]);
    for (const key of STAT_KEYS) {
      document.getElementById(key).textContent = stats[key] ?? 0;
    }
    renderEvents(events);
    health.textContent = "gateway online";
    health.className = "pill up";
    document.getElementById("updated").textContent =
      "updated " + new Date().toLocaleTimeString();
  } catch (err) {
    health.textContent = "gateway unreachable";
    health.className = "pill down";
  }
}

refresh();
setInterval(refresh, REFRESH_MS);
