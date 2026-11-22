// Thin fetch wrapper for the ThreatFlow API.
async function request(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch { /* not json */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return res.json();
}

const qs = (params) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v != null && v !== "") p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : "";
};

export const api = {
  health: () => request("GET", "/api/health"),
  overview: () => request("GET", "/api/overview"),
  trend: (range) => request("GET", `/api/trend${qs({ range })}`),
  threatMap: (window) => request("GET", `/api/threat-map${qs({ window })}`),
  events: (params) => request("GET", `/api/events${qs(params)}`),
  alerts: (params) => request("GET", `/api/alerts${qs(params)}`),
  alert: (id) => request("GET", `/api/alerts/${encodeURIComponent(id)}`),
  incidents: (params) => request("GET", `/api/incidents${qs(params)}`),
  incident: (ref) => request("GET", `/api/incidents/${encodeURIComponent(ref)}`),
  updateIncident: (ref, status, note) => request("PATCH", `/api/incidents/${encodeURIComponent(ref)}`, { status, note }),
  reportUrl: (ref) => `/api/incidents/${encodeURIComponent(ref)}/report.md`,
  mitre: (window) => request("GET", `/api/mitre${qs({ window })}`),
  mitreAlerts: (id, window) => request("GET", `/api/mitre/${encodeURIComponent(id)}/alerts${qs({ window })}`),
  agents: () => request("GET", "/api/agents"),
  search: (q) => request("GET", `/api/search${qs({ q })}`),
  analyze: (raw_log, events) => request("POST", "/api/analyze", { raw_log, events }),
  scenarios: () => request("GET", "/api/scenarios"),
  runScenario: (name) => request("POST", `/api/scenarios/${encodeURIComponent(name)}/run`),
};
