"use client";

import { useEffect, useMemo, useState } from "react";

type Severity = "critical" | "high" | "medium" | "low";
type IncidentStatus = "in_progress" | "triaging" | "contained" | "resolved";
type AlertSeverity = "critical" | "high" | "medium";

type Incident = {
  id: string;
  code: string;
  severity: Severity;
  title: string;
  description: string;
  status: IncidentStatus;
  time: string;
};

type Alert = {
  id: string;
  severity: AlertSeverity;
  title: string;
  description: string;
  time: string;
  mitre: string;
  status: "firing" | "acknowledged";
};

type LogLine = {
  id: string;
  time: string;
  level: "error" | "warn" | "info";
  message: string;
};

type DashboardData = {
  metrics: {
    eventsPerMin: number;
    mttr: string;
    detectionRate: number;
  };
  incidents: Incident[];
  alerts: Alert[];
  logs: LogLine[];
};

const seedData: DashboardData = {
  metrics: {
    eventsPerMin: 8421,
    mttr: "23m",
    detectionRate: 99.2,
  },
  incidents: [
    {
      id: "i1",
      code: "INC-2847",
      severity: "critical",
      title: "Credential Stuffing Attack",
      description: "Multiple failed logins from rotating IPs",
      status: "in_progress",
      time: "12m ago",
    },
    {
      id: "i2",
      code: "INC-2846",
      severity: "high",
      title: "Suspicious Data Exfiltration",
      description: "Large outbound transfer to unknown host",
      status: "triaging",
      time: "45m ago",
    },
    {
      id: "i3",
      code: "INC-2845",
      severity: "medium",
      title: "Privilege Escalation Attempt",
      description: "Unauthorized sudo command execution",
      status: "contained",
      time: "2h ago",
    },
  ],
  alerts: [
    {
      id: "a1",
      severity: "critical",
      title: "Brute Force Attack",
      description: "50+ failed auth attempts in 5 min window",
      time: "2m ago",
      mitre: "MITRE: T1110.001",
      status: "firing",
    },
    {
      id: "a2",
      severity: "high",
      title: "Outbound C2 Traffic",
      description: "Connection to known malicious IP",
      time: "18m ago",
      mitre: "MITRE: T1071",
      status: "firing",
    },
    {
      id: "a3",
      severity: "medium",
      title: "Anomalous User Behavior",
      description: "Access pattern deviation detected",
      time: "1h ago",
      mitre: "ML Score: 0.87",
      status: "firing",
    },
    {
      id: "a4",
      severity: "medium",
      title: "SQL Injection Attempt",
      description: "Malicious payload in request params",
      time: "2h ago",
      mitre: "MITRE: T1190",
      status: "firing",
    },
  ],
  logs: [
    {
      id: "l1",
      time: "14:32:18",
      level: "error",
      message: "auth-service: Failed login attempt from 45.33.32.156",
    },
    {
      id: "l2",
      time: "14:32:17",
      level: "warn",
      message: "firewall: Blocked outbound to 103.21.244.10:4444",
    },
    {
      id: "l3",
      time: "14:32:16",
      level: "info",
      message: "api-gateway: Rate limit applied to key_8f2a4c91",
    },
    {
      id: "l4",
      time: "14:32:15",
      level: "error",
      message: "auth-service: Failed login attempt from 45.33.32.157",
    },
    {
      id: "l5",
      time: "14:32:14",
      level: "info",
      message: "web-server: Request completed 200 /api/users",
    },
    {
      id: "l6",
      time: "14:32:13",
      level: "warn",
      message: "ids: Suspicious pattern detected in request body",
    },
  ],
};

const storageKey = "opsconsole-data-v1";

const safeId = () => {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `id_${Date.now()}_${Math.random().toString(16).slice(2)}`;
};

const loadData = (): DashboardData => {
  if (typeof window === "undefined") {
    return seedData;
  }
  const stored = window.localStorage.getItem(storageKey);
  if (!stored) {
    return seedData;
  }
  try {
    return JSON.parse(stored) as DashboardData;
  } catch {
    return seedData;
  }
};

const saveData = (data: DashboardData) => {
  if (typeof window === "undefined") {
    return;
  }
  window.localStorage.setItem(storageKey, JSON.stringify(data));
};

export default function Home() {
  const [data, setData] = useState<DashboardData>(seedData);
  const [isReady, setIsReady] = useState(false);
  const [showIncidentModal, setShowIncidentModal] = useState(false);
  const [incidentDraft, setIncidentDraft] = useState({
    title: "",
    description: "",
    severity: "medium" as Severity,
  });

  useEffect(() => {
    setData(loadData());
    setIsReady(true);
  }, []);

  useEffect(() => {
    if (isReady) {
      saveData(data);
    }
  }, [data, isReady]);

  const openIncidents = useMemo(
    () => data.incidents.filter((incident) => incident.status !== "resolved"),
    [data.incidents]
  );
  const activeAlerts = useMemo(
    () => data.alerts.filter((alert) => alert.status === "firing"),
    [data.alerts]
  );

  const addIncident = () => {
    if (!incidentDraft.title.trim()) {
      return;
    }
    const nextId = `INC-${Math.floor(2000 + Math.random() * 1000)}`;
    const incident: Incident = {
      id: safeId(),
      code: nextId,
      severity: incidentDraft.severity,
      title: incidentDraft.title.trim(),
      description: incidentDraft.description.trim() || "Awaiting triage details",
      status: "triaging",
      time: "Just now",
    };
    setData((prev) => ({
      ...prev,
      incidents: [incident, ...prev.incidents],
    }));
    setIncidentDraft({ title: "", description: "", severity: "medium" });
    setShowIncidentModal(false);
  };

  const resolveIncident = (id: string) => {
    setData((prev) => ({
      ...prev,
      incidents: prev.incidents.map((incident) =>
        incident.id === id ? { ...incident, status: "resolved", time: "Resolved just now" } : incident
      ),
    }));
  };

  const acknowledgeAlert = (id: string) => {
    setData((prev) => ({
      ...prev,
      alerts: prev.alerts.map((alert) =>
        alert.id === id ? { ...alert, status: "acknowledged" } : alert
      ),
    }));
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="logo">
          <div className="logo-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="3" width="7" height="7" />
              <rect x="14" y="3" width="7" height="7" />
              <rect x="14" y="14" width="7" height="7" />
              <rect x="3" y="14" width="7" height="7" />
            </svg>
          </div>
          <span className="logo-text">OpsConsole</span>
        </div>
        <nav className="nav-section">
          <div className="nav-label">Monitor</div>
          <a href="#" className="nav-item active">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="3" width="7" height="7" />
              <rect x="14" y="3" width="7" height="7" />
              <rect x="14" y="14" width="7" height="7" />
              <rect x="3" y="14" width="7" height="7" />
            </svg>
            Dashboard
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
            </svg>
            Live Feed
          </a>
        </nav>
        <nav className="nav-section">
          <div className="nav-label">Incidents</div>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
            </svg>
            Active
            <span className="nav-badge critical">{openIncidents.length}</span>
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10" />
              <polyline points="12 6 12 12 16 14" />
            </svg>
            Timeline
          </a>
        </nav>
        <nav className="nav-section">
          <div className="nav-label">Detection</div>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
            </svg>
            Alerts
            <span className="nav-badge warning">{activeAlerts.length}</span>
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
            </svg>
            Rules
          </a>
        </nav>
        <nav className="nav-section">
          <div className="nav-label">Search</div>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.35-4.35" />
            </svg>
            Log Search
          </a>
        </nav>
      </aside>

      <main className="main">
        <header className="header">
          <div>
            <h1>Security Operations</h1>
            <div className="header-time">2025-01-15 14:32:18 UTC</div>
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <div className="live-indicator">
              <span className="live-dot" />
              Live
            </div>
            <button className="btn btn-secondary">Export</button>
            <button className="btn btn-primary" onClick={() => setShowIncidentModal(true)}>
              + New Incident
            </button>
          </div>
        </header>

        <div className="stats-row">
          <div className="stat-card">
            <div className="stat-label">Open Incidents</div>
            <div className="stat-value critical">{openIncidents.length}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Active Alerts</div>
            <div className="stat-value warning">{activeAlerts.length}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Events/min</div>
            <div className="stat-value">{data.metrics.eventsPerMin.toLocaleString()}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">MTTR</div>
            <div className="stat-value">{data.metrics.mttr}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Detection Rate</div>
            <div className="stat-value success">{data.metrics.detectionRate}%</div>
          </div>
        </div>

        <div className="content-grid">
          <div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header">
                <h3 className="panel-title">Active Incidents</h3>
                <a href="#" className="panel-action">
                  View all →
                </a>
              </div>
              <div>
                {openIncidents.map((incident) => (
                  <div className="incident-item" key={incident.id}>
                    <div className={`severity-dot ${incident.severity}`} />
                    <span className="incident-id">{incident.code}</span>
                    <div className="incident-info">
                      <h4>{incident.title}</h4>
                      <p>{incident.description}</p>
                      <div className="incident-actions">
                        <button onClick={() => resolveIncident(incident.id)}>Resolve</button>
                        <button>Assign</button>
                      </div>
                    </div>
                    <div className="incident-time">
                      {incident.time}
                      <br />
                      <span style={{ color: "var(--warning)" }}>
                        {incident.status === "in_progress"
                          ? "In Progress"
                          : incident.status === "triaging"
                          ? "Triaging"
                          : incident.status === "contained"
                          ? "Contained"
                          : "Resolved"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">Log Stream</h3>
                <span
                  style={{
                    fontSize: 11,
                    color: "var(--text-muted)",
                    fontFamily: "Fira Code, monospace",
                  }}
                >
                  {data.metrics.eventsPerMin.toLocaleString()} events/min
                </span>
              </div>
              <div className="log-stream">
                {data.logs.map((line) => (
                  <div className="log-line" key={line.id}>
                    <span className="log-time">{line.time}</span>
                    <span className={`log-level ${line.level}`}>{line.level.toUpperCase()}</span>
                    <span>{line.message}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Recent Alerts</h3>
              <a href="#" className="panel-action">
                View all →
              </a>
            </div>
            <div>
              {activeAlerts.map((alert) => (
                <div className="alert-item" key={alert.id}>
                  <div className="alert-header">
                    <span className={`alert-severity ${alert.severity}`}>{alert.severity}</span>
                    <span className="alert-time">{alert.time}</span>
                  </div>
                  <div className="alert-content">
                    <h4>{alert.title}</h4>
                    <p>{alert.description}</p>
                    <div className="alert-meta">{alert.mitre}</div>
                    <div className="alert-actions">
                      <button onClick={() => acknowledgeAlert(alert.id)}>Acknowledge</button>
                      <button>Escalate</button>
                    </div>
                  </div>
                </div>
              ))}
              {activeAlerts.length === 0 && (
                <div style={{ padding: 16, fontSize: 12, color: "var(--text-muted)" }}>
                  No active alerts.
                </div>
              )}
            </div>
          </div>
        </div>
      </main>

      {showIncidentModal && (
        <div className="modal-backdrop" onClick={() => setShowIncidentModal(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <h3>Create Incident</h3>
            <div className="form-grid">
              <div className="form-field">
                <label htmlFor="incidentTitle">Title</label>
                <input
                  id="incidentTitle"
                  placeholder="Suspicious activity"
                  value={incidentDraft.title}
                  onChange={(event) =>
                    setIncidentDraft((prev) => ({ ...prev, title: event.target.value }))
                  }
                />
              </div>
              <div className="form-field">
                <label htmlFor="incidentDescription">Description</label>
                <input
                  id="incidentDescription"
                  placeholder="Short incident summary"
                  value={incidentDraft.description}
                  onChange={(event) =>
                    setIncidentDraft((prev) => ({
                      ...prev,
                      description: event.target.value,
                    }))
                  }
                />
              </div>
              <div className="form-field">
                <label htmlFor="incidentSeverity">Severity</label>
                <select
                  id="incidentSeverity"
                  value={incidentDraft.severity}
                  onChange={(event) =>
                    setIncidentDraft((prev) => ({
                      ...prev,
                      severity: event.target.value as Severity,
                    }))
                  }
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>
            <div className="modal-actions">
              <button className="btn btn-secondary" onClick={() => setShowIncidentModal(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={addIncident}>
                Create incident
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
