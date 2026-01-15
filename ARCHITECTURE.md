# OpsConsole — Security Operations Center

## Overview

Lightweight SIEM (Security Information and Event Management) for real-time threat detection, incident response, and security analytics. Designed for engineering teams who need visibility without enterprise complexity.

**Positioning:** Demonstrates security operations expertise, log analysis, and incident response workflows.

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          DATA SOURCES                                    │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐      │
│  │ App     │  │ Infra   │  │ Network │  │ Cloud   │  │ Security│      │
│  │ Logs    │  │ Logs    │  │ Flows   │  │ Events  │  │ Tools   │      │
│  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘      │
└───────┼────────────┼────────────┼────────────┼────────────┼────────────┘
        │            │            │            │            │
        └────────────┴────────────┴─────┬──────┴────────────┘
                                        │
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      LOG COLLECTOR (Vector/Fluentd)                      │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐    │
│  │  Parse      │  │  Normalize  │  │  Enrich     │  │  Route      │    │
│  │  Logs       │  │  Fields     │  │  Context    │  │  Topics     │    │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘    │
└─────────────────────────────────────────┬───────────────────────────────┘
                                          │
                                          ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         EVENT BUS (Kafka)                                │
│                                                                          │
│  logs.application │ logs.infrastructure │ logs.security │ alerts.raw    │
└─────────────────────────────────────────┬───────────────────────────────┘
                                          │
              ┌───────────────────────────┼───────────────────────────┐
              │                           │                           │
              ▼                           ▼                           ▼
┌─────────────────────┐    ┌─────────────────────┐    ┌─────────────────────┐
│  DETECTION ENGINE   │    │  CORRELATION ENGINE │    │   ALERT MANAGER     │
│                     │    │                     │    │                     │
│  • Rule matching    │    │  • Event linking    │    │  • Deduplication    │
│  • ML anomaly       │    │  • Timeline build   │    │  • Routing          │
│  • Threat intel     │    │  • Attack chains    │    │  • Escalation       │
│  • Behavioral       │    │  • Root cause       │    │  • Notification     │
└──────────┬──────────┘    └──────────┬──────────┘    └──────────┬──────────┘
           │                          │                          │
           └──────────────────────────┼──────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      INCIDENT MANAGEMENT                                 │
│  ┌────────────────────────────────────────────────────────────────────┐│
│  │                     INCIDENT LIFECYCLE                             ││
│  │                                                                     ││
│  │  ┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐           ││
│  │  │ DETECT  │──▶│ TRIAGE  │──▶│ RESPOND │──▶│ RESOLVE │           ││
│  │  └─────────┘   └─────────┘   └─────────┘   └─────────┘           ││
│  │       │             │             │             │                 ││
│  │       ▼             ▼             ▼             ▼                 ││
│  │   Automated     Severity      Playbooks    Post-mortem           ││
│  │   detection     scoring       execution    documentation         ││
│  └────────────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              │                       │                       │
              ▼                       ▼                       ▼
┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
│   ElasticSearch     │  │     PostgreSQL      │  │       Redis         │
│                     │  │                     │  │                     │
│  • Log storage      │  │  • Incidents        │  │  • Alert state      │
│  • Full-text search │  │  • Rules            │  │  • Rate limiting    │
│  • Aggregations     │  │  • Users            │  │  • Sessions         │
│  • Dashboards       │  │  • Audit trail      │  │  • Dedup cache      │
└─────────────────────┘  └─────────────────────┘  └─────────────────────┘
```

---

## Core Services

### 1. Log Collector (Go)

High-performance log ingestion with parsing and normalization.

```go
// collector/collector.go

package collector

type LogEvent struct {
    ID         string                 `json:"id"`
    Timestamp  time.Time              `json:"timestamp"`
    Source     string                 `json:"source"`
    SourceType string                 `json:"source_type"`
    Level      string                 `json:"level"`
    Message    string                 `json:"message"`
    Fields     map[string]interface{} `json:"fields"`
    Tags       []string               `json:"tags"`
    
    // Enrichment
    GeoIP      *GeoIPInfo             `json:"geoip,omitempty"`
    ThreatInfo *ThreatInfo            `json:"threat_info,omitempty"`
}

type Collector struct {
    parsers    map[string]Parser
    enrichers  []Enricher
    kafka      *kafka.Producer
    metrics    *Metrics
}

func (c *Collector) Process(raw []byte, source string) error {
    // Parse based on source type
    parser := c.parsers[source]
    event, err := parser.Parse(raw)
    if err != nil {
        c.metrics.ParseErrors.Inc()
        return err
    }
    
    // Normalize fields
    event = c.normalize(event)
    
    // Enrich
    for _, enricher := range c.enrichers {
        event = enricher.Enrich(event)
    }
    
    // Route to appropriate topic
    topic := c.routeTopic(event)
    
    return c.kafka.Publish(topic, event)
}

func (c *Collector) normalize(event *LogEvent) *LogEvent {
    // Normalize timestamp
    if event.Timestamp.IsZero() {
        event.Timestamp = time.Now().UTC()
    }
    
    // Normalize level
    event.Level = normalizeLevel(event.Level)
    
    // Extract common fields
    if ip, ok := event.Fields["client_ip"].(string); ok {
        event.Fields["ip"] = ip
    }
    if ip, ok := event.Fields["remote_addr"].(string); ok {
        event.Fields["ip"] = ip
    }
    
    return event
}

type GeoIPEnricher struct {
    db *geoip2.Reader
}

func (e *GeoIPEnricher) Enrich(event *LogEvent) *LogEvent {
    ip, ok := event.Fields["ip"].(string)
    if !ok {
        return event
    }
    
    record, err := e.db.City(net.ParseIP(ip))
    if err != nil {
        return event
    }
    
    event.GeoIP = &GeoIPInfo{
        Country:   record.Country.Names["en"],
        City:      record.City.Names["en"],
        Latitude:  record.Location.Latitude,
        Longitude: record.Location.Longitude,
    }
    
    return event
}

type ThreatIntelEnricher struct {
    cache  *redis.Client
    feeds  []ThreatFeed
}

func (e *ThreatIntelEnricher) Enrich(event *LogEvent) *LogEvent {
    ip, ok := event.Fields["ip"].(string)
    if !ok {
        return event
    }
    
    // Check cache
    cacheKey := fmt.Sprintf("threat:%s", ip)
    if cached, err := e.cache.Get(ctx, cacheKey).Result(); err == nil {
        var info ThreatInfo
        json.Unmarshal([]byte(cached), &info)
        event.ThreatInfo = &info
        return event
    }
    
    // Check threat feeds
    for _, feed := range e.feeds {
        if info := feed.Lookup(ip); info != nil {
            event.ThreatInfo = info
            cached, _ := json.Marshal(info)
            e.cache.Set(ctx, cacheKey, cached, time.Hour)
            break
        }
    }
    
    return event
}
```

### 2. Detection Engine (Python)

Rule-based and ML anomaly detection.

```python
# detection/engine.py

from dataclasses import dataclass
from typing import List, Optional, Dict
from enum import Enum

class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

@dataclass
class Detection:
    id: str
    rule_id: str
    severity: Severity
    title: str
    description: str
    source_events: List[str]
    mitre_tactics: List[str]
    mitre_techniques: List[str]
    timestamp: float

class DetectionEngine:
    def __init__(self, config: dict):
        self.rules = self._load_rules(config["rules_path"])
        self.ml_models = self._load_models(config["models_path"])
        self.kafka_consumer = KafkaConsumer(config["kafka"])
        self.kafka_producer = KafkaProducer(config["kafka"])
        
    async def start(self):
        async for event in self.kafka_consumer.subscribe(["logs.*"]):
            detections = await self.analyze(event)
            for detection in detections:
                await self.kafka_producer.send(
                    "alerts.raw",
                    detection.dict()
                )
                
    async def analyze(self, event: dict) -> List[Detection]:
        detections = []
        
        # Rule-based detection
        for rule in self.rules:
            if rule.matches(event):
                detections.append(Detection(
                    id=str(uuid.uuid4()),
                    rule_id=rule.id,
                    severity=rule.severity,
                    title=rule.title,
                    description=rule.format_description(event),
                    source_events=[event["id"]],
                    mitre_tactics=rule.mitre_tactics,
                    mitre_techniques=rule.mitre_techniques,
                    timestamp=time.time()
                ))
                
        # ML anomaly detection
        anomaly_score = self._detect_anomaly(event)
        if anomaly_score > 0.8:
            detections.append(Detection(
                id=str(uuid.uuid4()),
                rule_id="ml_anomaly",
                severity=Severity.MEDIUM,
                title="Anomalous Activity Detected",
                description=f"ML model detected anomaly with score {anomaly_score:.2f}",
                source_events=[event["id"]],
                mitre_tactics=["TA0001"],  # Initial Access
                mitre_techniques=[],
                timestamp=time.time()
            ))
            
        return detections

class Rule:
    def __init__(self, config: dict):
        self.id = config["id"]
        self.title = config["title"]
        self.severity = Severity(config["severity"])
        self.conditions = self._compile_conditions(config["conditions"])
        self.mitre_tactics = config.get("mitre_tactics", [])
        self.mitre_techniques = config.get("mitre_techniques", [])
        
    def matches(self, event: dict) -> bool:
        for condition in self.conditions:
            if not condition.evaluate(event):
                return False
        return True

# Example rules in YAML
RULES_EXAMPLE = """
- id: brute_force_ssh
  title: SSH Brute Force Detected
  severity: high
  conditions:
    - field: source_type
      operator: equals
      value: sshd
    - field: message
      operator: contains
      value: "Failed password"
    - field: _count_1h
      operator: greater_than
      value: 10
  mitre_tactics:
    - TA0006  # Credential Access
  mitre_techniques:
    - T1110.001  # Brute Force: Password Guessing

- id: suspicious_outbound
  title: Suspicious Outbound Connection
  severity: medium
  conditions:
    - field: source_type
      operator: equals
      value: firewall
    - field: direction
      operator: equals
      value: outbound
    - field: dest_port
      operator: in
      value: [4444, 5555, 6666, 31337]
  mitre_tactics:
    - TA0011  # Command and Control
  mitre_techniques:
    - T1571  # Non-Standard Port

- id: privilege_escalation
  title: Potential Privilege Escalation
  severity: critical
  conditions:
    - field: source_type
      operator: equals
      value: linux_audit
    - field: syscall
      operator: in
      value: [setuid, setgid, setreuid, setregid]
    - field: success
      operator: equals
      value: true
  mitre_tactics:
    - TA0004  # Privilege Escalation
  mitre_techniques:
    - T1548  # Abuse Elevation Control Mechanism
"""
```

### 3. Incident Manager (Go)

Incident lifecycle management and response coordination.

```go
// incident/manager.go

package incident

type IncidentStatus string

const (
    StatusNew          IncidentStatus = "new"
    StatusTriaging     IncidentStatus = "triaging"
    StatusInProgress   IncidentStatus = "in_progress"
    StatusContained    IncidentStatus = "contained"
    StatusResolved     IncidentStatus = "resolved"
    StatusClosed       IncidentStatus = "closed"
)

type Severity string

const (
    SeverityCritical Severity = "critical"
    SeverityHigh     Severity = "high"
    SeverityMedium   Severity = "medium"
    SeverityLow      Severity = "low"
)

type Incident struct {
    ID              uuid.UUID       `json:"id"`
    Title           string          `json:"title"`
    Description     string          `json:"description"`
    Status          IncidentStatus  `json:"status"`
    Severity        Severity        `json:"severity"`
    
    // Classification
    Category        string          `json:"category"`
    MitreTactics    []string        `json:"mitre_tactics"`
    MitreTechniques []string        `json:"mitre_techniques"`
    
    // Related data
    Alerts          []uuid.UUID     `json:"alerts"`
    Events          []string        `json:"events"`
    Indicators      []IOC           `json:"indicators"`
    
    // Assignment
    AssignedTo      *uuid.UUID      `json:"assigned_to"`
    Team            string          `json:"team"`
    
    // Timeline
    CreatedAt       time.Time       `json:"created_at"`
    TriagedAt       *time.Time      `json:"triaged_at"`
    ResolvedAt      *time.Time      `json:"resolved_at"`
    ClosedAt        *time.Time      `json:"closed_at"`
    
    // Response
    Playbook        string          `json:"playbook"`
    Actions         []Action        `json:"actions"`
    Notes           []Note          `json:"notes"`
}

type IOC struct {
    Type  string `json:"type"`  // ip, domain, hash, email
    Value string `json:"value"`
    Tags  []string `json:"tags"`
}

type Action struct {
    ID          uuid.UUID  `json:"id"`
    Type        string     `json:"type"`
    Description string     `json:"description"`
    Status      string     `json:"status"`
    ExecutedBy  uuid.UUID  `json:"executed_by"`
    ExecutedAt  time.Time  `json:"executed_at"`
    Result      string     `json:"result"`
}

type Manager struct {
    repo       Repository
    alertMgr   *alert.Manager
    playbooks  *PlaybookRunner
    notifier   *Notifier
    kafka      *kafka.Producer
}

func (m *Manager) CreateFromAlerts(ctx context.Context, alertIDs []uuid.UUID) (*Incident, error) {
    // Fetch alerts
    alerts, err := m.alertMgr.GetByIDs(ctx, alertIDs)
    if err != nil {
        return nil, err
    }
    
    // Determine severity (highest among alerts)
    severity := m.calculateSeverity(alerts)
    
    // Extract IOCs
    indicators := m.extractIOCs(alerts)
    
    // Collect MITRE mappings
    tactics, techniques := m.collectMITRE(alerts)
    
    incident := &Incident{
        ID:              uuid.New(),
        Title:           m.generateTitle(alerts),
        Description:     m.generateDescription(alerts),
        Status:          StatusNew,
        Severity:        severity,
        Alerts:          alertIDs,
        Indicators:      indicators,
        MitreTactics:    tactics,
        MitreTechniques: techniques,
        CreatedAt:       time.Now().UTC(),
    }
    
    // Save
    if err := m.repo.Save(ctx, incident); err != nil {
        return nil, err
    }
    
    // Emit event
    m.kafka.Publish("opsconsole.incidents.created", incident)
    
    // Auto-triage for critical
    if severity == SeverityCritical {
        go m.autoTriage(context.Background(), incident)
    }
    
    // Notify
    m.notifier.NotifyNewIncident(incident)
    
    return incident, nil
}

func (m *Manager) autoTriage(ctx context.Context, incident *Incident) {
    // Find matching playbook
    playbook := m.playbooks.FindMatch(incident)
    if playbook == nil {
        return
    }
    
    incident.Playbook = playbook.ID
    incident.Status = StatusTriaging
    now := time.Now().UTC()
    incident.TriagedAt = &now
    
    // Run initial playbook actions
    for _, action := range playbook.AutoActions {
        result, err := m.playbooks.Execute(ctx, incident, action)
        incident.Actions = append(incident.Actions, Action{
            ID:          uuid.New(),
            Type:        action.Type,
            Description: action.Description,
            Status:      "completed",
            ExecutedAt:  time.Now().UTC(),
            Result:      result,
        })
        
        if err != nil {
            break
        }
    }
    
    m.repo.Save(ctx, incident)
}

func (m *Manager) AddNote(ctx context.Context, incidentID uuid.UUID, note Note) error {
    incident, err := m.repo.Get(ctx, incidentID)
    if err != nil {
        return err
    }
    
    note.ID = uuid.New()
    note.CreatedAt = time.Now().UTC()
    incident.Notes = append(incident.Notes, note)
    
    return m.repo.Save(ctx, incident)
}

func (m *Manager) Resolve(ctx context.Context, incidentID uuid.UUID, resolution string) error {
    incident, err := m.repo.Get(ctx, incidentID)
    if err != nil {
        return err
    }
    
    incident.Status = StatusResolved
    now := time.Now().UTC()
    incident.ResolvedAt = &now
    
    incident.Notes = append(incident.Notes, Note{
        ID:        uuid.New(),
        Type:      "resolution",
        Content:   resolution,
        CreatedAt: now,
    })
    
    m.repo.Save(ctx, incident)
    m.kafka.Publish("opsconsole.incidents.resolved", incident)
    m.notifier.NotifyResolved(incident)
    
    return nil
}
```

### 4. Alert Manager (Go)

Alert deduplication, correlation, and routing.

```go
// alert/manager.go

package alert

type Alert struct {
    ID          uuid.UUID  `json:"id"`
    RuleID      string     `json:"rule_id"`
    Severity    string     `json:"severity"`
    Title       string     `json:"title"`
    Description string     `json:"description"`
    
    // Deduplication
    Fingerprint string     `json:"fingerprint"`
    Count       int        `json:"count"`
    FirstSeen   time.Time  `json:"first_seen"`
    LastSeen    time.Time  `json:"last_seen"`
    
    // Related
    SourceEvents []string  `json:"source_events"`
    IncidentID   *uuid.UUID `json:"incident_id"`
    
    // Status
    Status       string    `json:"status"`  // firing, acknowledged, resolved
    AckedBy      *uuid.UUID `json:"acked_by"`
    AckedAt      *time.Time `json:"acked_at"`
}

type Manager struct {
    repo      Repository
    cache     *redis.Client
    notifier  *Notifier
}

func (m *Manager) Process(ctx context.Context, detection *Detection) (*Alert, error) {
    // Generate fingerprint for deduplication
    fingerprint := m.generateFingerprint(detection)
    
    // Check for existing alert
    existing, err := m.repo.GetByFingerprint(ctx, fingerprint)
    if err == nil && existing != nil {
        // Update existing
        existing.Count++
        existing.LastSeen = time.Now().UTC()
        existing.SourceEvents = append(existing.SourceEvents, detection.SourceEvents...)
        
        return existing, m.repo.Save(ctx, existing)
    }
    
    // Create new alert
    alert := &Alert{
        ID:           uuid.New(),
        RuleID:       detection.RuleID,
        Severity:     string(detection.Severity),
        Title:        detection.Title,
        Description:  detection.Description,
        Fingerprint:  fingerprint,
        Count:        1,
        FirstSeen:    time.Now().UTC(),
        LastSeen:     time.Now().UTC(),
        SourceEvents: detection.SourceEvents,
        Status:       "firing",
    }
    
    if err := m.repo.Save(ctx, alert); err != nil {
        return nil, err
    }
    
    // Route notifications
    m.route(alert)
    
    return alert, nil
}

func (m *Manager) generateFingerprint(d *Detection) string {
    data := fmt.Sprintf("%s|%s|%s",
        d.RuleID,
        d.Title,
        strings.Join(d.MitreTechniques, ","),
    )
    hash := sha256.Sum256([]byte(data))
    return hex.EncodeToString(hash[:16])
}

func (m *Manager) route(alert *Alert) {
    routes := m.getRoutes(alert)
    
    for _, route := range routes {
        switch route.Type {
        case "slack":
            m.notifier.SendSlack(route.Target, alert)
        case "pagerduty":
            m.notifier.SendPagerDuty(route.Target, alert)
        case "email":
            m.notifier.SendEmail(route.Target, alert)
        case "webhook":
            m.notifier.SendWebhook(route.Target, alert)
        }
    }
}
```

---

## Database Schema

```sql
-- Incidents
CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title VARCHAR(500) NOT NULL,
    description TEXT,
    status VARCHAR(20) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    category VARCHAR(100),
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    assigned_to UUID REFERENCES users(id),
    team VARCHAR(100),
    playbook VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    triaged_at TIMESTAMP WITH TIME ZONE,
    resolved_at TIMESTAMP WITH TIME ZONE,
    closed_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_incidents_status ON incidents(status);
CREATE INDEX idx_incidents_severity ON incidents(severity);
CREATE INDEX idx_incidents_created ON incidents(created_at);

-- Alerts
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    fingerprint VARCHAR(64) NOT NULL,
    count INTEGER DEFAULT 1,
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    source_events TEXT[],
    incident_id UUID REFERENCES incidents(id),
    status VARCHAR(20) DEFAULT 'firing',
    acked_by UUID REFERENCES users(id),
    acked_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_alerts_fingerprint ON alerts(fingerprint);
CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_severity ON alerts(severity);

-- Detection Rules
CREATE TABLE rules (
    id VARCHAR(100) PRIMARY KEY,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL,
    conditions JSONB NOT NULL,
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- IOCs
CREATE TABLE iocs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type VARCHAR(50) NOT NULL,
    value VARCHAR(500) NOT NULL,
    tags TEXT[],
    source VARCHAR(100),
    incident_id UUID REFERENCES incidents(id),
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE,
    UNIQUE(type, value)
);

CREATE INDEX idx_iocs_type ON iocs(type);
CREATE INDEX idx_iocs_value ON iocs(value);

-- Actions/Timeline
CREATE TABLE incident_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id),
    type VARCHAR(50) NOT NULL,
    description TEXT,
    status VARCHAR(20),
    executed_by UUID REFERENCES users(id),
    executed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    result TEXT
);

-- Notes
CREATE TABLE incident_notes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id),
    type VARCHAR(50) NOT NULL,
    content TEXT NOT NULL,
    author_id UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
```

---

## Kafka Topics

```yaml
topics:
  # Log ingestion
  - name: logs.application
    partitions: 24
    retention: 7d
    
  - name: logs.infrastructure
    partitions: 24
    retention: 7d
    
  - name: logs.security
    partitions: 12
    retention: 30d
    
  # Alerts
  - name: alerts.raw
    partitions: 12
    retention: 30d
    
  - name: alerts.processed
    partitions: 12
    retention: 30d
    
  # Incidents
  - name: opsconsole.incidents.created
    partitions: 6
    retention: 90d
    
  - name: opsconsole.incidents.updated
    partitions: 6
    retention: 90d
    
  - name: opsconsole.incidents.resolved
    partitions: 6
    retention: 365d
```

---

## API Specification

```yaml
openapi: 3.0.3
info:
  title: OpsConsole API
  version: 1.0.0

paths:
  /v1/incidents:
    get:
      summary: List incidents
      parameters:
        - name: status
          in: query
          schema:
            type: string
        - name: severity
          in: query
          schema:
            type: string
    post:
      summary: Create incident
      
  /v1/incidents/{id}:
    get:
      summary: Get incident
    patch:
      summary: Update incident
      
  /v1/incidents/{id}/notes:
    post:
      summary: Add note
      
  /v1/incidents/{id}/resolve:
    post:
      summary: Resolve incident
      
  /v1/alerts:
    get:
      summary: List alerts
      
  /v1/alerts/{id}/acknowledge:
    post:
      summary: Acknowledge alert
      
  /v1/search:
    post:
      summary: Search logs
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                query:
                  type: string
                from:
                  type: string
                  format: date-time
                to:
                  type: string
                  format: date-time
                  
  /v1/rules:
    get:
      summary: List detection rules
    post:
      summary: Create rule
```

---

## Directory Structure

```
opsconsole/
├── cmd/
│   ├── api/main.go
│   ├── collector/main.go
│   └── detector/main.go
├── internal/
│   ├── collector/
│   ├── detection/
│   ├── alert/
│   ├── incident/
│   └── search/
├── pkg/
│   └── mitre/
├── rules/
│   └── default.yaml
├── api/openapi.yaml
├── deployments/
│   ├── kubernetes/
│   └── terraform/
└── README.md
```
