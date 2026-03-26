"""
Splunk Log Monitor
-------------------
Simulates production Splunk-style log monitoring for containerised deployments:
- Log stream ingestion with structured field parsing
- Pattern-based alert rule evaluation (regex-free, field-match approach)
- Severity classification: INFO / WARNING / CRITICAL
- Alert deduplication and suppression window
- Deployment audit log aggregation per service/namespace
- Operational summary report generation
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from datetime import datetime


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class LogSeverity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    FIRING = "FIRING"
    RESOLVED = "RESOLVED"
    SUPPRESSED = "SUPPRESSED"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class LogEvent:
    timestamp: str
    service: str
    namespace: str
    level: str          # raw log level string (e.g. "ERROR", "WARN", "INFO")
    message: str
    fields: dict = field(default_factory=dict)  # extra structured fields


@dataclass
class AlertRule:
    rule_id: str
    name: str
    match_level: Optional[str]          # match on log level (e.g. "ERROR")
    match_keywords: list[str]           # match if ANY keyword in message
    exclude_keywords: list[str]         # skip if ANY exclusion keyword present
    severity: LogSeverity
    threshold_count: int = 1            # alert after N matching events
    suppress_after_n: int = 10          # stop alerting after N alerts (dedup)


@dataclass
class FiredAlert:
    rule_id: str
    rule_name: str
    severity: LogSeverity
    service: str
    namespace: str
    match_count: int
    status: AlertStatus
    triggering_messages: list[str]
    first_seen: str
    last_seen: str


@dataclass
class DeploymentAuditEntry:
    service: str
    namespace: str
    event_type: str      # e.g. "DEPLOY_START", "DEPLOY_COMPLETE", "ROLLBACK"
    image_tag: str
    timestamp: str
    outcome: str         # "SUCCESS" / "FAILURE" / "IN_PROGRESS"


@dataclass
class MonitorSummaryReport:
    generated_at: str
    total_events_processed: int
    total_alerts_fired: int
    critical_alert_count: int
    warning_alert_count: int
    info_alert_count: int
    suppressed_alert_count: int
    top_alerting_services: list[str]
    deployment_audit: list[DeploymentAuditEntry]
    fired_alerts: list[FiredAlert]


# ---------------------------------------------------------------------------
# Splunk Log Monitor
# ---------------------------------------------------------------------------

class SplunkLogMonitor:
    """
    Ingests structured log events, evaluates alert rules, and produces
    operational summary reports for containerised deployments.
    """

    def __init__(self):
        self._rules: dict[str, AlertRule] = {}
        self._events: list[LogEvent] = []
        self._alerts: dict[str, FiredAlert] = {}  # key: rule_id + service + namespace
        self._audit_log: list[DeploymentAuditEntry] = []
        self._rule_match_counts: dict[str, dict[str, int]] = {}  # rule_id → service:ns → count

    def register_rule(self, rule: AlertRule) -> None:
        """Register an alert rule."""
        self._rules[rule.rule_id] = rule

    def ingest_event(self, event: LogEvent) -> list[FiredAlert]:
        """
        Ingest a log event, evaluate all rules, return any newly fired alerts.
        """
        self._events.append(event)
        newly_fired: list[FiredAlert] = []

        for rule in self._rules.values():
            if not self._event_matches_rule(event, rule):
                continue

            svc_key = f"{event.service}:{event.namespace}"
            counts = self._rule_match_counts.setdefault(rule.rule_id, {})
            counts[svc_key] = counts.get(svc_key, 0) + 1
            match_count = counts[svc_key]

            if match_count < rule.threshold_count:
                continue

            alert_key = f"{rule.rule_id}:{svc_key}"
            existing = self._alerts.get(alert_key)

            if existing and existing.status == AlertStatus.SUPPRESSED:
                continue

            if existing and existing.match_count >= rule.suppress_after_n:
                existing.status = AlertStatus.SUPPRESSED
                continue

            if existing:
                existing.match_count = match_count
                existing.last_seen = event.timestamp
                if len(existing.triggering_messages) < 5:
                    existing.triggering_messages.append(event.message)
            else:
                alert = FiredAlert(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    service=event.service,
                    namespace=event.namespace,
                    match_count=match_count,
                    status=AlertStatus.FIRING,
                    triggering_messages=[event.message],
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                )
                self._alerts[alert_key] = alert
                newly_fired.append(alert)

        return newly_fired

    def ingest_batch(self, events: list[LogEvent]) -> list[FiredAlert]:
        """Ingest multiple events and return all fired alerts."""
        all_fired: list[FiredAlert] = []
        for event in events:
            all_fired.extend(self.ingest_event(event))
        return all_fired

    def resolve_alert(self, rule_id: str, service: str, namespace: str) -> bool:
        """Mark an alert as resolved. Returns True if found and resolved."""
        alert_key = f"{rule_id}:{service}:{namespace}"
        alert = self._alerts.get(alert_key)
        if alert and alert.status == AlertStatus.FIRING:
            alert.status = AlertStatus.RESOLVED
            return True
        return False

    def record_deployment_audit(self, entry: DeploymentAuditEntry) -> None:
        """Record a deployment lifecycle event."""
        self._audit_log.append(entry)

    def get_firing_alerts(self, severity: Optional[LogSeverity] = None) -> list[FiredAlert]:
        """Return all currently firing alerts, optionally filtered by severity."""
        alerts = [a for a in self._alerts.values() if a.status == AlertStatus.FIRING]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return alerts

    def generate_summary_report(self) -> MonitorSummaryReport:
        """Generate an operational summary report."""
        all_alerts = list(self._alerts.values())
        fired = [a for a in all_alerts if a.status == AlertStatus.FIRING]
        suppressed = [a for a in all_alerts if a.status == AlertStatus.SUPPRESSED]

        critical = [a for a in fired if a.severity == LogSeverity.CRITICAL]
        warnings = [a for a in fired if a.severity == LogSeverity.WARNING]
        infos = [a for a in fired if a.severity == LogSeverity.INFO]

        # Top alerting services by alert count
        svc_counts: dict[str, int] = {}
        for a in fired:
            svc_counts[a.service] = svc_counts.get(a.service, 0) + 1
        top_services = sorted(svc_counts, key=lambda s: svc_counts[s], reverse=True)[:5]

        return MonitorSummaryReport(
            generated_at=datetime.utcnow().isoformat() + "Z",
            total_events_processed=len(self._events),
            total_alerts_fired=len(all_alerts),
            critical_alert_count=len(critical),
            warning_alert_count=len(warnings),
            info_alert_count=len(infos),
            suppressed_alert_count=len(suppressed),
            top_alerting_services=top_services,
            deployment_audit=list(self._audit_log),
            fired_alerts=fired,
        )

    # ---------------------------------------------------------------------------
    # Internal helpers
    # ---------------------------------------------------------------------------

    @staticmethod
    def _event_matches_rule(event: LogEvent, rule: AlertRule) -> bool:
        """Return True if the event matches the rule's criteria."""
        # Level match
        if rule.match_level and event.level.upper() != rule.match_level.upper():
            return False

        # Exclusion keywords — skip if any present
        msg_lower = event.message.lower()
        if any(kw.lower() in msg_lower for kw in rule.exclude_keywords):
            return False

        # Keyword match — at least one must match
        if rule.match_keywords:
            return any(kw.lower() in msg_lower for kw in rule.match_keywords)

        # No keywords required — level match alone is sufficient
        return True
