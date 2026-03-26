"""
Test suite — interAct DevOps Platform POC
25 tests covering:
- Kubernetes deployment controller (health assessment, rollback decisions)
- CI/CD pipeline orchestrator (quality gates, environment promotion)
- Splunk log monitor (alert rules, event ingestion, summary reports)
"""

import pytest

from kubernetes_deployment_controller import (
    DeploymentHealth,
    DeploymentSpec,
    KubernetesDeploymentController,
    PodPhase,
    PodStatus,
    RollingUpdateStatus,
    RollbackDecision,
)
from cicd_pipeline_orchestrator import (
    CICDPipelineOrchestrator,
    Environment,
    GateDecision,
    PipelineStage,
    StageStatus,
)
from splunk_log_monitor import (
    AlertRule,
    AlertStatus,
    DeploymentAuditEntry,
    LogEvent,
    LogSeverity,
    SplunkLogMonitor,
)


# ===========================================================================
# Helpers
# ===========================================================================

def make_pod(name, phase, restarts=0, ready=True, ns="default"):
    return PodStatus(
        pod_name=name,
        phase=phase,
        restart_count=restarts,
        ready=ready,
        container_name="app",
        namespace=ns,
    )


def make_rolling_status(name, ns, desired, ready, available, updated, pods=None):
    return RollingUpdateStatus(
        deployment_name=name,
        namespace=ns,
        desired=desired,
        ready=ready,
        available=available,
        updated=updated,
        pods=pods or [],
    )


def make_log_event(service, level, message, ns="production"):
    return LogEvent(
        timestamp="2026-03-26T10:00:00Z",
        service=service,
        namespace=ns,
        level=level,
        message=message,
    )


# ===========================================================================
# Kubernetes Deployment Controller Tests
# ===========================================================================

class TestKubernetesDeploymentController:

    def setup_method(self):
        self.ctrl = KubernetesDeploymentController()
        spec = DeploymentSpec(
            name="api-gateway",
            namespace="production",
            desired_replicas=4,
            image_tag="v2.1.0",
            previous_image_tag="v2.0.0",
        )
        self.ctrl.register_deployment(spec)

    def _set_status(self, desired, ready, available, updated, pods=None):
        status = make_rolling_status(
            "api-gateway", "production", desired, ready, available, updated, pods or []
        )
        self.ctrl.update_rolling_status(status)

    def test_healthy_deployment(self):
        self._set_status(4, 4, 4, 4, [
            make_pod(f"pod-{i}", PodPhase.RUNNING) for i in range(4)
        ])
        a = self.ctrl.assess_health("api-gateway", "production")
        assert a.health == DeploymentHealth.HEALTHY
        assert a.availability_pct == 1.0
        assert a.rollback_decision == RollbackDecision.NO_ACTION

    def test_degraded_one_pod_pending(self):
        pods = [make_pod(f"pod-{i}", PodPhase.RUNNING) for i in range(3)]
        pods.append(make_pod("pod-3", PodPhase.PENDING, ready=False))
        self._set_status(4, 3, 3, 4, pods)
        a = self.ctrl.assess_health("api-gateway", "production")
        assert a.health == DeploymentHealth.DEGRADED
        assert a.rollback_decision == RollbackDecision.MONITOR_AND_WAIT

    def test_crash_loop_triggers_rollback(self):
        pods = [make_pod(f"pod-{i}", PodPhase.RUNNING) for i in range(2)]
        pods.append(make_pod("pod-2", PodPhase.CRASH_LOOP, restarts=8))
        pods.append(make_pod("pod-3", PodPhase.CRASH_LOOP, restarts=12))
        self._set_status(4, 2, 2, 4, pods)
        a = self.ctrl.assess_health("api-gateway", "production")
        assert a.health == DeploymentHealth.UNAVAILABLE
        assert a.rollback_decision == RollbackDecision.ROLLBACK_TRIGGERED
        assert len(a.crash_loop_pods) == 2

    def test_low_availability_triggers_rollback(self):
        pods = [make_pod(f"pod-{i}", PodPhase.FAILED, ready=False) for i in range(3)]
        pods.append(make_pod("pod-3", PodPhase.RUNNING))
        self._set_status(4, 1, 1, 4, pods)
        a = self.ctrl.assess_health("api-gateway", "production")
        assert a.rollback_decision == RollbackDecision.ROLLBACK_TRIGGERED

    def test_high_restart_pods_tracked(self):
        pods = [make_pod(f"pod-{i}", PodPhase.RUNNING, restarts=4) for i in range(4)]
        self._set_status(4, 4, 4, 4, pods)
        a = self.ctrl.assess_health("api-gateway", "production")
        assert len(a.high_restart_pods) == 4
        assert a.health == DeploymentHealth.DEGRADED

    def test_no_status_returns_unavailable(self):
        a = self.ctrl.assess_health("unknown-service", "production")
        assert a.health == DeploymentHealth.UNAVAILABLE
        assert a.availability_pct == 0.0

    def test_namespace_summary_all_healthy(self):
        for i in range(3):
            spec = DeploymentSpec(f"svc-{i}", "staging", 2, "v1.0")
            self.ctrl.register_deployment(spec)
            status = make_rolling_status(f"svc-{i}", "staging", 2, 2, 2, 2, [
                make_pod(f"svc-{i}-pod-0", PodPhase.RUNNING, ns="staging"),
                make_pod(f"svc-{i}-pod-1", PodPhase.RUNNING, ns="staging"),
            ])
            self.ctrl.update_rolling_status(status)
        summary = self.ctrl.get_namespace_summary("staging")
        assert summary.overall_health == DeploymentHealth.HEALTHY
        assert summary.total_deployments == 3
        assert summary.healthy_count == 3

    def test_namespace_summary_with_critical(self):
        spec = DeploymentSpec("failing-svc", "staging", 4, "v1.0")
        self.ctrl.register_deployment(spec)
        pods = [make_pod(f"fp-{i}", PodPhase.CRASH_LOOP, restarts=10, ns="staging") for i in range(4)]
        status = make_rolling_status("failing-svc", "staging", 4, 0, 0, 4, pods)
        self.ctrl.update_rolling_status(status)
        # Also register a healthy service
        spec2 = DeploymentSpec("healthy-svc", "staging", 2, "v1.0")
        self.ctrl.register_deployment(spec2)
        status2 = make_rolling_status("healthy-svc", "staging", 2, 2, 2, 2, [
            make_pod("h-0", PodPhase.RUNNING, ns="staging"),
            make_pod("h-1", PodPhase.RUNNING, ns="staging"),
        ])
        self.ctrl.update_rolling_status(status2)
        summary = self.ctrl.get_namespace_summary("staging")
        assert summary.overall_health == DeploymentHealth.UNAVAILABLE

    def test_get_rollback_candidates(self):
        pods = [make_pod(f"pod-{i}", PodPhase.CRASH_LOOP, restarts=6) for i in range(4)]
        self._set_status(4, 0, 0, 4, pods)
        candidates = self.ctrl.get_rollback_candidates("production")
        assert len(candidates) == 1
        assert candidates[0].deployment_name == "api-gateway"


# ===========================================================================
# CI/CD Pipeline Orchestrator Tests
# ===========================================================================

class TestCICDPipelineOrchestrator:

    def setup_method(self):
        self.orch = CICDPipelineOrchestrator()

    def _create_run(self, run_id="run-001", env=Environment.PROD):
        return self.orch.create_run(run_id, "main", "abc123", env)

    def test_all_gates_pass_proceed(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        decision, reasons = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.PROCEED

    def test_critical_cve_blocks(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 2, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        decision, reasons = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.BLOCK
        assert any("critical CVE" in r for r in reasons)

    def test_low_test_coverage_blocks(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 65.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        decision, reasons = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.BLOCK

    def test_warn_proceed_on_high_cve(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 1})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        decision, reasons = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.WARN_PROCEED

    def test_missing_required_stage_blocks(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        # UNIT_TEST missing
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        decision, reasons = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.BLOCK

    def test_latency_regression_blocks(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        self.orch.record_stage("run-001", PipelineStage.PERF_TEST, StageStatus.WARNING, 180.0,
                               {"latency_regression_pct": 35.0})
        decision, _ = self.orch.evaluate_quality_gate("run-001")
        assert decision == GateDecision.BLOCK

    def test_environment_promotion_updates_state(self):
        self._create_run()
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        result = self.orch.evaluate_promotion("run-001", Environment.STAGING, Environment.PROD)
        assert result.promoted is True
        assert self.orch.get_environment_state(Environment.PROD).current_sha == "abc123"

    def test_rollback_restores_previous_sha(self):
        # Deploy first run
        self._create_run("run-001")
        self.orch.record_stage("run-001", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-001", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-001", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        self.orch.evaluate_promotion("run-001", Environment.STAGING, Environment.PROD)
        # Deploy second run
        self.orch.create_run("run-002", "main", "def456", Environment.PROD)
        self.orch.record_stage("run-002", PipelineStage.BUILD, StageStatus.PASSED, 45.0)
        self.orch.record_stage("run-002", PipelineStage.UNIT_TEST, StageStatus.PASSED, 120.0,
                               {"pass_rate": 0.99, "coverage_pct": 92.0})
        self.orch.record_stage("run-002", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                               {"critical_cves": 0, "high_cves": 0})
        self.orch.record_stage("run-002", PipelineStage.INTEGRATION_TEST, StageStatus.PASSED, 90.0)
        self.orch.record_stage("run-002", PipelineStage.SMOKE_TEST, StageStatus.PASSED, 30.0)
        self.orch.evaluate_promotion("run-002", Environment.STAGING, Environment.PROD)
        # Rollback
        rolled_back_sha = self.orch.rollback_environment(Environment.PROD)
        assert rolled_back_sha == "abc123"

    def test_rollback_with_no_previous_state(self):
        result = self.orch.rollback_environment(Environment.PROD)
        assert result is None


# ===========================================================================
# Splunk Log Monitor Tests
# ===========================================================================

class TestSplunkLogMonitor:

    def setup_method(self):
        self.monitor = SplunkLogMonitor()
        # Register standard alert rules
        self.monitor.register_rule(AlertRule(
            rule_id="R001",
            name="OOM Killed",
            match_level="ERROR",
            match_keywords=["OOMKilled", "out of memory"],
            exclude_keywords=["test", "mock"],
            severity=LogSeverity.CRITICAL,
            threshold_count=1,
        ))
        self.monitor.register_rule(AlertRule(
            rule_id="R002",
            name="Connection Timeout",
            match_level=None,
            match_keywords=["connection timeout", "timed out"],
            exclude_keywords=["test"],
            severity=LogSeverity.WARNING,
            threshold_count=2,
        ))
        self.monitor.register_rule(AlertRule(
            rule_id="R003",
            name="Deployment Started",
            match_level="INFO",
            match_keywords=["deployment started", "rolling update initiated"],
            exclude_keywords=[],
            severity=LogSeverity.INFO,
            threshold_count=1,
        ))

    def test_critical_alert_fires_on_oom(self):
        event = make_log_event("api-gateway", "ERROR", "Pod api-pod-1 OOMKilled — container exceeded memory limit")
        fired = self.monitor.ingest_event(event)
        assert len(fired) == 1
        assert fired[0].severity == LogSeverity.CRITICAL
        assert fired[0].rule_id == "R001"

    def test_warning_alert_requires_threshold(self):
        event1 = make_log_event("payment-svc", "WARN", "Database connection timeout after 30s")
        fired1 = self.monitor.ingest_event(event1)
        assert len(fired1) == 0  # below threshold of 2

        event2 = make_log_event("payment-svc", "WARN", "API call timed out — retrying")
        fired2 = self.monitor.ingest_event(event2)
        assert len(fired2) == 1
        assert fired2[0].rule_id == "R002"

    def test_exclusion_keyword_suppresses_match(self):
        event = make_log_event("api-gateway", "ERROR", "test OOMKilled scenario — mock data")
        fired = self.monitor.ingest_event(event)
        assert len(fired) == 0  # excluded by "test" keyword

    def test_info_alert_fires_on_deployment(self):
        event = make_log_event("deploy-controller", "INFO", "Deployment started for api-gateway v2.1.0")
        fired = self.monitor.ingest_event(event)
        assert len(fired) == 1
        assert fired[0].severity == LogSeverity.INFO

    def test_alert_resolve(self):
        event = make_log_event("api-gateway", "ERROR", "OOMKilled container restart detected")
        self.monitor.ingest_event(event)
        resolved = self.monitor.resolve_alert("R001", "api-gateway", "production")
        assert resolved is True
        firing = self.monitor.get_firing_alerts(LogSeverity.CRITICAL)
        assert len(firing) == 0

    def test_batch_ingestion(self):
        events = [
            make_log_event("svc-a", "ERROR", "OOMKilled — pod restarted"),
            make_log_event("svc-b", "INFO", "rolling update initiated for svc-b v1.5"),
            make_log_event("svc-c", "WARN", "connection timeout on DB read"),
            make_log_event("svc-c", "WARN", "timed out waiting for upstream"),
        ]
        fired = self.monitor.ingest_batch(events)
        assert len(fired) >= 3  # OOM + deploy info + timeout threshold reached

    def test_summary_report_counts(self):
        events = [
            make_log_event("svc-a", "ERROR", "OOMKilled — container killed"),
            make_log_event("svc-b", "INFO", "deployment started for v2.0"),
            make_log_event("svc-c", "WARN", "connection timeout occurred"),
            make_log_event("svc-c", "WARN", "timed out on downstream call"),
        ]
        self.monitor.ingest_batch(events)
        report = self.monitor.generate_summary_report()
        assert report.total_events_processed == 4
        assert report.critical_alert_count >= 1
        assert report.info_alert_count >= 1

    def test_deployment_audit_record(self):
        entry = DeploymentAuditEntry(
            service="api-gateway",
            namespace="production",
            event_type="DEPLOY_COMPLETE",
            image_tag="v2.1.0",
            timestamp="2026-03-26T10:30:00Z",
            outcome="SUCCESS",
        )
        self.monitor.record_deployment_audit(entry)
        report = self.monitor.generate_summary_report()
        assert len(report.deployment_audit) == 1
        assert report.deployment_audit[0].event_type == "DEPLOY_COMPLETE"
