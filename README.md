# interAct DevOps Platform POC

Production-grade DevOps platform toolkit demonstrating Kubernetes deployment orchestration, CI/CD pipeline quality gates, and Splunk-style log monitoring — built for the Senior DevOps Engineer contract role (£550-700/day, Outside IR35, 100% Remote).

## What It Demonstrates

| Component | Capability |
|-----------|-----------|
| **Kubernetes Deployment Controller** | Rolling update tracking, CrashLoopBackOff detection, availability assessment (HEALTHY/DEGRADED/CRITICAL/UNAVAILABLE), rollback trigger logic, namespace fleet summary |
| **CI/CD Pipeline Orchestrator** | Stage execution tracking (BUILD/UNIT_TEST/SECURITY_SCAN/INTEGRATION_TEST/PERF_TEST/DEPLOY), deployment quality gates (test pass rate/coverage/CVE count/latency regression), PROCEED/WARN_PROCEED/BLOCK decisions, environment promotion with rollback |
| **Splunk Log Monitor** | Log stream ingestion, pattern-based alert rule evaluation, severity classification (INFO/WARNING/CRITICAL), alert deduplication/suppression, deployment audit trail, operational summary report |

## Architecture

```
kubernetes_deployment_controller.py  — Pod health, rollback decisions, namespace fleet summary
cicd_pipeline_orchestrator.py        — Pipeline stage tracking, quality gates, environment promotion
splunk_log_monitor.py                — Log ingestion, alert rules, severity classification, audit log
test_devops_platform.py              — 26 tests covering all modules (100% pass)
```

## Key Patterns

**Kubernetes Rollback Decision:**
```python
ctrl = KubernetesDeploymentController()
ctrl.register_deployment(DeploymentSpec("api-gateway", "production", 4, "v2.1.0"))
ctrl.update_rolling_status(RollingUpdateStatus(..., pods=[
    PodStatus("pod-1", PodPhase.CRASH_LOOP, restart_count=8, ...)
]))
assessment = ctrl.assess_health("api-gateway", "production")
# health: UNAVAILABLE | rollback_decision: ROLLBACK_TRIGGERED
```

**CI/CD Quality Gate:**
```python
orch = CICDPipelineOrchestrator()
run = orch.create_run("run-001", "main", "sha123", Environment.PROD)
orch.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 60.0,
                  {"critical_cves": 0, "high_cves": 1})
decision, reasons = orch.evaluate_quality_gate("run-001")
# decision: WARN_PROCEED | reasons: ["Security scan: 1 high CVE(s) detected"]
```

**Splunk Log Alert:**
```python
monitor = SplunkLogMonitor()
monitor.register_rule(AlertRule(
    rule_id="R001", name="OOM Killed",
    match_level="ERROR", match_keywords=["OOMKilled"],
    exclude_keywords=["test"], severity=LogSeverity.CRITICAL, threshold_count=1
))
fired = monitor.ingest_event(LogEvent(..., level="ERROR", message="Pod OOMKilled"))
# fired: [FiredAlert(severity=CRITICAL, status=FIRING)]
```

## Tests

```
pytest test_devops_platform.py -v
# 26 passed in 0.27s
```

## Tech Stack

Python · dataclasses/enums · pytest · Pure-Python (no K8s SDK or Splunk API required)

## Maps To Production

| This POC | Production Equivalent |
|----------|-----------------------|
| `KubernetesDeploymentController` | kubectl rollout status + K8s events API |
| `RollbackDecision.ROLLBACK_TRIGGERED` | kubectl rollout undo / ArgoCD sync rollback |
| `CICDPipelineOrchestrator` | GitLab CI / GitHub Actions / AWS CodePipeline |
| `evaluate_promotion()` | Environment promotion gates in GitOps pipelines |
| `SplunkLogMonitor` | Splunk saved searches + alert manager + HEC forwarder |
| `DeploymentAuditEntry` | Splunk deployment audit index |
