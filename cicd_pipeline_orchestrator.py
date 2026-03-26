"""
CI/CD Pipeline Orchestrator
-----------------------------
Simulates a production-grade CI/CD pipeline with:
- Stage execution tracking (BUILD / UNIT_TEST / SECURITY_SCAN / PERF_TEST / DEPLOY)
- Deployment quality gates: test pass rate, coverage, CVE count, latency regression
- Gate decisions: PROCEED / WARN_PROCEED / BLOCK
- Environment promotion logic (DEV → STAGING → PROD) with pre-promotion gate checks
- Rollback tracking: records previous image tag per environment for rollback
- Required vs optional stage classification
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class PipelineStage(str, Enum):
    BUILD = "BUILD"
    UNIT_TEST = "UNIT_TEST"
    SECURITY_SCAN = "SECURITY_SCAN"
    INTEGRATION_TEST = "INTEGRATION_TEST"
    PERF_TEST = "PERF_TEST"
    DEPLOY_STAGING = "DEPLOY_STAGING"
    SMOKE_TEST = "SMOKE_TEST"
    DEPLOY_PROD = "DEPLOY_PROD"


class StageStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    WARNING = "WARNING"


class GateDecision(str, Enum):
    PROCEED = "PROCEED"
    WARN_PROCEED = "WARN_PROCEED"
    BLOCK = "BLOCK"


class Environment(str, Enum):
    DEV = "DEV"
    STAGING = "STAGING"
    PROD = "PROD"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class StageResult:
    stage: PipelineStage
    status: StageStatus
    duration_seconds: float
    metrics: dict = field(default_factory=dict)
    message: str = ""


@dataclass
class PipelineRun:
    run_id: str
    branch: str
    commit_sha: str
    target_environment: Environment
    stages: dict[PipelineStage, StageResult] = field(default_factory=dict)
    gate_decision: Optional[GateDecision] = None
    gate_reasons: list[str] = field(default_factory=list)


@dataclass
class EnvironmentState:
    environment: Environment
    current_sha: Optional[str] = None
    previous_sha: Optional[str] = None
    current_image_tag: Optional[str] = None
    previous_image_tag: Optional[str] = None


@dataclass
class PromotionResult:
    from_env: Environment
    to_env: Environment
    run_id: str
    decision: GateDecision
    reasons: list[str]
    promoted: bool


# ---------------------------------------------------------------------------
# Gate thresholds
# ---------------------------------------------------------------------------

THRESHOLDS = {
    "min_test_pass_rate": 0.95,      # 95% test pass rate required
    "warn_test_pass_rate": 0.98,     # warn below 98%
    "min_coverage_pct": 80.0,        # 80% coverage required
    "warn_coverage_pct": 90.0,       # warn below 90%
    "max_critical_cves": 0,          # zero critical CVEs allowed
    "max_high_cves": 2,              # max 2 high CVEs before block
    "warn_high_cves": 1,             # warn on any high CVE
    "max_latency_regression_pct": 20.0,  # block if latency regressed >20%
    "warn_latency_regression_pct": 10.0, # warn if >10%
}

REQUIRED_STAGES = {
    Environment.STAGING: {PipelineStage.BUILD, PipelineStage.UNIT_TEST, PipelineStage.SECURITY_SCAN},
    Environment.PROD: {
        PipelineStage.BUILD, PipelineStage.UNIT_TEST, PipelineStage.SECURITY_SCAN,
        PipelineStage.INTEGRATION_TEST, PipelineStage.SMOKE_TEST,
    },
}


# ---------------------------------------------------------------------------
# CI/CD Pipeline Orchestrator
# ---------------------------------------------------------------------------

class CICDPipelineOrchestrator:
    """
    Tracks pipeline stage execution, evaluates quality gates, and manages
    environment promotion decisions with rollback state tracking.
    """

    def __init__(self):
        self._runs: dict[str, PipelineRun] = {}
        self._env_states: dict[Environment, EnvironmentState] = {
            env: EnvironmentState(environment=env) for env in Environment
        }

    def create_run(
        self,
        run_id: str,
        branch: str,
        commit_sha: str,
        target_environment: Environment,
    ) -> PipelineRun:
        run = PipelineRun(
            run_id=run_id,
            branch=branch,
            commit_sha=commit_sha,
            target_environment=target_environment,
        )
        self._runs[run_id] = run
        return run

    def record_stage(
        self,
        run_id: str,
        stage: PipelineStage,
        status: StageStatus,
        duration_seconds: float,
        metrics: dict | None = None,
        message: str = "",
    ) -> StageResult:
        run = self._runs[run_id]
        result = StageResult(
            stage=stage,
            status=status,
            duration_seconds=duration_seconds,
            metrics=metrics or {},
            message=message,
        )
        run.stages[stage] = result
        return result

    def evaluate_quality_gate(self, run_id: str) -> tuple[GateDecision, list[str]]:
        """
        Evaluate deployment quality gate from accumulated stage metrics.
        Returns (decision, list_of_reasons).
        """
        run = self._runs[run_id]
        blocks: list[str] = []
        warnings: list[str] = []

        # --- Unit test pass rate ---
        ut = run.stages.get(PipelineStage.UNIT_TEST)
        if ut and ut.metrics:
            pass_rate = ut.metrics.get("pass_rate", 1.0)
            if pass_rate < THRESHOLDS["min_test_pass_rate"]:
                blocks.append(f"Test pass rate {pass_rate:.1%} below required {THRESHOLDS['min_test_pass_rate']:.0%}")
            elif pass_rate < THRESHOLDS["warn_test_pass_rate"]:
                warnings.append(f"Test pass rate {pass_rate:.1%} below warning threshold {THRESHOLDS['warn_test_pass_rate']:.0%}")

            coverage = ut.metrics.get("coverage_pct", 100.0)
            if coverage < THRESHOLDS["min_coverage_pct"]:
                blocks.append(f"Coverage {coverage:.1f}% below required {THRESHOLDS['min_coverage_pct']:.0f}%")
            elif coverage < THRESHOLDS["warn_coverage_pct"]:
                warnings.append(f"Coverage {coverage:.1f}% below warning threshold {THRESHOLDS['warn_coverage_pct']:.0f}%")

        # --- Security scan ---
        sec = run.stages.get(PipelineStage.SECURITY_SCAN)
        if sec and sec.metrics:
            critical_cves = sec.metrics.get("critical_cves", 0)
            high_cves = sec.metrics.get("high_cves", 0)
            if critical_cves > THRESHOLDS["max_critical_cves"]:
                blocks.append(f"Security scan: {critical_cves} critical CVE(s) — zero tolerance")
            if high_cves > THRESHOLDS["max_high_cves"]:
                blocks.append(f"Security scan: {high_cves} high CVEs exceeds limit {THRESHOLDS['max_high_cves']}")
            elif high_cves >= THRESHOLDS["warn_high_cves"]:
                warnings.append(f"Security scan: {high_cves} high CVE(s) detected")

        # --- Performance test ---
        perf = run.stages.get(PipelineStage.PERF_TEST)
        if perf and perf.metrics:
            lat_regression = perf.metrics.get("latency_regression_pct", 0.0)
            if lat_regression > THRESHOLDS["max_latency_regression_pct"]:
                blocks.append(f"Latency regression {lat_regression:.1f}% exceeds block threshold {THRESHOLDS['max_latency_regression_pct']:.0f}%")
            elif lat_regression > THRESHOLDS["warn_latency_regression_pct"]:
                warnings.append(f"Latency regression {lat_regression:.1f}% above warning threshold {THRESHOLDS['warn_latency_regression_pct']:.0f}%")

        # --- Required stage failures ---
        required = REQUIRED_STAGES.get(run.target_environment, set())
        for req_stage in required:
            stage_result = run.stages.get(req_stage)
            if stage_result is None:
                blocks.append(f"Required stage {req_stage.value} not executed")
            elif stage_result.status == StageStatus.FAILED:
                blocks.append(f"Required stage {req_stage.value} FAILED")

        if blocks:
            decision = GateDecision.BLOCK
            reasons = blocks + warnings
        elif warnings:
            decision = GateDecision.WARN_PROCEED
            reasons = warnings
        else:
            decision = GateDecision.PROCEED
            reasons = ["All quality gates passed"]

        run.gate_decision = decision
        run.gate_reasons = reasons
        return decision, reasons

    def evaluate_promotion(
        self,
        run_id: str,
        from_env: Environment,
        to_env: Environment,
    ) -> PromotionResult:
        """
        Evaluate whether a run can be promoted from one environment to the next.
        Runs quality gate checks and returns a PromotionResult.
        """
        decision, reasons = self.evaluate_quality_gate(run_id)
        promoted = decision != GateDecision.BLOCK

        if promoted:
            run = self._runs[run_id]
            env_state = self._env_states[to_env]
            env_state.previous_sha = env_state.current_sha
            env_state.current_sha = run.commit_sha

        return PromotionResult(
            from_env=from_env,
            to_env=to_env,
            run_id=run_id,
            decision=decision,
            reasons=reasons,
            promoted=promoted,
        )

    def rollback_environment(self, environment: Environment) -> Optional[str]:
        """
        Trigger rollback for an environment.
        Returns the previous commit SHA (to re-deploy), or None if no previous state.
        """
        env_state = self._env_states[environment]
        if env_state.previous_sha is None:
            return None
        # Swap current and previous
        env_state.current_sha, env_state.previous_sha = (
            env_state.previous_sha,
            env_state.current_sha,
        )
        return env_state.current_sha

    def get_run(self, run_id: str) -> Optional[PipelineRun]:
        return self._runs.get(run_id)

    def get_environment_state(self, environment: Environment) -> EnvironmentState:
        return self._env_states[environment]
