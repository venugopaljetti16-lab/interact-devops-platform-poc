"""
Kubernetes Deployment Controller
---------------------------------
Simulates production Kubernetes deployment orchestration:
- Rolling update tracking with replica health assessment
- CrashLoopBackOff and pod failure detection
- Container restart rate monitoring with alert thresholds
- Rollback trigger logic (threshold breaches or health gate failure)
- Fleet health assessment: HEALTHY / DEGRADED / CRITICAL / UNAVAILABLE
- Deployment audit trail with per-namespace summaries
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class DeploymentHealth(str, Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"
    UNAVAILABLE = "UNAVAILABLE"


class PodPhase(str, Enum):
    RUNNING = "Running"
    PENDING = "Pending"
    FAILED = "Failed"
    CRASH_LOOP = "CrashLoopBackOff"
    TERMINATING = "Terminating"
    COMPLETED = "Completed"


class RollbackDecision(str, Enum):
    NO_ACTION = "NO_ACTION"
    ROLLBACK_TRIGGERED = "ROLLBACK_TRIGGERED"
    MONITOR_AND_WAIT = "MONITOR_AND_WAIT"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class PodStatus:
    pod_name: str
    phase: PodPhase
    restart_count: int
    ready: bool
    container_name: str
    namespace: str


@dataclass
class DeploymentSpec:
    name: str
    namespace: str
    desired_replicas: int
    image_tag: str
    previous_image_tag: Optional[str] = None


@dataclass
class RollingUpdateStatus:
    deployment_name: str
    namespace: str
    desired: int
    ready: int
    available: int
    updated: int
    pods: list[PodStatus] = field(default_factory=list)


@dataclass
class HealthAssessment:
    deployment_name: str
    namespace: str
    health: DeploymentHealth
    availability_pct: float
    crash_loop_pods: list[str]
    pending_pods: list[str]
    high_restart_pods: list[str]
    rollback_decision: RollbackDecision
    rollback_reason: Optional[str]
    message: str


@dataclass
class NamespaceSummary:
    namespace: str
    total_deployments: int
    healthy_count: int
    degraded_count: int
    critical_count: int
    unavailable_count: int
    overall_health: DeploymentHealth


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CRASH_LOOP_RESTART_THRESHOLD = 5
HIGH_RESTART_THRESHOLD = 3
MIN_AVAILABILITY_HEALTHY = 0.90
MIN_AVAILABILITY_DEGRADED = 0.60


# ---------------------------------------------------------------------------
# Kubernetes Deployment Controller
# ---------------------------------------------------------------------------

class KubernetesDeploymentController:
    """
    Tracks rolling update status, assesses pod health, and triggers rollback
    decisions based on availability thresholds and crash patterns.
    """

    def __init__(self):
        self._deployments: dict[str, DeploymentSpec] = {}
        self._rolling_updates: dict[str, RollingUpdateStatus] = {}
        self._health_history: dict[str, list[HealthAssessment]] = {}

    def register_deployment(self, spec: DeploymentSpec) -> None:
        """Register a deployment for health tracking."""
        self._deployments[f"{spec.namespace}/{spec.name}"] = spec
        self._health_history.setdefault(f"{spec.namespace}/{spec.name}", [])

    def update_rolling_status(self, status: RollingUpdateStatus) -> None:
        """Update the current rolling update state for a deployment."""
        key = f"{status.namespace}/{status.deployment_name}"
        self._rolling_updates[key] = status

    def assess_health(self, deployment_name: str, namespace: str) -> HealthAssessment:
        """
        Assess deployment health from current rolling update status.
        Returns a HealthAssessment with rollback decision.
        """
        key = f"{namespace}/{deployment_name}"
        status = self._rolling_updates.get(key)
        spec = self._deployments.get(key)

        if status is None:
            return HealthAssessment(
                deployment_name=deployment_name,
                namespace=namespace,
                health=DeploymentHealth.UNAVAILABLE,
                availability_pct=0.0,
                crash_loop_pods=[],
                pending_pods=[],
                high_restart_pods=[],
                rollback_decision=RollbackDecision.NO_ACTION,
                rollback_reason=None,
                message="No rolling update status available — deployment not tracked.",
            )

        crash_loop_pods = [
            p.pod_name for p in status.pods if p.phase == PodPhase.CRASH_LOOP
        ]
        pending_pods = [
            p.pod_name for p in status.pods if p.phase == PodPhase.PENDING
        ]
        high_restart_pods = [
            p.pod_name for p in status.pods
            if p.restart_count >= HIGH_RESTART_THRESHOLD and p.phase != PodPhase.CRASH_LOOP
        ]

        availability_pct = status.ready / status.desired if status.desired > 0 else 0.0

        # Determine health level
        if crash_loop_pods or availability_pct == 0.0:
            health = DeploymentHealth.UNAVAILABLE
        elif len(crash_loop_pods) > 0 or availability_pct < MIN_AVAILABILITY_DEGRADED:
            health = DeploymentHealth.CRITICAL
        elif availability_pct < MIN_AVAILABILITY_HEALTHY or high_restart_pods:
            health = DeploymentHealth.DEGRADED
        else:
            health = DeploymentHealth.HEALTHY

        # Rollback decision logic
        rollback_decision = RollbackDecision.NO_ACTION
        rollback_reason = None

        if crash_loop_pods:
            rollback_decision = RollbackDecision.ROLLBACK_TRIGGERED
            rollback_reason = f"CrashLoopBackOff detected on pods: {crash_loop_pods}"
        elif availability_pct < MIN_AVAILABILITY_DEGRADED:
            rollback_decision = RollbackDecision.ROLLBACK_TRIGGERED
            rollback_reason = f"Availability {availability_pct:.1%} below rollback threshold {MIN_AVAILABILITY_DEGRADED:.0%}"
        elif health == DeploymentHealth.DEGRADED:
            rollback_decision = RollbackDecision.MONITOR_AND_WAIT
            rollback_reason = f"Degraded health — monitoring for recovery (availability={availability_pct:.1%})"

        assessment = HealthAssessment(
            deployment_name=deployment_name,
            namespace=namespace,
            health=health,
            availability_pct=availability_pct,
            crash_loop_pods=crash_loop_pods,
            pending_pods=pending_pods,
            high_restart_pods=high_restart_pods,
            rollback_decision=rollback_decision,
            rollback_reason=rollback_reason,
            message=self._build_message(health, availability_pct, crash_loop_pods),
        )
        self._health_history[key].append(assessment)
        return assessment

    def get_namespace_summary(self, namespace: str) -> NamespaceSummary:
        """Summarise health across all deployments in a namespace."""
        counts = {h: 0 for h in DeploymentHealth}
        total = 0

        for key, spec in self._deployments.items():
            if spec.namespace != namespace:
                continue
            assessment = self.assess_health(spec.name, namespace)
            counts[assessment.health] += 1
            total += 1

        if total == 0:
            overall = DeploymentHealth.HEALTHY
        elif counts[DeploymentHealth.UNAVAILABLE] > 0:
            overall = DeploymentHealth.UNAVAILABLE
        elif counts[DeploymentHealth.CRITICAL] > 0:
            overall = DeploymentHealth.CRITICAL
        elif counts[DeploymentHealth.DEGRADED] > 0:
            overall = DeploymentHealth.DEGRADED
        else:
            overall = DeploymentHealth.HEALTHY

        return NamespaceSummary(
            namespace=namespace,
            total_deployments=total,
            healthy_count=counts[DeploymentHealth.HEALTHY],
            degraded_count=counts[DeploymentHealth.DEGRADED],
            critical_count=counts[DeploymentHealth.CRITICAL],
            unavailable_count=counts[DeploymentHealth.UNAVAILABLE],
            overall_health=overall,
        )

    def get_rollback_candidates(self, namespace: str) -> list[HealthAssessment]:
        """Return all deployments in a namespace that should be rolled back."""
        candidates = []
        for key, spec in self._deployments.items():
            if spec.namespace != namespace:
                continue
            assessment = self.assess_health(spec.name, namespace)
            if assessment.rollback_decision == RollbackDecision.ROLLBACK_TRIGGERED:
                candidates.append(assessment)
        return candidates

    @staticmethod
    def _build_message(
        health: DeploymentHealth,
        availability_pct: float,
        crash_loop_pods: list[str],
    ) -> str:
        if health == DeploymentHealth.HEALTHY:
            return f"Deployment healthy — {availability_pct:.1%} replicas available."
        if health == DeploymentHealth.DEGRADED:
            return f"Deployment degraded — {availability_pct:.1%} replicas available."
        if health == DeploymentHealth.CRITICAL:
            return f"Deployment critical — availability {availability_pct:.1%}, crash loops: {len(crash_loop_pods)}."
        return f"Deployment unavailable — {availability_pct:.1%} replicas, {len(crash_loop_pods)} crash loops."
