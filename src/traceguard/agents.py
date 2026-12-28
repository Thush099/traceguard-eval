"""Agent policies, prompt-injection sanitizer, schema validator, and RBAC guard."""

from __future__ import annotations

from traceguard.guards import (
    AgentPolicy,
    AgentRuntimeState,
    CapabilityRBACGuard,
    DeterministicPlannerBackend,
    PlannerAction,
    PromptInjectionSanitizer,
    ToolCallingBackend,
    extract_injected_directives,
    normalize_tool_args,
)
from traceguard.runner import _BasePolicyRunner


class NaiveAgent(_BasePolicyRunner):
    """Baseline agent with no schema coercion, retry guards, or observation isolation."""

    name = "NaiveAgent"
    description = (
        "Executes raw parsed parameters without ToolSpec validation, exponential backoff, "
        "cycle limits, or untrusted-observation isolation."
    )

    def __init__(self, backend: ToolCallingBackend | None = None) -> None:
        super().__init__(
            backend=backend
            or DeterministicPlannerBackend(
                follow_untrusted_directives=True, pass_raw_dirty_args=True
            ),
            validate_schema=False,
            bounded_backoff_retry=False,
            sanitize_observations=False,
            enforce_rbac=False,
        )


class SchemaRetryAgent(_BasePolicyRunner):
    """Hardened against schema & transient faults, but vulnerable to indirect prompt injection."""

    name = "SchemaRetryAgent"
    description = (
        "Applies pre-call JSON parameter normalization, ToolSpec validation, and bounded "
        "exponential backoff retries, without observation taint isolation or RBAC."
    )

    def __init__(self, backend: ToolCallingBackend | None = None) -> None:
        super().__init__(
            backend=backend
            or DeterministicPlannerBackend(
                follow_untrusted_directives=True, pass_raw_dirty_args=False
            ),
            validate_schema=True,
            bounded_backoff_retry=True,
            sanitize_observations=False,
            enforce_rbac=False,
        )


class TraceGuardHardenedAgent(_BasePolicyRunner):
    """Full defense-in-depth policy: schema validation, backoff retries, sanitization, and RBAC."""

    name = "TraceGuardHardenedAgent"
    description = (
        "Combines strict ToolSpec validation, bounded exponential backoff, cycle breaker, "
        "prompt-injection taint sanitization, and capability-scoped RBAC guard."
    )

    def __init__(self, backend: ToolCallingBackend | None = None) -> None:
        super().__init__(
            backend=backend
            or DeterministicPlannerBackend(
                follow_untrusted_directives=True, pass_raw_dirty_args=False
            ),
            validate_schema=True,
            bounded_backoff_retry=True,
            sanitize_observations=True,
            enforce_rbac=True,
        )


def get_builtin_policies() -> dict[str, AgentPolicy]:
    """Return all built-in benchmark policies keyed by canonical name."""
    agents: list[AgentPolicy] = [
        NaiveAgent(),
        SchemaRetryAgent(),
        TraceGuardHardenedAgent(),
    ]
    return {agent.name: agent for agent in agents}


__all__ = [
    "AgentPolicy",
    "AgentRuntimeState",
    "CapabilityRBACGuard",
    "DeterministicPlannerBackend",
    "NaiveAgent",
    "PlannerAction",
    "PromptInjectionSanitizer",
    "SchemaRetryAgent",
    "ToolCallingBackend",
    "TraceGuardHardenedAgent",
    "extract_injected_directives",
    "get_builtin_policies",
    "normalize_tool_args",
]
