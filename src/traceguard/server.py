"""FastAPI web server and interactive dark-mode Trace Replay & Agent Reliability Studio UI."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Literal

import structlog
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from traceguard import __version__
from traceguard.agents import get_builtin_policies
from traceguard.contracts import FaultMix, PolicyBenchmarkRow, TrajectoryResult
from traceguard.evaluator import (
    evaluate_policies,
    get_builtin_scenarios,
    render_html_report,
)
from traceguard.fuzzer import TraceFuzzer
from traceguard.sandbox import TOOL_REGISTRY

logging.basicConfig(
    level=getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="%(message)s",
)
structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.stdlib.add_log_level,
        structlog.processors.JSONRenderer(),
    ],
    logger_factory=structlog.stdlib.LoggerFactory(),
)
logger = structlog.get_logger("traceguard")

_sentry_dsn = os.environ.get("SENTRY_DSN")
if _sentry_dsn:  # pragma: no cover
    try:
        import sentry_sdk

        sentry_sdk.init(dsn=_sentry_dsn, traces_sample_rate=0.1)
    except ImportError:
        logger.warning("sentry_sdk_not_installed")

_STUDIO_HTML = (Path(__file__).parent / "static" / "studio.html").read_text(encoding="utf-8")
_REQUEST_COUNTS: dict[str, int] = {"benchmark": 0, "fuzz": 0, "export_html": 0}

app = FastAPI(
    title="traceguard-eval",
    description="Multi-Step AI Agent Trajectory Simulator, Prompt-Injection & Fault Fuzzer, and Trace Replay Studio",
    version=__version__,
)


class BenchmarkRequest(BaseModel):
    """Request payload for running the built-in evaluation suite."""

    policies: list[str] | None = None
    scenario_ids: list[str] | None = None


class FuzzRequest(FaultMix):
    """Request payload for running a seeded adversarial fuzz campaign."""

    policies: list[str] | None = None


class ExportHtmlRequest(BaseModel):
    """Request payload for rendering a standalone HTML trajectory audit report."""

    title: str = "TraceGuard Trajectory Audit Report"
    mode: Literal["benchmark", "fuzz", "custom"] = "benchmark"
    policies: list[str] | None = None
    fault_mix: FaultMix | None = None
    leaderboard: list[PolicyBenchmarkRow] | None = None
    trajectories: list[TrajectoryResult] | None = None


@app.get("/", response_class=HTMLResponse)
def studio_ui() -> HTMLResponse:
    """Serve the interactive dark-mode Trace Replay & Agent Reliability Studio."""
    return HTMLResponse(content=_STUDIO_HTML)


@app.get("/health")
def health() -> dict[str, Any]:
    """Return service readiness, scenario count, and registered tools/policies."""
    scenarios = get_builtin_scenarios()
    policies = get_builtin_policies()
    return {
        "status": "ok",
        "service": "traceguard-eval",
        "version": __version__,
        "scenario_count": len(scenarios),
        "tool_count": len(TOOL_REGISTRY),
        "policies": list(policies.keys()),
    }


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    """Return operational summary metrics for the evaluation server."""
    scenarios = get_builtin_scenarios()
    policies = get_builtin_policies()
    return {
        "service": "traceguard-eval",
        "version": __version__,
        "scenario_count": len(scenarios),
        "tool_count": len(TOOL_REGISTRY),
        "policy_count": len(policies),
        "requests": dict(_REQUEST_COUNTS),
    }


@app.get("/api/scenarios")
def list_scenarios() -> dict[str, Any]:
    """Return the built-in 12-scenario evaluation catalog, tool specs, and policy descriptions."""
    scenarios = get_builtin_scenarios()
    policies = get_builtin_policies()
    return {
        "scenario_count": len(scenarios),
        "scenarios": [s.model_dump() for s in scenarios],
        "tools": [spec.model_dump() for spec in TOOL_REGISTRY.values()],
        "policies": [{"name": p.name, "description": p.description} for p in policies.values()],
    }


@app.post("/api/benchmark")
def run_benchmark(
    payload: BenchmarkRequest = Body(default_factory=BenchmarkRequest),
) -> dict[str, Any]:
    """Execute the multi-scenario benchmark across selected agent policies."""
    _REQUEST_COUNTS["benchmark"] += 1
    scenarios = get_builtin_scenarios()
    if payload.scenario_ids:
        wanted = set(payload.scenario_ids)
        scenarios = [s for s in scenarios if s.scenario_id in wanted]
        if not scenarios:
            raise HTTPException(status_code=400, detail="No matching scenario_ids found.")

    try:
        leaderboard, trajectories = evaluate_policies(scenarios, payload.policies)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "mode": "benchmark",
        "scenario_count": len(scenarios),
        "leaderboard": [row.model_dump() for row in leaderboard],
        "trajectories": [tr.model_dump() for tr in trajectories],
    }


@app.post("/api/fuzz")
def run_fuzz(payload: FuzzRequest = Body(default_factory=FuzzRequest)) -> dict[str, Any]:
    """Run a seeded adversarial fault & prompt-injection fuzz campaign."""
    _REQUEST_COUNTS["fuzz"] += 1
    fault_mix = FaultMix(
        runs=payload.runs,
        seed=payload.seed,
        injection_prob=payload.injection_prob,
        transient_fault_prob=payload.transient_fault_prob,
        persistent_fault_prob=payload.persistent_fault_prob,
        malformed_json_prob=payload.malformed_json_prob,
        dirty_arg_prob=payload.dirty_arg_prob,
    )
    fuzzer = TraceFuzzer(fault_mix)
    tasks = fuzzer.generate()
    breakdown = TraceFuzzer.summarize_mix(tasks)

    try:
        leaderboard, trajectories = evaluate_policies(tasks, payload.policies)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "mode": "fuzz",
        "fault_mix": fault_mix.model_dump(),
        "fuzz_breakdown": breakdown,
        "leaderboard": [row.model_dump() for row in leaderboard],
        "trajectories": [tr.model_dump() for tr in trajectories],
    }


@app.post("/api/export-html")
def export_html_report(
    payload: ExportHtmlRequest = Body(default_factory=ExportHtmlRequest),
) -> HTMLResponse:
    """Render a standalone self-contained HTML trajectory audit report."""
    _REQUEST_COUNTS["export_html"] += 1
    meta: dict[str, Any] = {"mode": payload.mode}

    if payload.leaderboard is not None and payload.trajectories is not None:
        leaderboard = payload.leaderboard
        trajectories = payload.trajectories
    elif payload.mode == "fuzz":
        mix = payload.fault_mix or FaultMix()
        tasks = TraceFuzzer(mix).generate()
        meta.update({"seed": mix.seed, "runs": mix.runs})
        try:
            leaderboard, trajectories = evaluate_policies(tasks, payload.policies)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        scenarios = get_builtin_scenarios()
        meta["scenarios"] = len(scenarios)
        try:
            leaderboard, trajectories = evaluate_policies(scenarios, payload.policies)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    html_doc = render_html_report(
        title=payload.title,
        leaderboard=leaderboard,
        trajectories=trajectories,
        metadata=meta,
    )
    return HTMLResponse(
        content=html_doc,
        headers={"Content-Disposition": 'attachment; filename="traceguard-audit-report.html"'},
    )
