"""Structural checks for the domain-split tools and team modules."""
from __future__ import annotations

import lasr.team as team
import lasr.tools as tools


def test_tools_domain_modules_and_reexports_are_wired():
    from lasr import tools_codemode, tools_findings, tools_http, tools_knowledge, tools_shell
    from lasr.tools_base import HuntScope, worker_tool_schemas

    assert tools.HuntScope is HuntScope
    assert tools.worker_tool_schemas is worker_tool_schemas
    assert tools.detect_deception_signals is tools_findings.detect_deception_signals
    assert tools.assess_honeypot_command is tools_findings.assess_honeypot_command
    assert tools.finding_fingerprint is tools_findings.finding_fingerprint
    for mixin in (
        tools_codemode.CodemodeToolsMixin,
        tools_findings.FindingsToolsMixin,
        tools_http.HttpToolsMixin,
        tools_knowledge.KnowledgeToolsMixin,
        tools_shell.ShellToolsMixin,
    ):
        assert mixin in tools.ToolExecutor.__mro__
    assert hasattr(tools.ToolExecutor, "_http_request")
    assert hasattr(tools.ToolExecutor, "_shell")
    assert hasattr(tools.ToolExecutor, "_execute_code")
    assert hasattr(tools.ToolExecutor, "_record_finding")
    assert hasattr(tools.ToolExecutor, "_knowledge_retrieve")


def test_team_planner_scheduler_worker_modules_are_wired():
    from lasr import team_planner, team_scheduler, team_worker

    assert team.Intent is team_scheduler.Intent
    assert team.TeamSummary is team_scheduler.TeamSummary
    assert team._RoleStats is team_scheduler._RoleStats
    assert team.PLANNER_PROMPT is team_planner.PLANNER_PROMPT
    assert team.WORKER_PROMPT is team_worker.WORKER_PROMPT
    for mixin in (
        team_planner.PlannerMixin,
        team_scheduler.SchedulerMixin,
        team_worker.WorkerMixin,
    ):
        assert mixin in team.TeamEngine.__mro__
    for name in ("_planner_round", "_planner_tool", "_claim_next", "run",
                 "_run_intent", "_run_opplan"):
        assert hasattr(team.TeamEngine, name)
