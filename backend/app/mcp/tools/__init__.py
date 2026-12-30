"""
MCP tool groups.

Each module registers the tools of one area; together they cover every
operation of the REST API.
"""

from app.mcp.toolkit import Toolkit
from app.mcp.tools import (
    access_checks,
    annotations,
    assets,
    assets_graph,
    autopilot,
    bridge,
    bridge_tasks,
    capture,
    collections,
    comparisons,
    cves,
    engagement,
    file_content,
    file_attachments,
    files,
    findings,
    flow_delete,
    flow_har,
    flows,
    intercept,
    match_replace,
    intruder,
    intruder_results,
    note_links,
    notes,
    payload_collections,
    payload_items,
    payload_transfer,
    plan,
    proxy,
    browser,
    callbacks,
    observations,
    recon,
    repeater,
    repeater_sends,
    report_drafting,
    report_review,
    reports,
    sandbox,
    scans,
    scope,
    sequencer,
    session_profiles,
    signatures,
    skills,
    system,
    tags,
    ui,
    workspace,
    views,
    web,
    websocket,
    workflows,
)


GROUPS = (
    system,
    workspace,
    engagement,
    scope,
    sequencer,
    collections,
    session_profiles,
    findings,
    scans,
    autopilot,
    plan,
    sandbox,
    web,
    browser,
    observations,
    recon,
    cves,
    signatures,
    proxy,
    flows,
    flow_delete,
    flow_har,
    websocket,
    capture,
    intercept,
    match_replace,
    callbacks,
    payload_collections,
    payload_items,
    payload_transfer,
    intruder,
    intruder_results,
    repeater,
    repeater_sends,
    comparisons,
    access_checks,
    tags,
    annotations,
    views,
    notes,
    note_links,
    files,
    file_content,
    file_attachments,
    reports,
    report_drafting,
    report_review,
    assets,
    assets_graph,
    bridge,
    bridge_tasks,
    workflows,
    skills,
    ui,
)


def register_all(toolkit: Toolkit) -> None:
    """
    Register every tool group.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    for group in GROUPS:
        group.register(toolkit)
