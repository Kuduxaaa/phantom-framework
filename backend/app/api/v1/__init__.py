"""
Version 1 of the REST API.
"""

from fastapi import APIRouter

from app.api.v1 import access, access_checks, agent_approvals, oob, upstream_proxy, annotations, assets, bounty, bridge, browser, browser_drive, capture, collections, comparisons, connections, engagement, environments, files, findings, flow_delete, har, intruder, match_replace, notes, notifications, observations, plugins, references, trackers, webhooks, template_repositories, payloads, proxy, realtime, recon, repeater, reports, scans, scan_research, scope, sequencer, session_profiles, settings, signatures, skills, system, team, vaults, websocket, workflows


api_router = APIRouter()

for module in (access, agent_approvals, bounty, browser, browser_drive, system, vaults, engagement, environments, scope, sequencer, collections, session_profiles, findings, scans, scan_research, observations, recon, team, signatures, har, capture, flow_delete, websocket, proxy, match_replace, upstream_proxy, oob, comparisons, settings, realtime, notifications, template_repositories, workflows, plugins, references, trackers, webhooks):
    api_router.include_router(module.router)

for router in payloads.routers:
    api_router.include_router(router)

for router in annotations.routers:
    api_router.include_router(router)

for router in intruder.routers:
    api_router.include_router(router)

for router in access_checks.routers:
    api_router.include_router(router)

for router in repeater.routers:
    api_router.include_router(router)

for router in notes.routers:
    api_router.include_router(router)

for router in files.routers:
    api_router.include_router(router)

for router in reports.routers:
    api_router.include_router(router)

for router in assets.routers:
    api_router.include_router(router)

for router in connections.routers:
    api_router.include_router(router)

for router in bridge.routers:
    api_router.include_router(router)

for router in skills.routers:
    api_router.include_router(router)
