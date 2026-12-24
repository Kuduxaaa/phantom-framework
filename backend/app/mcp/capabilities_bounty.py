"""
Capability manifest entries of bug bounty programs (`docs/guides/programs.md`).
"""

from app.mcp.capabilities import Capability


BOUNTY = (
    Capability(
        name   = 'Bounty accounts and program directory',
        rest   = (
            'GET /bounty/accounts',
            'POST /bounty/accounts',
            'PATCH /bounty/accounts/{account_id}',
            'POST /bounty/accounts/{account_id}/check',
            'POST /bounty/accounts/{account_id}/sync',
            'DELETE /bounty/accounts/{account_id}',
            'GET /bounty/inbox',
            'POST /bounty/inbox/seen',
            'GET /bounty/programs',
            'GET /bounty/directory',
            'GET /bounty/programs/{program_id}',
            'PATCH /bounty/programs/{program_id}',
            'GET /bounty/programs/{program_id}/snapshots',
            'POST /bounty/programs/{program_id}/refresh',
            'POST /bounty/programs/{program_id}/snapshots/{snapshot_id}/adopt',
            'POST /bounty/programs/{program_id}/vault',
            'PUT /bounty/programs/{program_id}/workspace',
            'DELETE /bounty/programs/{program_id}/workspace',
            'POST /bounty/accounts/{account_id}/reports/sync',
            'GET /bounty/reports',
            'PUT /bounty/findings/{vault_id}/{finding_id}/report',
            'GET /bounty/programs/{program_id}/policy-history',
            'GET /bounty/accounts/{account_id}/runs',
            'POST /bounty/engagements',
            'GET /bounty/programs/{program_id}/dashboard',
            'GET /bounty/overview',
            'GET /bounty/programs/{program_id}/hacktivity',
            'GET /bounty/accounts/{account_id}/earnings',
            'GET /bounty/reports/{report_id}/activity',
            'GET /bounty/analytics',
            'PATCH /bounty/engagements/{engagement_id}',
            'GET /bounty/views',
            'POST /bounty/views',
            'PATCH /bounty/views/{view_id}',
            'DELETE /bounty/views/{view_id}',
        ),
        gui    = ('bountyApi.accounts', 'bountyApi.connect', 'bountyApi.sync', 'bountyApi.disconnect', 'bountyApi.directory', 'bountyApi.program', 'bountyApi.snapshots', 'bountyApi.refresh', 'bountyApi.adopt', 'bountyApi.useProgram', 'bountyApi.leaveProgram'),
        tests  = ('test_bounty_programs.py', 'test_bounty_hackerone.py', 'test_bounty_schedule.py', 'test_bounty_reports.py', 'test_bounty_directory.py', 'test_bounty_research.py', 'test_bounty_runs.py', 'test_bounty_authorization.py', 'test_bounty_bugcrowd.py', 'test_bounty_manual.py', 'test_bounty_insights.py', 'test_bounty_weaknesses.py', 'test_bounty_activity.py', 'test_bounty_smoke.py'),
        policy = 'User only; refused for agents and MCP; read-only provider calls; tokens encrypted and never returned',
        notes  = (
            ('mcp', 'deliberately absent: account credentials, scope adoption and vault creation are decisions for the user'),
            ('gui', 'Programs: connect an account, search its programs, read one with its scope and rules, use its scope; the rest of the routes have no page'),
        ),
    ),
    Capability(
        name   = 'Program pictures',
        rest   = ('GET /bounty/programs/{program_id}/picture',),
        gui    = ('link:PProgramPicture:/bounty/programs/{}/picture',),
        tests  = ('test_bounty_pictures.py',),
        policy = 'User only; downloaded from the platform once over HTTPS only, recognised from their bytes and limited to 256 KB; a failed download is retried after a week',
        notes  = (
            ('mcp', 'not exposed: a picture is only how a program looks in the interface'),
            ('gui', 'Programs: beside each program'),
        ),
    ),
    Capability(
        name   = 'Platform report drafts',
        rest   = (
            'GET /vaults/{vault_id}/findings/{finding_id}/report-draft',
            'PATCH /vaults/{vault_id}/findings/{finding_id}/report-draft',
            'POST /vaults/{vault_id}/findings/{finding_id}/report-draft/hand-off',
        ),
        gui    = ('findingsApi.reportDraft', 'findingsApi.updateReportDraft', 'findingsApi.handOffReportDraft'),
        tests  = ('test_report_drafts.py',),
        policy = 'Never sent: Phantom has no submission path; drafts need the finding grants, marking one handed off is the userâ€™s and records only that they said so',
        notes  = (
            ('mcp', 'not exposed: drafts are prepared in the interface and handed off by the user'),
            ('gui', 'Finding inspector: Platform report, Prepare reportâ€¦ with readiness checks, Markdown preview, copy, submission page and I submitted it'),
        ),
    ),
)
