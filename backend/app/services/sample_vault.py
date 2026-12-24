"""
The sample lab vault (`docs/getting-started.md`, Explore a sample).

One click builds a small, complete workspace to learn Phantom on: a vault
scoped to this machine's lab names only (`lab.localhost`, `127.0.0.1`),
a target, three findings of different severities with descriptions,
reproduction steps, remediation and CWE, a note that links them, and a
bug bounty report draft with the most severe finding. Everything goes
through the same services as the interface, is named as sample data,
and is removed with the vault. Nothing is sent anywhere.
"""

from typing import Any

from app.core.exceptions import ConflictError
from app.schemas.finding import FindingCreate
from app.schemas.notes import NoteCreate
from app.schemas.reports.report import ReportCreate
from app.schemas.target import TargetCreate
from app.schemas.vault import VaultCreate, VaultRead
from app.services.finding_service import FindingService
from app.services.notes.facade import NoteServices
from app.services.reports.facade import ReportServices
from app.services.target_service import TargetService
from app.services.vault_service import VaultService


NAME = 'Sample lab'

FINDINGS = (
    {
        'title':        'SQL injection in the login form',
        'severity':     'high',
        'cwe_id':       'CWE-89',
        'cvss_vector':  'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
        'affected_url': 'http://lab.localhost/login',
        'affected_parameter': 'username',
        'description':  'The username is placed in the SQL query unescaped. A single quote ends the string, and a boolean condition changes the result: the login succeeds without a password.',
        'poc':          "POST /login HTTP/1.1\nHost: lab.localhost\nContent-Type: application/x-www-form-urlencoded\n\nusername=admin'--&password=x",
        'remediation':  'Use parameterised queries for every database call, and give the application account only the privileges it needs.',
    },
    {
        'title':        'Reflected XSS in search',
        'severity':     'medium',
        'cwe_id':       'CWE-79',
        'affected_url': 'http://lab.localhost/search?q=',
        'affected_parameter': 'q',
        'description':  'The search term is written into the results page without encoding, so a crafted link runs script in the visitor\'s session.',
        'poc':          'http://lab.localhost/search?q=%3Cscript%3Ealert(document.domain)%3C/script%3E',
        'remediation':  'Encode output for its context, and add a Content-Security-Policy that disallows inline script.',
    },
    {
        'title':        'Session cookie without the Secure flag',
        'severity':     'low',
        'cwe_id':       'CWE-614',
        'affected_url': 'http://lab.localhost/',
        'description':  'The session cookie is set without Secure, so a browser also sends it over plain HTTP.',
        'remediation':  'Set Secure, HttpOnly and SameSite on the session cookie and serve the site over HTTPS only.',
    },
)


class SampleVaultService:
    """
    Builds the sample lab vault.
    """

    def __init__(self, session: Any, bus: Any):
        self.session = session
        self.bus = bus

    async def create(self) -> VaultRead:
        """
        Create the sample vault, or refuse when one already exists.

        Raises:
            ConflictError: A vault with the sample's name exists.
        """

        vaults = VaultService(self.session, self.bus)

        if any(item.name == NAME for item in await vaults.list()):
            raise ConflictError(f'A workspace named "{NAME}" already exists; open it or delete it first')

        vault = await vaults.create(VaultCreate(name=NAME, target_domain='lab.localhost', scope_rules={'in': ['lab.localhost', '127.0.0.1'], 'out': []}, scope_enabled=True))
        target = await TargetService(self.session, self.bus).create(vault.id, TargetCreate(identifier='lab.localhost', description='Sample data: a lab target on this machine.'))

        findings = FindingService(self.session, self.bus)
        made = [await findings.create(vault.id, FindingCreate(target_id=target.id, **item)) for item in FINDINGS]

        note = await NoteServices(self.session, self.bus).notes.create(vault.id, NoteCreate(
            title = 'Start here: the sample lab',
            body  = (
                'This is **sample data** to explore Phantom; delete it when you are done.\n\n'
                f'- The most severe issue is [[finding:{made[0].id}]]: open it to see its CVSS vector, OWASP and PCI references, and the Fix tab.\n'
                f'- [[finding:{made[1].id}]] and [[finding:{made[2].id}]] show other severities.\n'
                '- Report Studio has a draft built from the SQL injection finding: validate it, preview it, export it.\n'
                '- Every object is linked by reference like these, so notes, findings and reports stay connected.'
            ),
        ))

        await ReportServices(self.session, self.bus).reports.create(vault.id, ReportCreate(
            title       = 'Sample report: SQL injection',
            template    = 'bug_bounty',
            finding_ids = [made[0].id],
            note_ids    = [note.id],
        ))

        return vault
