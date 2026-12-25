"""
Login recipes of session profiles (`docs/guides/session-profiles.md`).

The user writes a recipe, or drafts one from captured requests, and
runs it: each step is sent through the replay tool (scope, engagement
rules, emergency stop), recorded in history with every credential
replaced by its reference, the answers' cookies kept in the profile's
jar and the values the recipe extracts used by later steps. When every
step passes, the profile's headers are rebuilt from the recipe's
templates and the profile is marked healthy. A recipe with
`refresh_minutes` signs in again on that period, but only after the
user ran it once; a scheduled run that fails pauses the refresh until
the user runs it again, instead of retrying. Only the user saves, drafts or runs a recipe: it
handles their credentials.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from sqlalchemy import select

from app.core.exceptions import InvalidValueError, NotFoundError, PhantomError
from app.core.agents.context import in_agent_call
from app.core.scope_patterns import netloc
from app.core.proxy.content import decode_content
from app.core.sessions.correlate import Answer, correlate
from app.core.sessions.login import (
    Extraction, LoginError, draft_step, extract, header_value, merge_jar, references, render, render_body, render_url, scrub_flow, set_cookies, to_references,
)
from app.core.sessions.profile import JarCookie, ProfileValues, apply_profile
from app.models import ProxyFlow
from app.models.session_profile import SessionProfile
from app.schemas.proxy import ReplayRequest
from app.schemas.session_login import (
    LoginApply, LoginDraft, LoginRead, LoginRecipe, LoginRunRead, LoginStep, LoginStepResult, LoginUpdate, SecretRead,
)
from app.services.proxy_service import ProxyService
from app.services.session_profile_service import SessionProfileService, hint


class SessionLoginService(SessionProfileService):
    """
    Save, draft, run and refresh login recipes.
    """

    def login_read(self, row: SessionProfile) -> LoginRead:
        """
        The recipe, its secrets by name and what nothing fills.
        """

        data = self.decrypt(row)
        values: Dict[str, str] = data.get('vars', {})
        recipe = LoginRecipe(**row.login) if row.login else None
        agent = in_agent_call()

        return LoginRead(
            profile_id   = row.id,
            recipe       = recipe,
            secrets      = [SecretRead(name=name, hint='' if agent else hint(value)) for name, value in values.items()],
            unresolved   = self.unresolved(recipe, values) if recipe else [],
            login_ran_at = row.login_ran_at,
        )

    @staticmethod
    def unresolved(recipe: LoginRecipe, values: Dict[str, str]) -> List[str]:
        """
        References neither a secret nor an earlier step's extraction fills.
        """

        known = set(values)
        missing: List[str] = []

        def need(text: Optional[str]) -> None:
            for name in references(text):
                if name not in known and name not in missing:
                    missing.append(name)

        for step in recipe.steps:
            need(step.url)
            need(step.body)

            for pair in step.headers:
                for part in pair:
                    need(part)

            known.update(rule.name for rule in step.extract)

        for item in recipe.apply:
            need(item.template)

        return missing

    async def login(self, profile_id: int) -> LoginRead:
        """
        A profile's recipe; agents see secret names without hints.
        """

        return self.login_read(await self.owned(profile_id))

    @staticmethod
    def referenced(recipe: LoginRecipe, values: Dict[str, str]) -> LoginRecipe:
        """
        The recipe with every secret value written in it turned into its
        reference.
        """

        steps = [
            LoginStep(
                **{
                    **step.model_dump(),
                    'url':     to_references(step.url, values),
                    'body':    to_references(step.body, values),
                    'headers': [[to_references(part, values) or '' for part in pair] for pair in step.headers],
                }
            )
            for step in recipe.steps
        ]
        apply = [LoginApply(name=item.name, template=to_references(item.template, values) or '') for item in recipe.apply]

        return LoginRecipe(steps=steps, apply=apply, refresh_minutes=recipe.refresh_minutes)

    async def save_login(self, profile_id: int, payload: LoginUpdate) -> LoginRead:
        """
        Replace the recipe and its secrets.

        Raises:
            PermissionDeniedError: An agent asked.
            InvalidValueError: A step header is not a [name, value] pair.
        """

        self.refuse_agents('change')

        row = await self.owned(profile_id)
        data = self.decrypt(row)
        stored: Dict[str, str] = data.get('vars', {})
        values: Dict[str, str] = {}

        for item in payload.secrets:
            if item.value is not None:
                values[item.name] = item.value
            elif item.name in stored:
                values[item.name] = stored[item.name]

        if payload.recipe is not None:
            for step in payload.recipe.steps:
                if any(len(pair) != 2 for pair in step.headers):
                    raise InvalidValueError('Each step header is a [name, value] pair', details={'field': 'headers'})

        data['vars'] = values
        row.secrets = self.encrypt(data)
        row.login = self.referenced(payload.recipe, values).model_dump() if payload.recipe is not None else None

        await self.commit()
        await self.session.refresh(row)
        await self.changed(row.id, 'login')

        return self.login_read(row)

    async def draft(self, profile_id: int, payload: LoginDraft) -> LoginRead:
        """
        Replace the recipe's steps with drafts of captured requests, their
        credentials lifted into the profile's secrets and the values one
        answer gave the next request taken from that answer.

        Raises:
            NotFoundError: A request is not in the workspace.
        """

        self.refuse_agents('change')

        row = await self.owned(profile_id)
        data = self.decrypt(row)
        values: Dict[str, str] = dict(data.get('vars', {}))
        steps: List[Dict[str, Any]] = []
        answers: List[Answer] = []

        for flow_id in payload.flow_ids:
            flow = await self.session.get(ProxyFlow, flow_id)

            if flow is None:
                raise NotFoundError('Request', flow_id)

            body = None

            if flow.request_body:
                try:
                    body = flow.request_body.decode('utf-8')

                except UnicodeDecodeError:
                    body = None

            query = f'?{flow.query}' if flow.query else ''
            url = f'{flow.scheme}://{netloc(flow.scheme, flow.host, flow.port)}{flow.path}{query}'
            headers = [tuple(pair) for pair in flow.response_headers or []]
            steps.append(draft_step(flow.method, url, [tuple(pair) for pair in flow.request_headers or []], body, values))
            answers.append(Answer(url, headers, decode_content(flow.response_body or b'', header_value(headers, 'content-encoding'), 1_000_000).data.decode('utf-8', 'replace')))

        current = LoginRecipe(**row.login) if row.login else None
        steps = correlate(steps, answers, [answer.url for answer in answers], [*values, *(item.name for item in current.apply)] if current else list(values))
        recipe = LoginRecipe(steps=[LoginStep(**step) for step in steps], apply=current.apply if current else [], refresh_minutes=current.refresh_minutes if current else None)

        data['vars'] = values
        row.secrets = self.encrypt(data)
        row.login = self.referenced(recipe, values).model_dump()

        await self.commit()
        await self.session.refresh(row)
        await self.changed(row.id, 'login')

        return self.login_read(row)

    async def run(self, profile_id: int, scheduled: bool = False) -> LoginRunRead:
        """
        Run the recipe and, when every step passes, rebuild the profile's
        headers and jar from it.

        Raises:
            PermissionDeniedError: An agent asked.
            InvalidValueError: The profile has no recipe.
        """

        if not scheduled:
            self.refuse_agents('sign in with')

        row = await self.owned(profile_id)

        if not row.login:
            raise InvalidValueError('Write or draft a login recipe for this profile first', details={'field': 'login'})

        recipe = LoginRecipe(**row.login)
        data = self.decrypt(row)
        secrets: Dict[str, str] = dict(data.get('vars', {}))
        values: Dict[str, str] = dict(secrets)
        jar = [JarCookie(**item) for item in data.get('cookies', [])]
        results: List[LoginStepResult] = []
        proxy = ProxyService(self.session, self.bus)

        def scrub(flow: Dict[str, Any]) -> Dict[str, Any]:
            return scrub_flow(flow, secrets)

        failure: Optional[str] = None

        for index, step in enumerate(recipe.steps, start=1):
            name = step.name or f'Step {index}'
            result = LoginStepResult(name=name)
            results.append(result)

            try:
                url = render_url(step.url, values)
                parts = urlsplit(url)
                headers = [(render(pair[0], values) or '', render(pair[1], values) or '') for pair in step.headers]
                headers = apply_profile(headers, parts.hostname or '', parts.path or '/', ProfileValues(headers=(), cookies=tuple(jar)))
                flow = await proxy.replay(ReplayRequest(method=step.method, url=url, headers=headers, body=render_body(step.body, header_value(headers, 'content-type') or '', values)), scrub=scrub)

            except (LoginError, PhantomError) as error:
                failure = result.error = str(error)

                break

            result.flow_id, result.status = flow.id, flow.status_code

            if flow.error or flow.status_code is None:
                failure = result.error = flow.error or 'No answer'

                break

            if step.expect_status is not None and flow.status_code != step.expect_status:
                failure = result.error = f'Answered {flow.status_code}, expected {step.expect_status}'

                break

            jar = merge_jar(jar, set_cookies(flow.response_headers, parts.hostname or ''))
            body = flow.response_body.content if flow.response_body is not None and flow.response_body.encoding != 'base64' else ''

            for rule in step.extract:
                found = extract(Extraction(rule.name, rule.source, rule.expr), flow.response_headers, body or '')

                if found is None:
                    failure = result.error = f'{rule.name} was not found in the answer ({rule.source} {rule.expr})'

                    break

                values[rule.name] = found
                result.extracted.append(rule.name)

            if failure:
                break

        if failure is None:
            try:
                built = {item.name: render(item.template, values) or '' for item in recipe.apply}

            except LoginError as error:
                failure = str(error)

        now = datetime.now(timezone.utc)

        if failure is None:
            stored = [[name, value] for name, value in data.get('headers', []) if name not in built]
            data['headers'] = stored + [[name, value] for name, value in built.items()]
            data['cookies'] = [cookie.__dict__ for cookie in jar]
            row.secrets = self.encrypt(data)
            row.login_ran_at = now
            row.health, row.health_note = 'healthy', f'Signed in by its login recipe ({len(results)} step{"s" if len(results) != 1 else ""})'
        elif scheduled:
            row.login_ran_at = None
            row.health, row.health_note = 'failing', f'Scheduled sign-in stopped, refresh paused until you run it again: {failure}'[:500]
        else:
            row.health, row.health_note = 'failing', f'Login recipe stopped: {failure}'[:500]

        row.health_checked_at = now

        await self.commit()
        await self.session.refresh(row)
        await self.changed(row.id, 'login')

        return LoginRunRead(ok=failure is None, steps=results, profile=self.read(row))

    async def due(self, now: datetime) -> List[SessionProfile]:
        """
        Profiles whose recipe refreshes on a period, ran by the user at
        least once, and is due.
        """

        rows = (await self.session.execute(select(SessionProfile).where(SessionProfile.login.is_not(None), SessionProfile.login_ran_at.is_not(None)))).scalars().all()
        due = []

        for row in rows:
            minutes = (row.login or {}).get('refresh_minutes')
            ran = row.login_ran_at if row.login_ran_at.tzinfo else row.login_ran_at.replace(tzinfo=timezone.utc)

            if minutes and now - ran >= timedelta(minutes=minutes):
                due.append(row)

        return due
