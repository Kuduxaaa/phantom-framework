"""
Intercept use cases: switch and options, held messages and decisions.
"""

import base64
import binascii

from dataclasses import asdict, replace
from typing import List, Optional
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import InvalidValueError
from app.core.proxy.intercept import Action, Decision, HeldItem, Message, ReleaseReason
from app.core.proxy.intercept_rules import RuleError, RuleSet, Sample
from app.runtime.intercept import (
    INTERCEPT_SETTING,
    RULES_SETTING,
    InterceptRuntime,
    build_rule,
    item_detail,
    rule_read,
)
from app.schemas.intercept import (
    InterceptEdit,
    InterceptItemDetail,
    InterceptReleased,
    InterceptReleaseResult,
    InterceptRuleOutcome,
    InterceptRuleRead,
    InterceptRuleSample,
    InterceptRulesUpdate,
    InterceptRuleSpec,
    InterceptRuleTest,
    InterceptRuleTestResult,
    InterceptState,
    InterceptUpdate,
)
from app.services.base import BaseService
from app.services.setting_service import SettingService


class InterceptService(BaseService):
    """
    Control interception and decide on held messages.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, intercept: InterceptRuntime):
        super().__init__(session, bus)

        self.intercept = intercept

    def state(self) -> InterceptState:
        """
        Switch, options and held messages.

        Returns:
            InterceptState, with only the messages the caller may see.
        """

        state = self.intercept.state()

        return state

    async def update(self, payload: InterceptUpdate) -> InterceptState:
        """
        Change the switch or options; options are persisted.

        Args:
            payload: Fields to change.

        Returns:
            New state.
        """

        current = self.intercept.options
        changes = payload.model_dump(exclude_none=True, exclude={'enabled'})
        options = replace(current, **changes)

        if options != current:
            await SettingService(self.session, self.bus).set(INTERCEPT_SETTING, asdict(options))

        enabled = self.intercept.enabled if payload.enabled is None else payload.enabled

        return await self.intercept.apply(enabled, options)

    def rules(self) -> List[InterceptRuleRead]:
        """
        The filter rules, in order.

        Returns:
            Saved rules.
        """

        return [rule_read(rule) for rule in self.intercept.rules.rules]

    async def set_rules(self, payload: InterceptRulesUpdate) -> InterceptState:
        """
        Replace the filter rules; they are persisted and applied at once.

        Held messages the new rules no longer select are forwarded
        unchanged with reason 'disabled'.

        Args:
            payload: The full ordered list.

        Returns:
            New state.

        Raises:
            InvalidValueError: If a rule is not acceptable; the message
                and details name the rule index and field.
        """

        rules = self._compile(payload.rules)

        if rules != self.intercept.rules:
            stored = [rule_read(rule).model_dump(mode='json') for rule in rules.rules]
            await SettingService(self.session, self.bus).set(RULES_SETTING, stored)

        return await self.intercept.apply(self.intercept.enabled, self.intercept.options, rules)

    def test_rules(self, payload: InterceptRuleTest) -> InterceptRuleTestResult:
        """
        Run rules against a sample message; nothing is changed.

        Args:
            payload: `rule`, `rules` or neither (the saved rules), and the
                sample.

        Returns:
            Per-rule outcomes and whether the rules would hold it.

        Raises:
            InvalidValueError: If a rule or the sample body is not
                acceptable.
        """

        if payload.rule is not None:
            rules = self._compile([payload.rule])

        elif payload.rules is not None:
            rules = self._compile(payload.rules)

        else:
            rules = self.intercept.rules

        sample = self._sample(payload.sample)
        evaluation = rules.evaluate(sample)

        return InterceptRuleTestResult(
            direction = sample.direction,
            held      = evaluation.held,
            verdict   = evaluation.verdict,
            results   = [
                InterceptRuleOutcome(
                    index   = index,
                    id      = outcome.rule.id,
                    action  = outcome.rule.action,
                    applies = outcome.applies,
                    matched = outcome.matched,
                )
                for index, outcome in enumerate(evaluation.outcomes)
            ],
        )

    @staticmethod
    def _compile(specs: List[InterceptRuleSpec]) -> RuleSet:
        """
        Validate and compile an ordered rule list.

        Args:
            specs: Rules as sent.

        Returns:
            RuleSet.

        Raises:
            InvalidValueError: If a rule is not acceptable or two rules
                share an id.
        """

        rules = []
        seen = set()

        for index, spec in enumerate(specs):
            try:
                rule = build_rule(spec)

            except RuleError as error:
                raise InvalidValueError(
                    f'Rule {index}: {error.field}: {error.message}',
                    details = {'index': index, 'field': error.field},
                ) from error

            if rule.id in seen:
                raise InvalidValueError(
                    f'Rule {index}: id: duplicate id {rule.id}',
                    details = {'index': index, 'field': 'id'},
                )

            seen.add(rule.id)
            rules.append(rule)

        return RuleSet(tuple(rules))

    def _sample(self, sample: InterceptRuleSample) -> Sample:
        """
        Build the matcher sample from a test request.

        Args:
            sample: Sample as sent.

        Returns:
            Sample.

        Raises:
            InvalidValueError: If a base64 body is invalid.
        """

        direction = sample.direction or ('response' if sample.status_code is not None else 'request')
        body = b'' if sample.body is None else self._decode_body(sample.body, sample.body_encoding)

        return Sample(
            direction   = direction,
            method      = sample.method,
            url         = sample.url,
            headers     = tuple((name, value) for name, value in sample.headers),
            body        = body,
            status_code = sample.status_code if direction == 'response' else None,
            mime        = sample.mime if direction == 'response' else None,
        )

    def item(self, item_id: int) -> InterceptItemDetail:
        """
        A held message with headers and body.

        Args:
            item_id: Item identifier.

        Returns:
            InterceptItemDetail.

        Raises:
            NotFoundError: If nothing with that id is held.
        """

        held = self.intercept.item(item_id)

        return item_detail(held)

    async def forward(self, item_id: int, payload: Optional[InterceptEdit] = None) -> InterceptReleased:
        """
        Forward a held message, edited or unchanged.

        An edit identical to the held message counts as unchanged.

        Args:
            item_id: Item identifier.
            payload: Changes to apply, or None to forward unchanged.

        Returns:
            The release record.

        Raises:
            NotFoundError: If the id is unknown.
            ConflictError: If the message was already released.
            InvalidValueError: If the edit does not fit the message.
        """

        item = self.intercept.pending(item_id)

        message = self._edited(item, payload) if payload is not None else None

        return await self.intercept.decide(item.id, Decision(Action.FORWARD, ReleaseReason.USER, message))

    async def drop(self, item_id: int) -> InterceptReleased:
        """
        Drop a held message; the client receives a 502.

        Args:
            item_id: Item identifier.

        Returns:
            The release record.

        Raises:
            NotFoundError: If the id is unknown.
            ConflictError: If the message was already released.
        """

        return await self.intercept.decide(item_id, Decision(Action.DROP, ReleaseReason.USER))

    async def release(self) -> InterceptReleaseResult:
        """
        Forward every held message unchanged.

        Returns:
            Number of released messages.
        """

        return InterceptReleaseResult(released=await self.intercept.release(ReleaseReason.RELEASE))

    def _edited(self, item: HeldItem, payload: InterceptEdit) -> Optional[Message]:
        """
        Apply an edit to a held message.

        Args:
            item: Held item.
            payload: Changes.

        Returns:
            The edited message, or None when nothing changed.

        Raises:
            InvalidValueError: If a field does not apply to this direction,
                the body is not editable, or the URL is not allowed.
        """

        original = item.message
        headers = original.headers if payload.headers is None else [(name, value) for name, value in payload.headers]
        body = original.body

        if payload.body is not None:
            if not original.body_complete:
                raise InvalidValueError(
                    'This body is larger than the body limit; only the start line and headers can be edited',
                    details = {'id': item.id},
                )

            body = self._decode_body(payload.body, payload.body_encoding)

        if item.direction == 'request':
            if payload.status_code is not None or payload.reason is not None:
                raise InvalidValueError('status_code and reason apply to responses only')

            edited = replace(
                original,
                method  = original.method if payload.method is None else payload.method.upper(),
                url     = original.url if payload.url is None else self._url(item, payload.url),
                headers = headers,
                body    = body,
            )

        else:
            if payload.method is not None or payload.url is not None:
                raise InvalidValueError('method and url apply to requests only')

            edited = replace(
                original,
                status_code = original.status_code if payload.status_code is None else payload.status_code,
                reason      = original.reason if payload.reason is None else payload.reason,
                headers     = headers,
                body        = body,
            )

        return None if edited == original else edited

    @staticmethod
    def _decode_body(content: str, encoding: str) -> bytes:
        """
        Decode an edited body.

        Args:
            content: Body as sent by the client.
            encoding: 'utf-8' or 'base64'.

        Returns:
            Body bytes.

        Raises:
            InvalidValueError: If base64 content is invalid.
        """

        if encoding == 'utf-8':
            return content.encode('utf-8')

        try:
            return base64.b64decode(content, validate=True)

        except (binascii.Error, ValueError) as error:
            raise InvalidValueError(f'Invalid base64 body: {error}') from error

    @staticmethod
    def _url(item: HeldItem, url: str) -> str:
        """
        Validate an edited request URL.

        Inside an HTTPS tunnel the upstream connection is already open, so
        only the path and query may change.

        Args:
            item: Held request.
            url: New URL.

        Returns:
            The URL.

        Raises:
            InvalidValueError: If it is not an absolute http(s) URL or it
                changes the origin of a tunnelled request.
        """

        parts = urlsplit(url)

        try:
            port = parts.port

        except ValueError as error:
            raise InvalidValueError(f'Invalid URL: {error}') from error

        if parts.scheme not in ('http', 'https') or not parts.hostname:
            raise InvalidValueError('url must be an absolute http or https URL')

        context = item.context
        default_port = 443 if parts.scheme == 'https' else 80

        same_origin = (
            parts.scheme == context.scheme
            and parts.hostname.lower() == context.host
            and (port or default_port) == context.port
        )

        if context.tunnel and not same_origin:
            raise InvalidValueError(
                'Inside an HTTPS tunnel only the path and query of the URL can change',
                details = {'origin': f'{context.scheme}://{context.host}:{context.port}'},
            )

        return url
