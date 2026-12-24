"""
Provider usage and token budgets (`docs/agents/model-providers.md`,
"Failures and usage").

Each model call records the tokens the provider reported (actual) and a
cost **estimated** from the pricing configured at that time (none without
pricing), kept apart everywhere. A budget stops a conversation before a
call could exceed it: the tokens used so far plus the call's output bound
must fit the per-conversation and per-day (UTC) budgets.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from app.core.exceptions import InvalidStateError
from app.models import AgentConversation, AiProvider, AiUsage
from app.repositories import ConversationRepository
from app.schemas.providers import UsageRow, UsageSummary, UsageTotals
from app.services.agents import refuse_agents
from app.services.providers.access import ProviderAccess


def estimated(provider: AiProvider, input_tokens: int, output_tokens: int) -> Optional[float]:
    """
    The estimated cost of a call, or None without pricing.
    """

    if provider.price_input_per_mtok is None and provider.price_output_per_mtok is None:
        return None

    cost = input_tokens * (provider.price_input_per_mtok or 0) + output_tokens * (provider.price_output_per_mtok or 0)

    return round(cost / 1_000_000, 6)


def day_start(now: Optional[datetime] = None) -> datetime:
    """
    The start of the current UTC day.
    """

    now = now or datetime.now(timezone.utc)

    return now.replace(hour=0, minute=0, second=0, microsecond=0)


class UsageService(ProviderAccess):
    """
    Usage records, budgets and the summary.
    """

    async def record(self, provider: AiProvider, conversation: Optional[AgentConversation], model: str, input_tokens: int, output_tokens: int) -> AiUsage:
        """
        Record one call and commit.
        """

        row = await self.usage.add(AiUsage(
            provider_id     = provider.id,
            conversation_id = conversation.id if conversation is not None else None,
            model           = model[:128],
            input_tokens    = max(0, int(input_tokens)),
            output_tokens   = max(0, int(output_tokens)),
            estimated_cost  = estimated(provider, input_tokens, output_tokens),
        ))

        await self.commit()

        return row

    async def check_budget(self, provider: AiProvider, conversation: AgentConversation, next_output: int) -> None:
        """
        Refuse a call that could exceed a budget.

        Raises:
            InvalidStateError: `budget_exceeded` details name which.
        """

        if provider.budget_conversation_tokens:
            used = await self.usage.tokens(conversation_id=conversation.id)

            if used + next_output > provider.budget_conversation_tokens:
                raise InvalidStateError(
                    f'This conversation used {used} of its {provider.budget_conversation_tokens} token budget',
                    details = {'reason': 'budget_exceeded', 'budget': 'conversation', 'used': used, 'limit': provider.budget_conversation_tokens},
                )

        if provider.budget_daily_tokens:
            used = await self.usage.tokens(provider_id=provider.id, since=day_start())

            if used + next_output > provider.budget_daily_tokens:
                raise InvalidStateError(
                    f'{provider.display_name} used {used} of its {provider.budget_daily_tokens} daily token budget',
                    details = {'reason': 'budget_exceeded', 'budget': 'daily', 'used': used, 'limit': provider.budget_daily_tokens},
                )

    async def summary(self, days: int = 30, provider_id: Optional[int] = None) -> UsageSummary:
        """
        Usage of the last days: totals, per provider, per day and per
        conversation (newest first).
        """

        refuse_agents('provider.usage')

        days = min(max(days, 1), 365)
        since = day_start() - timedelta(days=days - 1)
        names = {row.id: row.display_name for row in await self.providers.ordered()}

        by_provider = [self.row(key, names.get(key, f'Removed provider {key}'), values) for key, *values in await self.usage.grouped('provider_id', since, provider_id)]
        by_day = [self.row(key, str(key), values) for key, *values in await self.usage.grouped('day', since, provider_id, limit=days)]
        conversation_rows = await self.usage.grouped('conversation_id', since, provider_id, limit=50)
        titles = await self.titles([key for key, *_ in conversation_rows if key is not None])
        by_conversation = [self.row(key, titles.get(key, 'Without conversation' if key is None else f'Conversation {key}'), values) for key, *values in conversation_rows]

        totals = UsageTotals(
            calls          = sum(row.calls for row in by_provider),
            input_tokens   = sum(row.input_tokens for row in by_provider),
            output_tokens  = sum(row.output_tokens for row in by_provider),
            estimated_cost = self.cost_sum(by_provider),
            unpriced_calls = sum(row.unpriced_calls for row in by_provider),
        )

        return UsageSummary(days=days, totals=totals, by_provider=by_provider, by_day=by_day, by_conversation=by_conversation)

    async def titles(self, ids: List[int]) -> Dict[int, str]:
        """
        Conversation titles by id.
        """

        repository = ConversationRepository(self.session)
        found = {}

        for conversation_id in ids:
            row = await repository.get(conversation_id)

            if row is not None:
                found[conversation_id] = row.title

        return found

    @staticmethod
    def row(key, label: str, values) -> UsageRow:
        """
        One grouped row.
        """

        calls, input_tokens, output_tokens, cost, unpriced = values

        return UsageRow(
            key            = str(key),
            label          = label,
            calls          = int(calls or 0),
            input_tokens   = int(input_tokens or 0),
            output_tokens  = int(output_tokens or 0),
            estimated_cost = round(float(cost), 6) if cost is not None else None,
            unpriced_calls = int(unpriced or 0),
        )

    @staticmethod
    def cost_sum(rows: List[UsageRow]) -> Optional[float]:
        """
        The estimated cost of rows, None when none is priced.
        """

        priced = [row.estimated_cost for row in rows if row.estimated_cost is not None]

        return round(sum(priced), 6) if priced else None
