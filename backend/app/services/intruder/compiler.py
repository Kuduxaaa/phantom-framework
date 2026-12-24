"""
Compile an attack's stored configuration against the database.

The core compiles everything it can alone (`app.core.intruder.build_plan`);
here the payload collections the sets name are looked up under the
payload reachability rules (`docs/guides/payloads.md`): an attack in a vault
reaches the vault's collections and the global ones, and a collection of
another vault answers `not_found` exactly like one that does not exist.
"""

from dataclasses import dataclass
from typing import Any, Dict, Mapping

from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.intruder import AttackPlan, PlanError, Quota, build_plan, estimate
from app.models import Attack
from app.repositories import PayloadCollectionRepository
from app.schemas.intruder import EstimateRead
from app.services.base import BaseService
from app.services.payloads import PayloadScope
from app.models.session_profile import SessionProfile


@dataclass(frozen=True)
class Compiled:
    """
    A plan with the sizes of its sets.

    Attributes:
        plan: Compiled attack.
        counts: Size of each set.
        names: Name of each collection read.
    """

    plan:   AttackPlan
    counts: Dict[str, int]
    names:  Dict[int, str]

    @property
    def total(self) -> int:
        """
        Exact number of requests.
        """

        return self.plan.total(self.counts)


def config_of(attack: Attack) -> Dict[str, Any]:
    """
    The stored configuration of an attack.
    """

    return {
        'scheme':       attack.scheme,
        'host':         attack.host,
        'port':         attack.port,
        'template':     attack.template,
        'strategy':     attack.strategy,
        'payload_sets': attack.payload_sets or [],
        'matchers':     attack.matchers or [],
        'options':      attack.options or {},
    }


def plan_of(config: Mapping[str, Any]) -> AttackPlan:
    """
    Compile a configuration, as a domain error.

    Raises:
        InvalidValueError: Naming the offending field.
    """

    try:
        return build_plan(config)

    except PlanError as error:
        raise InvalidValueError(error.message, details={'field': error.field}) from error


class AttackCompiler(BaseService):
    """
    Compiles configurations and sizes their payload sets.
    """

    async def compile(self, vault_id: int, config: Mapping[str, Any]) -> Compiled:
        """
        Compile a configuration of a vault's attack.

        Args:
            vault_id: Owning vault.
            config: Stored configuration.

        Returns:
            Compiled plan with set sizes.

        Raises:
            InvalidValueError: The configuration is not acceptable.
            NotFoundError: A collection does not exist or is not reachable.
            InvalidValueError: The session account is not one of the vault's.
        """

        plan = plan_of(config)
        scope = PayloadScope(vault_id)
        repository = PayloadCollectionRepository(self.session)
        sizes: Dict[int, int] = {}
        names: Dict[int, str] = {}

        for collection_id in plan.collection_ids():
            collection = await repository.get(collection_id)

            if collection is None or not scope.reaches(collection):
                raise NotFoundError('Payload collection', collection_id)

            sizes[collection_id] = collection.item_count or 0
            names[collection_id] = collection.name

        profile_id = plan.options.session_profile_id

        if profile_id is not None:
            profile = await self.session.get(SessionProfile, profile_id)

            if profile is None or profile.vault_id != vault_id:
                raise InvalidValueError('Choose a session account of this workspace', details={'field': 'options.session_profile_id'})

        return Compiled(plan, plan.counts(sizes), names)


def estimate_read(compiled: Compiled, quota: Quota) -> EstimateRead:
    """
    The API form of an estimate.
    """

    result = estimate(compiled.plan, compiled.counts, quota)
    sets = [{**item, 'collection_name': compiled.names.get(item['collection_id'])} for item in result.sets]

    return EstimateRead(
        total     = result.total,
        strategy  = compiled.plan.strategy,
        positions = result.positions,
        sets      = sets,
        warnings  = result.warnings,
        problems  = result.problems,
        can_start = not result.problems,
        baseline  = compiled.plan.options.baseline and any(position['base'] for position in result.positions),
        seconds   = result.seconds,
        quota     = {'max_requests': quota.max_requests, 'max_rate': quota.max_rate, 'agent': quota.agent},
    )
