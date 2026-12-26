"""
Convert folders of Nuclei and Jaeles templates to Phantom signatures.

Run from the backend directory:

    python -m scripts.convert_templates SOURCE OUTPUT            write the signatures as files
    python -m scripts.convert_templates SOURCE OUTPUT --install  and add them to Phantom's library
    python -m scripts.convert_templates SOURCE OUTPUT --install --active
    python -m scripts.convert_templates SOURCE OUTPUT --builtin   and ship them with Phantom

SOURCE is searched for `.yaml` files; which format a file has is read
from the file. Each signature is written under OUTPUT with the path its
template had, and `report.json` lists every template that was left out
with the reason: a template Phantom cannot run as written is never
converted to do less without saying so (what differs is in the
signature's `limitations`).

`--install` updates signatures added before and keeps whether each is
on. New ones start off; with `--active` they start on, except those that
change, load or fuzz a target. Signatures that are on run in every scan,
so thousands of them make each scan long. Nothing is sent to any target.

`--builtin` also writes them by topic to `templates/community`, which
Phantom reads at startup; they start off.
"""

import argparse
import asyncio
import json
import os
import sys
import warnings

from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Tuple

from app.core.signatures.nuclei import Refused
from app.core.signatures.parser import SignatureParser
from scripts.convertlib.jaeles import convert_jaeles, is_jaeles
from scripts.convertlib.nuclei import convert_nuclei


MAX_WORKERS = 8

HEAVY = 200_000
"""
Characters from which a signature starts off: matching thousands of
patterns holds up a scan for seconds.
"""


class Made(NamedTuple):
    """
    One signature and where it came from.
    """

    kind:       str
    identifier: str
    template:   str
    requests:   int
    quiet:      bool


class Outcome(NamedTuple):
    path:   str
    kind:   str
    made:   List[Made]
    reason: str = ''
    detail: str = ''


def convert_file(root: str, path: str) -> Outcome:
    """
    Convert one file; a refusal is an outcome, not an error.
    """

    source = Path(root) / path
    kind = 'nuclei'

    try:
        text = source.read_text('utf-8-sig')

        if 'detections:' in text or 'routines:' in text:
            data = SignatureParser.load(text)
            kind = 'jaeles' if is_jaeles(data) else kind

        found = convert_jaeles(text, source) if kind == 'jaeles' else convert_nuclei(text, source)

        return Outcome(path, kind, [Made(kind, item.identifier, item.template, item.requests, item.quiet or len(item.template) > HEAVY) for item in found])

    except Refused as refusal:
        return Outcome(path, kind, [], str(refusal), refusal.detail)

    except ValueError as error:
        return Outcome(path, kind, [], 'Not a readable YAML template', str(error)[:200])

    except Exception as error:
        return Outcome(path, kind, [], 'The converter failed on it', f'{type(error).__name__}: {str(error)[:200]}')


def quiet_worker() -> None:
    warnings.simplefilter('ignore', FutureWarning)


def templates(source: Path) -> List[str]:
    """
    The YAML files under a folder, without hidden folders.
    """

    found = (path.relative_to(source) for path in source.rglob('*') if path.suffix.lower() in ('.yaml', '.yml'))

    return sorted(path.as_posix() for path in found if not any(part.startswith('.') for part in path.parts))


def convert_all(source: Path, paths: List[str]) -> Iterator[Outcome]:
    workers = max(1, min(MAX_WORKERS, (os.cpu_count() or 2) // 2))

    with ProcessPoolExecutor(workers, initializer=quiet_worker) as pool:
        yield from pool.map(convert_file, [str(source)] * len(paths), paths, chunksize=50)


def unique(outcomes: List[Outcome]) -> Tuple[Dict[str, Tuple[str, Made]], List[Outcome]]:
    """
    The signatures by id with the file to write each to, and the
    templates left out. Two Jaeles files that share an id both stay,
    the second under its file's name.
    """

    kept: Dict[str, Tuple[str, Made]] = {}
    refused = []

    for outcome in outcomes:
        if outcome.reason:
            refused.append(outcome)

        for made in outcome.made:
            twin = kept.get(made.identifier)

            if twin and made.kind == 'jaeles' and twin[1].template != made.template:
                renamed = f'{made.identifier}-{Path(outcome.path).stem.lower()}'[:100]
                made = made._replace(identifier=renamed, template=made.template.replace(f'id: {made.identifier}\n', f'id: {renamed}\n', 1))

            if made.identifier in kept:
                refused.append(Outcome(outcome.path, outcome.kind, [], 'Another template has its id', made.identifier))
                continue

            place = Path(outcome.path)
            name = place.with_suffix('.yaml') if len(outcome.made) == 1 else place.with_suffix('') / f'{made.identifier}.yaml'
            kept[made.identifier] = (name.as_posix(), made)

    return kept, refused


def write(output: Path, kept: Dict[str, Tuple[str, Made]], refused: List[Outcome], files: int) -> Dict[str, Any]:
    """
    Write the signatures and the report.
    """

    for name, made in kept.values():
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(made.template, encoding='utf-8', newline='\n')

    reasons: Dict[str, Dict[str, List[Dict[str, str]]]] = defaultdict(lambda: defaultdict(list))

    for item in refused:
        reasons[item.kind][item.reason].append({'path': item.path, 'detail': item.detail})

    report = {
        'files':     files,
        'converted': dict(Counter(made.kind for _name, made in kept.values())),
        'quiet':     sorted(identifier for identifier, (_name, made) in kept.items() if made.quiet),
        'left_out':  {kind: dict(sorted(found.items(), key=lambda item: -len(item[1]))) for kind, found in reasons.items()},
    }
    (output / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8', newline='\n')

    return report


def ship(source: Path, kept: Dict[str, Tuple[str, Made]]) -> int:
    """
    Write the signatures among the built-in ones, by topic. One whose id
    a signature of Phantom has takes its kind in front.
    """

    from app.config import settings
    from app.services.signature_service import COMMUNITY
    from scripts.convertlib.library import NOTICE, own_ids, place

    taken = own_ids(settings.TEMPLATES_DIR)
    folder = settings.TEMPLATES_DIR / COMMUNITY
    written: Dict[str, str] = {}

    for identifier, (name, made) in kept.items():
        path, template = place(name, identifier, made.template), made.template

        if identifier in taken:
            template = template.replace(f'id: {identifier}\n', f'id: {made.kind}-{identifier}\n', 1)

        if path.lower() in written:
            path = f'{path.removesuffix(".yaml")}-{made.kind}.yaml'

        if path.lower() in written:
            raise RuntimeError(f'Two signatures belong at {path}')

        written[path.lower()] = identifier
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(template, encoding='utf-8', newline='\n')

    license_text = next((path.read_text('utf-8') for path in source.rglob('LICENSE.md') if 'MIT License' in path.read_text('utf-8')), '')
    (folder / 'LICENSE').write_text(NOTICE + license_text, encoding='utf-8', newline='\n')

    return len(written)


async def install(kept: Dict[str, Tuple[str, Made]], active: bool) -> Counter:
    """
    Add the signatures to the library, in the groups `nuclei` and
    `jaeles`. An id that belongs to another signature is left alone.
    """

    from app.core.signatures.compiler import compile_signature
    from app.database import SessionFactory, engine
    from app.models import SignatureSource
    from app.repositories import SignatureRepository
    from app.services.signature_history import keep
    from app.services.signature_service import columns_from_definition

    counts: Counter = Counter()

    async with SessionFactory() as session:
        repository = SignatureRepository(session)
        known = {item.signature_id: item for item in await repository.list()}

        for identifier, (_name, made) in kept.items():
            existing = known.get(identifier)

            if existing is not None and (existing.category != made.kind or existing.source != SignatureSource.USER):
                counts['id taken'] += 1
                continue

            if existing is not None and existing.template == made.template:
                counts['unchanged'] += 1
                continue

            definition = compile_signature(made.template).definition or {}
            values = {**columns_from_definition(definition, made.kind), 'template': made.template}

            if existing is None:
                on = active and not made.quiet
                await repository.create({**values, 'source': SignatureSource.USER, 'is_active': on})
                counts['added'] += 1
                counts['on'] += on
            else:
                await keep(session, existing, made.template)
                await repository.update(existing, values)
                counts['changed'] += 1

        await session.commit()

    await engine.dispose()

    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description='Convert Nuclei and Jaeles templates to Phantom signatures.')
    parser.add_argument('source', type=Path, help='folder with the templates')
    parser.add_argument('output', type=Path, help='folder to write the signatures to')
    parser.add_argument('--install', action='store_true', help="add them to Phantom's signature library")
    parser.add_argument('--active', action='store_true', help='with --install: turn new ones on, except disturbing ones')

    parser.add_argument('--builtin', action='store_true', help='write them to templates/community, by topic')

    options = parser.parse_args()
    source, output = options.source.resolve(), options.output.resolve()

    if not source.is_dir():
        parser.error(f'{source} is not a folder')

    if output.is_relative_to(source):
        parser.error('OUTPUT cannot be inside SOURCE')

    if options.active and not options.install:
        parser.error('--active needs --install')

    paths = templates(source)

    if not paths:
        parser.error(f'{source} holds no .yaml files')

    output.mkdir(parents=True, exist_ok=True)
    kept, refused = unique(list(convert_all(source, paths)))
    report = write(output, kept, refused, len(paths))

    print(f'{len(paths)} files, {len(kept)} signatures written to {output}')

    for kind in ('nuclei', 'jaeles'):
        left = report['left_out'].get(kind, {})
        print(f'\n{kind}: {report["converted"].get(kind, 0)} converted, {sum(map(len, left.values()))} left out')

        for reason, items in left.items():
            print(f'  {len(items):5}  {reason}')

    if options.builtin:
        print(f'\nbuilt in: {ship(source, kept)} signatures')

    if options.install:
        counts = asyncio.run(install(kept, options.active))
        print('\nlibrary: ' + ', '.join(f'{count} {name}' for name, count in counts.items()))

    return 0


if __name__ == '__main__':
    sys.exit(main())
