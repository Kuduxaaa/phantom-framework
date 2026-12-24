"""
Signatures refer to payload library collections with `collection:<id>`:
references are found and replaced with values, a scan reads its own
workspace's and global collections only, and a signature whose reference
cannot be resolved is skipped instead of run with an empty list.
"""


from app.core.signatures.payload_refs import collection_refs, resolve


def signature(*refs: str) -> dict:
    return {
        'id':       'probe',
        'requests': [{'method': 'GET', 'path': ['{{BaseURL}}/?q={{a}}'], 'attack': 'pitchfork', 'payloads': {f'p{index}': ref for index, ref in enumerate(refs)} | {'inline': ['x']}}],
    }


def test_references_are_found_and_replaced() -> None:
    definition = signature('collection:4', ' collection:9 ')

    assert collection_refs(definition) == {4, 9}

    resolved = resolve(definition, {4: ['a', 'b'], 9: ['c']})

    assert resolved['requests'][0]['payloads'] == {'p0': ['a', 'b'], 'p1': ['c'], 'inline': ['x']}
    assert definition['requests'][0]['payloads']['p0'] == 'collection:4'
    assert collection_refs(signature()) == set()
