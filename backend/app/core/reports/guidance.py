"""
Template guidance that older reports hold as section text.

Templates used to put advice for the writer, and sentences that say
nothing about the report at hand, into the section itself, so an
unfinished report printed them. Guidance is now shown by the editor and
never stored; a section that still holds the old text untouched reads as
empty.
"""

import hashlib


RETIRED = frozenset({
    'd1f7b2355c03b9ac4a2308f6ff8b8264a074d83f96a77dacb2e8f2dfc238be54',
    'e52288a6280b36caa5409511fa181817359637391b26b9f49f2d1bff3e10bbe3',
    '9dbc7e9aee4b3f5b9ffac0ddf9301b90d3cb1e4094626d97987f86aa938bf17e',
    '7a0227ed3a017ddad593a1000cdd96448e882168717105eacd57f0fc74ccc537',
    '2b0037e9af5ebc4c350dae205082a95e26624860f700e75fba296b16248529cc',
    '5dac221971d8a29a98f4f21253ffc335d732ef0104a26c88d473dc4fdc2bc5d9',
    'fba6ad31301910c928bb5e6e31e390fc599f3e15cb16efb26651c23343e12584',
    'a25fb628562fbd5ba524c4fb4aef0ab900761e1c0b17786b11411dcd9c8e4cb4',
    '63d6aa6c6d91e64058510191912073b46af712c9198df0914143fa97cc7bd952',
    '9d9d128b8b59d9c678c481e856b2800d175e6ae01abfe2b38d6d8bbc611c1e36',
    'd8346ee48ef14ec73fa0969f8841056e42cdf6dd9ecd0a3ddc93489ab61c3a48',
    'e14b5828adceab0ca1cf4e3555c7124a4b7de3af5c06f0dd44564487b6fe836f',
    '6a5d33a88bbf673d3dedf108b8f62bfbfd8b657d2b3a853b25ba04334e0d41ff',
    'ff7b28c571951636b94efcc8b4948433ce6fee1f89aeb12f37df167c3ba6afde',
    'b91e7d9cfd3e6679314eae40293d3c7e8b33306f1ebf9af14d102e94be3910cb',
})
"""
SHA-256 of each retired text, stripped.
"""


def written(body: str) -> str:
    """
    A section's text, or '' when it is only retired guidance.
    """

    text = (body or '').strip()

    return '' if text and hashlib.sha256(text.encode('utf-8')).hexdigest() in RETIRED else body
