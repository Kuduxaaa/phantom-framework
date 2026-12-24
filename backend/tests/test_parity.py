"""
Parity matrix tests: every REST route, MCP tool and resource and
interface API call is declared in `app/mcp/capabilities.py` (or exempted
with a reason), and the committed `docs/roadmap/parity-matrix.md` matches
what `python -m scripts.parity` generates.
"""

import pytest

from app.mcp.capabilities import CAPABILITIES, EXEMPT_GUI, EXEMPT_MCP, EXEMPT_REST
from scripts.paritylib.matrix import MARKER, problems, read_matrix, render
from scripts.paritylib.sources import Interfaces, collect


@pytest.fixture(scope='module')
def interfaces() -> Interfaces:
    """
    Entry points of every interface, read once from the code.
    """

    found, _settings = collect()

    return found


def test_every_entry_point_is_declared(interfaces: Interfaces) -> None:
    """
    Nothing is reachable that the manifest does not name, and the
    manifest names nothing that does not exist.
    """

    assert problems(interfaces) == []


def test_interfaces_are_read_from_the_code(interfaces: Interfaces) -> None:
    """
    The collectors see the real route table, registry and interface calls.
    """

    assert 'PUT /settings/redaction' in interfaces.rest
    assert 'WS /ws' in interfaces.rest
    assert {'flow_get', 'phantom://workspace', 'phantom://scan/{scan_id}'} <= interfaces.mcp
    assert interfaces.gui['proxyApi.flow'] == 'GET /flows/{}'
    assert interfaces.gui['link:realtime:/ws'] == 'WS /ws'


def test_exemptions_carry_reasons() -> None:
    """
    An exemption is a decision, so it must say why.
    """

    for reason in (*EXEMPT_REST.values(), *EXEMPT_MCP.values(), *EXEMPT_GUI.values()):
        assert len(reason.split()) >= 4

    names = [capability.name for capability in CAPABILITIES]

    assert len(names) == len(set(names))


def test_committed_matrix_is_current(interfaces: Interfaces) -> None:
    """
    The committed matrix is exactly what the generator writes; run
    `python -m scripts.parity` in backend/ after changing an interface.
    """

    current = read_matrix()

    assert MARKER in current
    assert render(interfaces, current) == current
