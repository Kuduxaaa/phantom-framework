"""
What a research brief tells about the target (`app.core.research.surface`),
and that the benchmark of briefs keeps its numbers.
"""

import asyncio

import pytest

from app.bench.briefing import overview, run_briefs
from app.core.research import surface


def test_a_brief_tells_what_belongs_to_the_address_and_nothing_else() -> None:
    data = asyncio.run(run_briefs()).to_json()

    assert (data['recall'], data['precision'], data['denied']) == (1.0, 1.0, 0), data['cases']


def test_many_records_of_one_route_do_not_hide_the_others() -> None:
    inputs, forms, routes = asyncio.run(overview())

    assert inputs == forms == routes


@pytest.mark.parametrize('place, wanted, far', [
    ('/orders/7', 'http://app.test/orders/7', 0),
    ('/orders/', '/orders', 0),
    ('/orders/{{payload}}', '/orders/7', 1),
    ('/orders/8', '/orders/7', 1),
    ('/orders/7/lines', '/orders/7', 2),
    ('/orders', '/orders/7', 2),
    ('/orders/7/lines/2', '/orders/7', None),
    ('/', '/orders', None),
    ('/users', '/user', None),
    ('/v1/users', '/v2/users', None),
])
def test_how_far_a_find_is(place: str, wanted: str, far: int) -> None:
    assert surface.distance(place, wanted) == far


def test_a_list_says_what_it_leaves_out() -> None:
    rows = [{'method': 'GET', 'path': '/a', 'parameter': f'p{number}', 'value': number} for number in range(14)]

    assert surface.section(surface.VALUES, rows, '/a').endswith('- and 4 more for this address')
    assert surface.section(surface.VALUES, rows, '/b').endswith('- none for this address; the scan found 14 elsewhere')
    assert surface.section(surface.VALUES, [], '/b').endswith('- none')
    assert surface.section(surface.VALUES, rows, most=5).endswith('- and 9 more')


def test_credentials_stay_masked() -> None:
    row = {'method': 'POST', 'path': '/login', 'parameter': 'password', 'value': 'x'}
    token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnbmF0dXJlLW9mLXRoZS10b2tlbg'

    assert token not in surface.section(surface.VALUES, [{**row, 'value': f'Bearer {token}'}], '/login')
