"""
The crawler publishes what the later engines consume. These engines name
their inputs by a fixed key (`forms`, `parameter_values`, `path_points`,
`cookies`), and a silent rename on either side turns a whole check into a
no-op without failing a test. Each case here feeds a producer's real
output into the consumer that reads it, so a drifted key is caught.

The regression that prompted this: the form inventory recorded a form's
fields under `inputs`, while `probe_points` read them under `fields`, so
no form was ever tested for reflected input, SQL injection, open
redirect, template injection or path traversal.
"""

import pytest

from app.core.scanners import phpi, redirect, reflection, ssti, traversal
from app.core.scanners.forms import FormInventory
from app.core.scanners.headers import assess_cookies
from app.core.scanners.reflection import probe_points
from app.core.scanners.sqli import plan as sqli_plan


def test_form_inventory_feeds_probe_points() -> None:
    inventory = FormInventory()
    inventory.observe('POST', '/login', ['user', 'pass'])
    inventory.observe('GET', '/search', ['q'])

    forms = inventory.summary(get_parameters=0)['form_inventory']
    points = probe_points([], forms, 'http://shop.test', 'PROBE')
    where = {(point['method'], point['parameter']) for point in points}

    assert where == {('POST', 'user'), ('POST', 'pass'), ('GET', 'q')}

    login = next(point for point in points if point['parameter'] == 'user')

    assert login['body'] == 'pass=test&user=PROBE'
    assert login['url'] == 'http://shop.test/login'


def test_crawler_cookies_feed_assess_cookies() -> None:
    cookies = ['sid=abc123', 'theme=dark']
    issues = assess_cookies('http://shop.test', cookies)

    assert {issue['parameter'] for issue in issues} == {'sid', 'theme'}


def test_form_inputs_are_not_crowded_out_by_query_parameters() -> None:
    endpoints = [f'/p{index}?q={{{{payload}}}}' for index in range(60)]
    forms = [{'method': 'POST', 'path': '/login', 'inputs': ['user', 'pass']}]

    points = probe_points(endpoints, forms, 'http://shop.test', 'PROBE')
    first_sixty = points[:60]

    assert len([point for point in first_sixty if point['method'] == 'POST']) == 2


def test_crawler_parameter_values_reach_the_sqli_plan() -> None:
    forms = [{'method': 'POST', 'path': '/login', 'inputs': ['user']}]
    values = {(row['method'], row['path'], row['parameter']): row['value']
              for row in [{'method': 'POST', 'path': '/login', 'parameter': 'user', 'value': 'bob'}]}

    items = sqli_plan([], forms, 'http://shop.test', values, 50)
    login = next(item for item in items if item['parameter'] == 'user')

    assert login['value'] == 'bob'


def test_crawler_path_points_reach_the_sqli_plan() -> None:
    path_points = [{'method': 'GET', 'template': '/product/{{payload}}', 'parameter': 'path1', 'value': '42'}]

    items = sqli_plan([], [], 'http://shop.test', {}, 50, path_points)
    segment = next(item for item in items if item['parameter'] == 'path1')

    assert segment['value'] == '42'


@pytest.mark.parametrize('plan', [ssti.plan, traversal.plan, redirect.plan, phpi.plan])
def test_probes_press_the_button_a_form_needs(plan) -> None:
    """
    A server that acts only on its submit button's own value gets it with
    every probe, not a filler.
    """

    forms = [{'method': 'POST', 'path': '/send', 'inputs': ['text', 'action']}]
    defaults = reflection.defaults_map([{'method': 'post', 'path': '/send', 'defaults': {'action': 'Send now'}}])
    probes = next(item for item in plan([], forms, 'http://x.test/', 10, defaults) if item['parameter'] == 'text')['requests']

    assert probes and all('action=Send+now' in probe['body'] for probe in probes.values())
