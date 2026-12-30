"""
Request data followed through Python code: what reaches a dangerous call
is reported once with both lines, and what was converted, checked or
never came from a request is not.
"""

import pytest

from app.core.findings.formats.pyflow import python_flows
from app.core.findings.formats.source import flow_rows


FLASK = 'from flask import request\n'


def kinds(body: str, head: str = FLASK + 'def view():\n') -> list:
    return [item['kind'].cwe for item in python_flows(head + '\n'.join(f'    {line}' for line in body.splitlines()))]


@pytest.mark.parametrize('body, cwe', [
    ('q = request.args["q"]\ndb.execute(f"select {q}")', 'CWE-89'),
    ('db.execute("select " + request.args.get("q", ""))', 'CWE-89'),
    ('for name in request.form.getlist("n"):\n    os.system("ping " + name.strip())', 'CWE-78'),
    ('subprocess.run(request.args["c"], shell=True)', 'CWE-78'),
    ('return eval(request.get_json()["x"])', 'CWE-95'),
    ('yaml.load(request.data)', 'CWE-502'),
    ('return open(os.path.join("/srv", request.args["f"])).read()', 'CWE-22'),
    ('return requests.get(request.args["u"]).text', 'CWE-918'),
    ('return requests.get("http://" + request.args["host"] + "/x").text', 'CWE-918'),
    ('return render_template_string("Hi " + request.args["n"])', 'CWE-1336'),
    ('return redirect(request.args.get("next") or "/")', 'CWE-601'),
    ('from lxml import etree\nreturn etree.fromstring(request.data)', 'CWE-611'),
    ('import lxml.etree as ET\nreturn ET.XML(request.get_data())', 'CWE-611'),
    ('from lxml.etree import fromstring\nreturn fromstring(request.form["xml"])', 'CWE-611'),
    ('from lxml import objectify\nreturn objectify.fromstring(request.data)', 'CWE-611'),
    ('u = request.args["u"]\nconn.search_s("dc=x", 2, "(uid=" + u + ")")', 'CWE-90'),
    ('u = request.args["u"]\nconn.search_ext_s("dc=x", 2, f"(cn={u})")', 'CWE-90'),
    ('n = request.args["n"]\ntree.xpath("//user[@name=\'" + n + "\']")', 'CWE-643'),
    ('n = request.args["n"]\nreturn response.xpath(f"//a[@id=\'{n}\']")', 'CWE-643'),
    ('nxt = request.args["next"]\nif nxt.startswith("/"):\n    return redirect(nxt)', 'CWE-601'),
    ('nxt = request.args["next"]\nif re.match("[a-z]+", nxt):\n    return redirect(nxt)', 'CWE-601'),
    ('q = "a"\nif x:\n    q = request.args["q"]\ndb.execute("select " + q)', 'CWE-89'),
    ('p = Path("/srv") / request.args["f"]\nif p.is_relative_to(Path("/srv")):\n    return open(p)', 'CWE-22'),
    ('q = request.args["q"]\nif q == request.args["p"]:\n    db.execute(f"select {q}")', 'CWE-89'),
    ('d = {k: request.args[k] for k in ["a"]}\ndb.execute("select " + d["a"])', 'CWE-89'),
])
def test_request_data_in_a_dangerous_call_is_reported(body: str, cwe: str) -> None:
    assert kinds(body) == [cwe]


@pytest.mark.parametrize('body', [
    'db.execute("select ?", (request.args["q"],))',
    'q = int(request.args["q"])\ndb.execute(f"select {q}")',
    'q = request.args["q"]\nif q not in ("a", "b"):\n    abort(400)\ndb.execute(f"select {q}")',
    'q = request.args["q"]\nif q in COLUMNS:\n    db.execute(f"select {q}")',
    'q = request.args["q"]\nq = "fixed"\ndb.execute(f"select {q}")',
    'subprocess.run(["ping", request.args["c"]])',
    'yaml.load(request.data, Loader=yaml.SafeLoader)',
    'return requests.get(f"https://api.test/{request.args[\'id\']}").text',
    'return redirect(f"/orders/{request.args[\'id\']}")',
    'return redirect(f"https://app.test/cb?state={request.args[\'s\']}")',
    'nxt = request.args["next"]\nif re.fullmatch(r"[a-z]+", nxt):\n    return redirect(nxt)',
    'nxt = request.args["next"]\nif re.match(r"^[a-z]+$", nxt):\n    return redirect(nxt)',
    'return sessions.get(request.cookies["sid"])',
    'return open(secure_filename(request.args["f"])).read()',
    'import xml.etree.ElementTree as ET\nreturn ET.fromstring(request.data)',
    'from xml.etree.ElementTree import fromstring\nreturn fromstring(request.data)',
    'from lxml import etree\nreturn etree.fromstring("<a/>")',
    'u = request.args["u"]\nconn.search_s("dc=x", 2, "(uid=admin)")',
    'u = request.args["u"]\nconn.search("dc=x", "(uid=" + u + ")")',
    'tree.xpath("//user[@active=\'1\']")',
    'n = int(request.args["n"])\ntree.xpath(f"//u[{n}]")',
    'db.execute(f"select {SETTING}")',
    'p = (Path("/srv") / request.args["f"]).resolve()\nif p.is_relative_to(Path("/srv")):\n    return open(p)',
    'q = request.args["q"]\nif "fixed" == q:\n    db.execute(f"select {q}")',
])
def test_what_is_safe_or_unknown_is_not(body: str) -> None:
    assert kinds(body) == []


def test_frameworks_and_other_requests() -> None:
    assert kinds('db.execute(f"select {name}")', '@app.get("/u/{name}")\ndef view(name: str, db=None):\n') == ['CWE-89']
    assert kinds('db.execute(f"select {name}")', '@app.route("/u/<int:name>")\ndef view(name):\n') == []
    assert kinds('await db.execute(f"select {(await r.json())[\'a\']}")', 'async def view(r):\n') == ['CWE-89']
    assert kinds('db.execute("select " + self.path)', 'class H(BaseHTTPRequestHandler):\n  def do_GET(self):\n') == ['CWE-89']
    assert kinds('client.request("GET", request.url, headers=request.headers)', 'from app.core import Request\ndef send(client, request: Request):\n') == []
    assert kinds('client.request("GET", request.url, headers=request.headers)', 'def send(client, request: httpx.Request):\n') == []

    with pytest.raises(ValueError):
        python_flows('print "old"')


def test_a_row_names_both_lines_and_masks_secrets() -> None:
    token = 'ghp_' + 'a1B2' * 9
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    db.execute(q + "{token}")\n    db.execute(q)\n'
    row, = flow_rows('app/views.py', text, python_flows)

    assert (row['title'], row['affected_url'], row['affected_parameter'], row['confidence']) == ('SQL injection in source code', 'app/views.py', 'view()', 'tentative')
    assert (row['file'], row['line']) == ('app/views.py', 4)
    assert 'line 4: `db.execute` receives the value read on line 3' in row['description'] and 'line 5' in row['description']
    assert row['poc'].startswith('3: q = request.args') and token not in str(row)


def test_a_value_passed_to_a_module_level_function_is_followed() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    helper(q)\n\ndef helper(value):\n    db.execute("select " + value)\n'
    found = python_flows(text)

    assert [(item['kind'].cwe, item['function'], item['line'], item['source']) for item in found] == [('CWE-89', 'helper()', 7, 3)]


def test_the_helper_is_not_flagged_when_nothing_tainted_reaches_it() -> None:
    text = 'def view():\n    q = "fixed"\n    helper(q)\n\ndef helper(value):\n    db.execute("select " + value)\n'

    assert python_flows(text) == []


def test_a_keyword_argument_is_matched_to_its_parameter() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    helper(value=q)\n\ndef helper(value):\n    db.execute("select " + value)\n'

    assert [item['kind'].cwe for item in python_flows(text)] == ['CWE-89']


def test_a_starred_argument_breaks_positional_correspondence() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    extra = [1]\n    helper(*extra, q)\n\ndef helper(a, b):\n    db.execute("select " + b)\n'

    assert python_flows(text) == []


def test_a_method_call_is_not_followed_into_its_class() -> None:
    text = f'{FLASK}class V:\n    def view(self):\n        q = request.args["q"]\n        self.helper(q)\n\n    def helper(self, value):\n        db.execute("select " + value)\n'

    assert python_flows(text) == []


def test_propagation_crosses_more_than_one_call() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    helper1(q)\n\ndef helper1(value):\n    helper2(value)\n\ndef helper2(x):\n    db.execute("select " + x)\n'
    found = python_flows(text)

    assert [(item['kind'].cwe, item['function']) for item in found] == [('CWE-89', 'helper2()')]


def test_a_self_recursive_helper_does_not_hang_and_still_reports_its_own_sink() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    helper(q, 0)\n\ndef helper(value, n):\n    if n > 3:\n        db.execute("select " + value)\n    else:\n        helper(value, n + 1)\n'
    found = python_flows(text)

    assert [(item['kind'].cwe, item['function']) for item in found] == [('CWE-89', 'helper()')]


def test_a_name_defined_twice_at_module_level_is_not_guessed_at() -> None:
    text = f'{FLASK}def view():\n    q = request.args["q"]\n    helper(q)\n\ndef helper(value):\n    db.execute("select " + value)\n\ndef helper(value):\n    pass\n'

    assert python_flows(text) == []
