"""
Request data followed through JavaScript and TypeScript: what reaches a
dangerous call or assignment is named with its lines, and what an escape
or a check made safe is not.
"""

import pytest

from app.core.findings.formats.jsflow import js_flows
from app.core.findings.formats.source import read_source
from tests.test_source_check import archive


WEAK = {
    'innerHTML from hash':   ('el.innerHTML = location.hash;', 'CWE-79'),
    'innerHTML via var':     ('const q = location.search; node.innerHTML = q;', 'CWE-79'),
    'document.write':        ('document.write(location.href);', 'CWE-79'),
    'insertAdjacentHTML':    ('e.insertAdjacentHTML("beforeend", document.referrer);', 'CWE-79'),
    'template literal':      ('el.innerHTML = `<b>${location.hash}</b>`;', 'CWE-79'),
    'kept through slice':    ('el.innerHTML = location.hash.slice(1);', 'CWE-79'),
    'kept through toString': ('el.innerHTML = location.hash.toString();', 'CWE-79'),
    'cookie':                ('el.outerHTML = document.cookie;', 'CWE-79'),
    'destructured source':   ('const { hash } = location; el.innerHTML = hash;', 'CWE-79'),
    'jquery html':           ('$("#out").html(location.hash);', 'CWE-79'),
    'eval':                  ('eval(location.hash.substring(1));', 'CWE-95'),
    'settimeout string':     ('setTimeout("do(" + location.hash + ")", 5);', 'CWE-95'),
    'new Function':          ('const f = new Function(location.search); f();', 'CWE-95'),
    'url search params':     ('const u = new URLSearchParams(location.search).get("x"); el.innerHTML = u;', 'CWE-79'),
    'location assign':       ('window.location = location.hash.slice(1);', 'CWE-601'),
    'location.replace':      ('location.replace(document.referrer);', 'CWE-601'),
    'window.open':           ('window.open(location.hash);', 'CWE-601'),
    'protocol-relative':     ('location.href = "//" + location.hash;', 'CWE-601'),
    'node send':             ('app.get("/x", (req, res) => { res.send("<h1>" + req.query.name + "</h1>"); });', 'CWE-79'),
    'node exec':             ('const { exec } = require("child_process"); exec("ping " + req.query.ip);', 'CWE-78'),
    'node redirect':         ('function h(req, res) { res.redirect(req.query.next); }', 'CWE-601'),
    'node unserialize':      ('const s = require("node-serialize"); s.unserialize(req.query.x);', 'CWE-502'),
    'ssti renderString':     ('nunjucks.renderString(req.query.tpl);', 'CWE-1336'),
    'ssti ejs render':       ('ejs.render(req.body.template);', 'CWE-1336'),
    'ssti lodash template':  ('_.template(req.query.t);', 'CWE-1336'),
    'node sql':              ('db.query("select * from u where n = " + req.body.name);', 'CWE-89'),
    'db handle with word':   ('dbFeedback.query("select * from u where n = " + req.body.name);', 'CWE-89'),
    'node file':             ('fs.readFile("data/" + req.params.file, cb);', 'CWE-22'),
    'destructured request':  ('const { name } = req.query; db.query("select " + name);', 'CWE-89'),
    'innerHTML append':      ('el.innerHTML += location.hash;', 'CWE-79'),
    'location append':       ('location.href += location.hash;', 'CWE-601'),
    'ssrf fetch':            ('fetch(req.query.url);', 'CWE-918'),
    'ssrf axios get':        ('axios.get(req.body.target);', 'CWE-918'),
    'ssrf tainted host':     ('http.get(req.params.next + "/status");', 'CWE-918'),
    'ssrf bare client':      ('got(req.query.dest);', 'CWE-918'),
    'ssrf concat host':      ('axios.get("http://" + req.query.host + "/x");', 'CWE-918'),
    'ssrf template host':    ('fetch(`http://${req.query.host}/x`);', 'CWE-918'),
    'ssrf via variable':     ('const u = req.query.url; fetch(u);', 'CWE-918'),
    'ssrf via destructure':  ('const { url } = req.query; fetch(url);', 'CWE-918'),
    'xss mixed escape':      ('el.innerHTML = encodeURIComponent(a) + location.hash;', 'CWE-79'),
    'xxe libxml noent':      ('libxml.parseXml(req.body, { noent: true });', 'CWE-611'),
    'xxe replace entities':  ('libxml.parseXmlString(req.body.xml, { replaceEntities: true });', 'CWE-611'),
    'xxe noent numeric':     ('libxml.parseXml(req.query.data, { recover: true, noent: 1 });', 'CWE-611'),
    'xxe via variable':      ('const x = req.body.xml; libxml.parseXml(x, { noent: true });', 'CWE-611'),
    'xpath document eval':   ('document.evaluate("//u[@n=\'" + req.query.n + "\']", doc, null, 0, null);', 'CWE-643'),
    'xpath select package':  ("const xpath = require('xpath');\nxpath.select(`//a[@id='${req.body.id}']`, doc);", 'CWE-643'),
    'xpath encodeuri reflex': ('document.evaluate("//u[@n=\'" + encodeURIComponent(req.query.n) + "\']", doc, null, 0, null);', 'CWE-643'),
    'sink survives nested template': ('const log = `${fmt({meta: {id: 1}})}`;\nres.send("<b>" + req.query.x + "</b>");', 'CWE-79'),
}

SAFE = {
    'sanitised html':     'el.innerHTML = DOMPurify.sanitize(location.hash);',
    'text content':       'el.textContent = location.hash;',
    'numeric':            'el.innerHTML = Number(location.hash);',
    'encoded redirect':   'location.href = "/go?u=" + encodeURIComponent(location.search);',
    'same-site redirect': 'location.href = "/go?u=" + location.search;',
    'fixed host redirect':'location.assign("https://site.com/p/" + location.hash);',
    'escaped':            'el.innerHTML = escapeHtml(req.query.name);',
    'parsed id':          'const id = parseInt(location.hash, 10); db.query("select " + id);',
    'fixed literal':      'el.innerHTML = "<b>hello</b>";',
    'reassigned clean':   'let x = location.hash; x = "safe"; el.innerHTML = x;',
    'other variable':     'const a = location.hash; el.innerHTML = b;',
    'boolean check':      'el.innerHTML = location.hash.includes("x");',
    'not a database':     'xpathClient.query(req.query.x);',
    'feedback not a db':  'feedback.query("select " + req.body.name);',
    'disconnect not a db':'disconnect.query("select " + req.query.x);',
    'empty response':     'res.end();',
    'safe text node':     'node.textContent = req.query.n;',
    'in a comment':       '// el.innerHTML = location.hash;\nconst y = 1;',
    'in a string':        'const s = "eval(location.hash)"; log(s);',
    'settimeout function': 'setTimeout(() => process(location.hash), 5);',
    'equality':           'el.innerHTML = location.hash === "#x";',
    'fixed redirect':     'const u = "/home"; location.href = u;',
    'unknown cleaner':    'el.innerHTML = clean(location.hash);',
    'allowed list':       'const p = location.hash; if (!allowed.includes(p)) { return; } location.href = "ok";',
    'json parse':         'const o = JSON.parse(req.body.raw); handle(o);',
    'safe append':        'el.innerHTML += "<b>hello</b>";',
    'fetch fixed host':   'fetch("https://api.example.com/" + req.query.id);',
    'fetch constant':     'fetch("/api/users");',
    'browser fetch':      'fetch(location.hash);',
    'fetch dom variable': 'const u = location.hash; fetch(u);',
    'fetch safe reassign':'let u = req.query.url; u = "safe"; fetch(u);',
    'not an http client': 'cache.get(req.params.id);',
    'fixed template data':'ejs.render("<h1><%= name %></h1>", {name: req.query.n});',
    'express view name':  'res.render(req.query.view);',
    'xml no options':     'libxml.parseXml(req.body);',
    'xml noent false':    'libxml.parseXml(req.body, { noent: false });',
    'xml other option':   'libxml.parseXml(req.body, { recover: true });',
    'xml fixed source':   'libxml.parseXml("<a/>", { noent: true });',
    'xpath fixed query':  'document.evaluate("//user", doc, null, 0, null);',
    'xpath other owner':  'function h(req) { return calc.evaluate(req.query.n); }',
    'noent on non parser':'thing.configure(req.body, { noent: true });',
}


@pytest.mark.parametrize('name', WEAK)
def test_request_data_in_a_dangerous_use_is_found(name: str) -> None:
    code, cwe = WEAK[name]

    assert cwe in [item['kind'].cwe for item in js_flows(code)]


@pytest.mark.parametrize('name', SAFE)
def test_what_was_made_safe_is_not_reported(name: str) -> None:
    assert js_flows(SAFE[name]) == []


def test_a_value_passed_to_a_plain_function_is_followed() -> None:
    code = "function helper(value) { db.query('select ' + value); }\nconst q = req.query.id;\nhelper(q);\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'helper()')


def test_a_value_passed_to_a_named_arrow_is_followed() -> None:
    code = "const helper = (value, other) => { db.query('select ' + value); };\nconst q = req.query.id;\nhelper(q, 1);\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'helper()')


def test_the_helper_is_not_flagged_when_nothing_tainted_reaches_it() -> None:
    code = "function helper(value) { db.query('select ' + value); }\nhelper('safe');\n"

    assert js_flows(code) == []


def test_a_method_call_is_not_followed_into_its_class() -> None:
    code = "class C { helper(value) { db.query('select ' + value); } }\nconst q = req.query.id;\nconst c = new C();\nc.helper(q);\n"

    assert js_flows(code) == []


def test_propagation_crosses_more_than_one_call() -> None:
    code = "function inner(value) { db.query('select ' + value); }\nfunction outer(value) { inner(value); }\nconst q = req.query.id;\nouter(q);\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'inner()')


def test_a_self_recursive_helper_does_not_hang_and_still_reports_its_own_sink() -> None:
    code = (
        "function helper(value, n) { if (n > 3) { db.query('select ' + value); } else { helper(value, n + 1); } }\n"
        "const q = req.query.id;\nhelper(q, 0);\n"
    )
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'helper()')


def test_a_rest_parameter_is_not_followed() -> None:
    code = "function helper(...values) { db.query('select ' + values[0]); }\nconst q = req.query.id;\nhelper(q);\n"

    assert js_flows(code) == []


def test_a_destructured_parameter_is_not_followed() -> None:
    code = "function helper({ value }) { db.query('select ' + value); }\nconst q = req.query.id;\nhelper({ value: q });\n"

    assert js_flows(code) == []


def test_a_name_defined_twice_is_not_guessed_at() -> None:
    code = (
        "function helper(value) { db.query('select ' + value); }\n"
        "function helper(value) { return value; }\n"
        "const q = req.query.id;\nhelper(q);\n"
    )

    assert js_flows(code) == []


def test_a_finding_inside_a_named_function_is_attributed_to_it() -> None:
    code = "function helper() { const q = req.query.id; db.query('select ' + q); }\nhelper();\n"
    item, = js_flows(code)

    assert item['function'] == 'helper()'


def test_a_statement_right_after_a_function_with_no_semicolon_is_still_read() -> None:
    code = "function noop() { return 1; }\nconst q = req.query.id;\ndb.query('select ' + q);\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'the module')


def test_a_typescript_return_type_does_not_hide_the_function_or_its_body() -> None:
    code = "function helper(value: string): Promise<void> { db.query('select ' + value); }\nconst q = req.query.id;\nhelper(q);\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'helper()')


def test_an_overload_signature_with_no_body_is_not_confused_with_a_later_one() -> None:
    code = "function helper(value: string): void;\nfunction other() { const q = req.query.id; db.query('select ' + q); }\nother();\n"
    item, = js_flows(code)

    assert (item['kind'].cwe, item['function']) == ('CWE-89', 'other()')


def test_a_typescript_source_is_analysed_and_a_built_bundle_is_left_out() -> None:
    found = read_source(archive({
        'src/view.ts':        'export function render(hash: string): void {\n    const q = location.hash;\n\n    document.getElementById("out").innerHTML = q;\n}\n',
        'dist/app.min.js':    'document.body.innerHTML=location.hash;',
        'src/vendor-9f3b1c2a.js': 'document.body.innerHTML=location.hash;',
    }))
    row, = [item for item in found.rows if item.get('cwe_id') == 'CWE-79']

    assert (row['title'], row['affected_url']) == ('Cross-site scripting in source code', 'src/view.ts')
    assert 'line 4' in row['description'] and dict(found.analysed) == {'JavaScript': 1}
