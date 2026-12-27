"""
Request data followed through Java: a bound parameter or a request getter
that reaches a query, a command, a file, a redirect, the response writer,
a script engine or an outgoing request is named with its lines, and what an
escape or a conversion made safe is not.
"""

import pytest

from app.core.findings.formats.javaflow import java_flows
from app.core.findings.formats.source import read_source
from tests.test_source_check import archive


WRAP = 'class C {\n%s\n}\n'

WEAK = {
    'sql concat param':     ('void f(@RequestParam String name) throws Exception { st.executeQuery("select * from u where n = " + name); }', 'CWE-89'),
    'sql getParameter':     ('void f(HttpServletRequest request) throws Exception { String id = request.getParameter("id"); st.executeQuery("select " + id); }', 'CWE-89'),
    'db handle with word':  ('void f(@RequestParam String n) throws Exception { dbFeedback.query("select " + n); }', 'CWE-89'),
    'object input stream':  ('void f(HttpServletRequest request) throws Exception { ObjectInputStream o = new ObjectInputStream(request.getInputStream()); o.readObject(); }', 'CWE-502'),
    'xml decoder':          ('void f(HttpServletRequest request) throws Exception { XMLDecoder d = new XMLDecoder(request.getInputStream()); d.readObject(); }', 'CWE-502'),
    'xstream fromxml':      ('void f(@RequestParam String x) { XStream xs = new XStream(); xs.fromXML(x); }', 'CWE-502'),
    'snakeyaml load':       ('void f(@RequestParam String x) { Yaml yaml = new Yaml(); yaml.load(x); }', 'CWE-502'),
    'prepareStatement':     ('void f(@RequestParam String q) throws Exception { conn.prepareStatement("select " + q); }', 'CWE-89'),
    'jpa createQuery':      ('void f(@RequestParam String n) { em.createQuery("from User where name = " + n); }', 'CWE-89'),
    'jdbcTemplate query':   ('void f(@RequestParam String n) { jdbcTemplate.query("select " + n); }', 'CWE-89'),
    'statement handle':     ('void f(@RequestParam String n) throws Exception { st.execute("select " + n); }', 'CWE-89'),
    'runtime exec':         ('void f(@RequestParam String host) throws Exception { Runtime.getRuntime().exec("ping " + host); }', 'CWE-78'),
    'processbuilder arg':   ('void f(@RequestParam String cmd) { new ProcessBuilder("sh", "-c", cmd); }', 'CWE-78'),
    'new File path':        ('void f(@RequestParam String name) throws Exception { new File("/data/" + name); }', 'CWE-22'),
    'file base and name':   ('void f(@RequestParam String name) throws Exception { new File(baseDir, name); }', 'CWE-22'),
    'paths get':            ('void f(@RequestParam String p) { Paths.get("/srv/" + p); }', 'CWE-22'),
    'paths base and name':  ('void f(@RequestParam String name) { Paths.get(baseDir, name); }', 'CWE-22'),
    'sendRedirect':         ('void f(HttpServletRequest request, HttpServletResponse response) throws Exception { response.sendRedirect(request.getParameter("next")); }', 'CWE-601'),
    'response writer':      ('void f(@RequestParam String q, HttpServletResponse response) throws Exception { response.getWriter().write("<h1>" + q + "</h1>"); }', 'CWE-79'),
    'mixed escape':         ('void f(@RequestParam String q, HttpServletResponse response) throws Exception { response.getWriter().write(HtmlUtils.htmlEscape(other) + q); }', 'CWE-79'),
    'format earlier arg':   ('void f(@RequestParam String q, HttpServletResponse response) throws Exception { response.getWriter().format("%s %s", q, other); }', 'CWE-79'),
    'script eval':          ('void f(@RequestParam String x) throws Exception { engine.eval(x); }', 'CWE-95'),
    'new URL ssrf':         ('void f(@RequestParam String u) throws Exception { new URL(u).openStream(); }', 'CWE-918'),
    'uri create ssrf':      ('void f(@RequestParam String u) { restTemplate.getForObject(URI.create(u), String.class); }', 'CWE-918'),
    'kept through substr':  ('void f(@RequestParam String q) throws Exception { st.executeQuery("select " + q.substring(1)); }', 'CWE-89'),
    'path variable':        ('void f(@PathVariable String file) throws Exception { new FileInputStream("/x/" + file); }', 'CWE-22'),
    'header source':        ('void f(HttpServletRequest request) throws Exception { st.executeQuery("select " + request.getHeader("X-Id")); }', 'CWE-89'),
    'request body command': ('void f(@RequestBody String body) throws Exception { Runtime.getRuntime().exec(body); }', 'CWE-78'),
    'string format sql':    ('void f(@RequestParam String n) throws Exception { st.executeQuery(String.format("select %s", n)); }', 'CWE-89'),
    'cookie value redirect': ('void f(@CookieValue String back, HttpServletResponse response) throws Exception { response.sendRedirect(back); }', 'CWE-601'),
    'spel parseExpression': ('void f(@RequestParam String x) { parser.parseExpression(x).getValue(); }', 'CWE-917'),
    'ognl getValue':        ('void f(@RequestParam String x) throws Exception { Ognl.getValue(x, root); }', 'CWE-917'),
    'mvel eval':            ('void f(@RequestParam String x) { MVEL.eval(x); }', 'CWE-917'),
    'velocity template':    ('void f(@RequestParam String x) { Velocity.evaluate(ctx, w, "tag", x); }', 'CWE-1336'),
    'velocity engine tmpl': ('void f(@RequestParam String x) { velocityEngine.evaluate(ctx, w, "tag", x); }', 'CWE-1336'),
    'xxe jaxp chain':       ('void f(@RequestParam String x) throws Exception { dbf.newDocumentBuilder().parse(x); }', 'CWE-611'),
    'xxe jaxp var':         ('void f(@RequestParam String x) throws Exception { DocumentBuilder db = dbf.newDocumentBuilder(); db.parse(x); }', 'CWE-611'),
    'xxe dom4j':            ('void f(@RequestParam String x) throws Exception { new SAXReader().read(x); }', 'CWE-611'),
    'xxe jdom':             ('void f(@RequestParam String x) throws Exception { new SAXBuilder().build(x); }', 'CWE-611'),
    'xxe jaxb unmarshal':   ('void f(@RequestParam String x) throws Exception { unmarshaller.unmarshal(x); }', 'CWE-611'),
    'xxe descriptive var':  ('void f(@RequestParam String x) throws Exception { saxParser.parse(x, handler); }', 'CWE-611'),
    'freemarker reader':    ('void f(@RequestParam String x) throws Exception { new Template("t", new StringReader(x), cfg); }', 'CWE-1336'),
    'freemarker string':    ('void f(@RequestParam String x) throws Exception { new Template("t", x, cfg); }', 'CWE-1336'),
    'freemarker wrapped':   ('void f(@RequestParam String x) throws Exception { new Template("t", new BufferedReader(new StringReader(x)), cfg); }', 'CWE-1336'),
    'string valueof':       ('void f(@RequestParam String q) throws Exception { st.executeQuery("select " + String.valueOf(q)); }', 'CWE-89'),
}

SAFE = {
    'prepared placeholder': 'void f(@RequestParam String n) throws Exception { PreparedStatement ps = conn.prepareStatement("select * from u where n = ?"); ps.setString(1, n); ps.executeQuery(); }',
    'parsed int':           'void f(@RequestParam String id) throws Exception { int n = Integer.parseInt(id); st.executeQuery("select * from u where id = " + n); }',
    'html escaped':         'void f(@RequestParam String q, HttpServletResponse response) throws Exception { response.getWriter().write(HtmlUtils.htmlEscape(q)); }',
    'owasp encode':         'void f(@RequestParam String q) { out.println(Encode.forHtml(q)); }',
    'fixed query':          'void f(@RequestParam String n) throws Exception { st.executeQuery("select * from users"); }',
    'feedback not a db':    'void f(@RequestParam String n) throws Exception { feedback.query("select " + n); }',
    'deserialise a file':   'void f() throws Exception { ObjectInputStream o = new ObjectInputStream(new FileInputStream("/data")); o.readObject(); }',
    'jackson data binding': 'void f(@RequestParam String x) throws Exception { User u = mapper.readValue(x, User.class); }',
    'yaml fixed literal':   'void f() { Yaml yaml = new Yaml(); yaml.load("a: 1"); }',
    'disconnect not a db':  'void f(@RequestParam String n) throws Exception { disconnect.query("select " + n); }',
    'other variable':       'void f(@RequestParam String n) throws Exception { st.executeQuery("select " + other); }',
    'not a db update':      'void f(@RequestParam String n) { list.update(n); }',
    'equals guard':         'void f(@RequestParam String n) throws Exception { if (n.equals("x")) { go(); } }',
    'string const':         'void f() throws Exception { st.executeQuery("select 1"); }',
    'uuid parse':           'void f(@RequestParam String id) throws Exception { UUID u = UUID.fromString(id); new File("/d/" + u); }',
    'length only':          'void f(@RequestParam String q, HttpServletResponse response) throws Exception { response.getWriter().write(String.valueOf(q.length())); }',
    'reassigned clean':     'void f(@RequestParam String q) throws Exception { q = "safe"; st.executeQuery("select " + q); }',
    'logger not response':  'void f(@RequestParam String q) { logger.println(q); }',
    'console not response':  'void f(@RequestParam String q) { System.out.println(q); }',
    'plain file no input':  'void f() throws Exception { new File("/etc/config"); }',
    'exec fixed':           'void f() throws Exception { Runtime.getRuntime().exec("ls"); }',
    'in a comment':         'void f(@RequestParam String q) throws Exception { /* st.executeQuery(q); */ int x = 1; }',
    'in a string':          'void f(@RequestParam String q) throws Exception { String s = "executeQuery(q)"; log(s); }',
    'number cast':          'void f(@RequestParam String q) throws Exception { st.executeQuery("select " + Long.parseLong(q)); }',
    'builder fixed':        'void f() throws Exception { new ProcessBuilder("ls", "-la"); }',
    'unbound parameter':    'void f(String n) throws Exception { st.executeQuery("select " + n); }',
    'fixed expression':     'void f() { parser.parseExpression("#{1 + 1}").getValue(); }',
    'map value not el':     'void f(@RequestParam String n) { Object v = map.getValue(); log(v); }',
    'velocity fixed tmpl':  'void f() { Velocity.evaluate(ctx, w, "tag", "$name"); }',
    'xxe integer parse':    'void f(@RequestParam String x) throws Exception { int n = Integer.parse(x); }',
    'xxe reader read':      'void f(@RequestParam String x) throws Exception { char[] c = new char[8]; bufferedReader.read(c); }',
    'xxe parser constant':  'void f() throws Exception { DocumentBuilder db = dbf.newDocumentBuilder(); db.parse("/fixed.xml"); }',
    'xxe non parser build': 'void f(@RequestParam String x) throws Exception { builder.build(x); }',
    'freemarker fixed':     'void f() throws Exception { new Template("t", new StringReader("<#assign x=1>"), cfg); }',
    'freemarker one arg':   'void f(@RequestParam String x) throws Exception { new Template(x); }',
    'freemarker clean rdr': 'void f(@RequestParam String x) throws Exception { new Template("t", reader, cfg); }',
    'other evaluate':       'void f(@RequestParam String x) { calculator.evaluate(x); }',
    'builder buffer':       'void f(@RequestParam String q) { StringBuilder out = new StringBuilder(); out.append(q); }',
    'fetch fixed host':     'void f(@RequestParam String id) throws Exception { new URL("http://api.example.com/u/" + id).openStream(); }',
}


@pytest.mark.parametrize('name', WEAK)
def test_request_data_in_a_dangerous_use_is_found(name: str) -> None:
    code, cwe = WEAK[name]

    assert cwe in [item['kind'].cwe for item in java_flows(WRAP % code)]


@pytest.mark.parametrize('name', SAFE)
def test_what_was_made_safe_is_not_reported(name: str) -> None:
    assert java_flows(WRAP % SAFE[name]) == []


def test_nesting_beyond_the_limit_is_unreadable() -> None:
    with pytest.raises(ValueError):
        java_flows('class C { void m() { ' + '{' * 500 + '}' * 500 + ' } }')


def test_a_java_file_is_analysed_in_the_source_check() -> None:
    found = read_source(archive({
        'src/main/java/app/UserController.java':
            'class UserController {\n'
            '    String handle(@RequestParam String name) throws Exception {\n'
            '        Statement st = conn.createStatement();\n\n'
            '        return st.executeQuery("select * from users where name = \'" + name + "\'").toString();\n'
            '    }\n'
            '}\n',
    }))
    row, = [item for item in found.rows if item.get('cwe_id') == 'CWE-89']

    assert row['title'] == 'SQL injection in source code' and row['affected_parameter'] == 'handle()'
    assert 'line 5' in row['description'] and dict(found.analysed) == {'Java': 1}
