"""
Request data followed through PHP code: what reaches a dangerous call is
named with its lines, and what an escape or a check made safe is not.

Examples that run code or commands from a request are left out on
purpose: antivirus software takes a file that holds them for a web shell.
"""

import pytest

from app.core.findings.formats.phpflow import php_flows
from app.core.findings.formats.source import read_source
from tests.test_source_check import archive


WEAK = {
    'query':           ("$id = $_GET['id'];\n$db->query('SELECT * FROM t WHERE id = ' . $id);", 'CWE-89'),
    'inside a text':   ('$n = $_POST["n"];\nmysqli_query($c, "SELECT * FROM t WHERE n = \'$n\'");', 'CWE-89'),
    'braces':          ("mysqli_query($c, \"SELECT 1 WHERE a = '{$_GET['a']}'\");", 'CWE-89'),
    'appended':        ("$sql = 'SELECT 1';\n$sql .= ' WHERE a = ' . $_GET['a'];\nmysqli_query($c, $sql);", 'CWE-89'),
    'heredoc':         ("$a = $_GET['a'];\n$s = <<<SQL\nSELECT 1 WHERE a = '$a'\nSQL;\nmysqli_query($c, $s);", 'CWE-89'),
    'wrong escape':    ("$a = htmlspecialchars($_GET['a']);\nmysqli_query($c, \"SELECT '$a'\");", 'CWE-89'),
    'str_replace':     ("$a = $_GET['a'];\nmysqli_query($c, 'SELECT ' . str_replace('x', 'y', $a));", 'CWE-89'),
    'read':            ("echo htmlspecialchars(file_get_contents('files/' . $_GET['f']));", 'CWE-22'),
    'fetch':           ("$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $_GET['url']);", 'CWE-918'),
    'redirect':        ("header('Location: ' . $_GET['next']);", 'CWE-601'),
    'echo':            ("echo 'Hello ' . $_GET['name'];", 'CWE-79'),
    'short echo':      ("?><p><?= $_GET['name'] ?></p><?php", 'CWE-79'),
    'method':          ("class A { function show($db) { $x = $_GET['x']; return $db->query(\"SELECT $x\"); } }", 'CWE-89'),
    'one branch':      ("$a = $_GET['a'];\nif ($b) { $a = (int) $a; }\nmysqli_query($c, 'SELECT ' . $a);", 'CWE-89'),
    'loop':            ("foreach ($_POST['ids'] as $id) { mysqli_query($c, 'DELETE FROM t WHERE id=' . $id); }", 'CWE-89'),
    'default value':   ("$a = isset($_GET['a']) ? $_GET['a'] : '';\necho $a;", 'CWE-79'),
    'alternative':     ("if (isset($_GET['a'])):\n echo $_GET['a'];\nendif;", 'CWE-79'),
    'unanchored match':("$a = $_GET['a'];\nif (!preg_match('/^[a-z]+/', $a)) { die('no'); }\nmysqli_query($c, 'SELECT ' . $a);", 'CWE-89'),
    'sanitise filter': ("$a = $_GET['a'];\nif (!filter_var($a, FILTER_SANITIZE_SPECIAL_CHARS)) { die('no'); }\nmysqli_query($c, 'SELECT ' . $a);", 'CWE-89'),
    'url validate ssrf':("$u = $_GET['u'];\nif (!filter_var($u, FILTER_VALIDATE_URL)) { die('no'); }\ncurl_init($u);", 'CWE-918'),
    'url validate open':("$u = $_GET['r'];\nif (!filter_var($u, FILTER_VALIDATE_URL)) { die('no'); }\nheader('Location: ' . $u);", 'CWE-601'),
    'twig template':   ("$t = $twig->createTemplate($_GET['x']);", 'CWE-1336'),
    'smarty string':   ("$smarty->display('string:' . $_GET['t']);", 'CWE-1336'),
    'smarty eval fetch':("echo $smarty->fetch('eval:' . $_GET['t']);", 'CWE-1336'),
    'unanchored eq one':("$a = $_GET['a'];\nif (preg_match('/^[a-z]+/', $a) === 1) { mysqli_query($c, 'SELECT ' . $a); }", 'CWE-89'),
    'sanitise not false':("$a = $_GET['a'];\nif (filter_var($a, FILTER_SANITIZE_SPECIAL_CHARS) !== false) { mysqli_query($c, 'SELECT ' . $a); }", 'CWE-89'),
    'xxe simplexml':   ("$x = $_POST['x'];\nsimplexml_load_string($x, null, LIBXML_NOENT);", 'CWE-611'),
    'xxe loadxml':     ("$d = new DOMDocument();\n$d->loadXML($_POST['x'], LIBXML_NOENT | LIBXML_DTDLOAD);", 'CWE-611'),
    'ldap search':     ("ldap_search($conn, 'dc=x', '(uid=' . $_GET['u'] . ')');", 'CWE-90'),
    'ldap list':       ("ldap_list($conn, 'dc=x', \"(cn={$_POST['c']})\");", 'CWE-90'),
    'xpath simplexml': ("$xml->xpath(\"//user[@name='\" . $_GET['u'] . \"']\");", 'CWE-643'),
}

SAFE = {
    'bound':           "$s = $db->prepare('SELECT * FROM t WHERE id = ?');\n$s->execute([$_GET['id']]);",
    'converted':       "$id = (int) $_GET['id'];\nmysqli_query($c, 'SELECT ' . $id);",
    'intval':          "mysqli_query($c, 'SELECT ' . intval($_GET['id']));",
    'escaped':         "$a = mysqli_real_escape_string($c, $_GET['a']);\nmysqli_query($c, \"SELECT '$a'\");",
    'shown escaped':   "echo htmlspecialchars($_GET['a'], ENT_QUOTES);",
    'allowed list':    "$p = $_GET['p'];\nif (!in_array($p, ['a', 'b'], true)) { exit; }\nreadfile($p . '.txt');",
    'digits':          "$id = $_GET['id'];\nif (!ctype_digit($id)) { die('no'); }\nmysqli_query($c, 'SELECT ' . $id);",
    'anchored match':  "$a = $_GET['a'];\nif (!preg_match('/^[a-z]+$/', $a)) { die('no'); }\nmysqli_query($c, 'SELECT ' . $a);",
    'validate filter': "$id = $_GET['id'];\nif (!filter_var($id, FILTER_VALIDATE_INT)) { die('no'); }\nmysqli_query($c, 'SELECT ' . $id);",
    'email filter':    "$e = $_GET['e'];\nif (!filter_var($e, FILTER_VALIDATE_EMAIL)) { die('no'); }\necho $e;",
    'fixed twig tmpl': "$t = $twig->createTemplate('<h1>{{ name }}</h1>');\necho $t->render(['name' => $_GET['n']]);",
    'smarty file':     "$smarty->display($_GET['t'] . '.tpl');",
    'pdo fetch':       "$row = $stmt->fetch(PDO::FETCH_ASSOC);\necho htmlspecialchars($row['x']);",
    'validate === false':"$id = $_GET['id'];\nif (filter_var($id, FILTER_VALIDATE_INT) === false) { die('no'); }\nmysqli_query($c, 'SELECT ' . $id);",
    'ctype === false': "$id = $_GET['id'];\nif (ctype_digit($id) === false) { die('no'); }\nmysqli_query($c, 'SELECT ' . $id);",
    'allow list else': "$p = $_GET['p'];\nif (in_array($p, ['a', 'b'], true) === false) { exit; }\nreadfile($p . '.txt');",
    'xml no entities':  "$x = $_POST['x'];\nsimplexml_load_string($x);",
    'ldap fixed filter':"ldap_search($conn, 'dc=' . $_GET['b'], '(uid=admin)');",
    'xpath fixed':     "$xml->xpath('//user[@active=\"1\"]');",
    'xml fixed noent':  "simplexml_load_string('<a/>', null, LIBXML_NOENT);",
    'switch':          "switch ($_GET['p']) { case 'a': $f = 'a.txt'; break; default: $f = 'b.txt'; }\nreadfile($f);",
    'base name':       "readfile('files/' . basename($_GET['f']));",
    'fixed host':      "header('Location: https://example.org/?q=' . $_GET['q']);",
    'own path':        "header('Location: /search?q=' . $_GET['q']);",
    'overwritten':     "$a = $_GET['a'];\n$a = 'fixed';\necho $a;",
    'unknown':         "echo clean($_GET['a']);",
    'json answer':     "header('Content-Type: application/json');\necho $_GET['a'];",
    'comment':         "// echo $_GET['a'];\n# echo $_GET['a'];\n/* echo $_GET['a']; */\n$x = 1;",
    'plain text':      "$x = 'echo $_GET[a]';\necho $x;",
    'compared':        "echo $_GET['a'] === 'x' ? 'yes' : 'no';",
    'cookie shown':    "echo $_COOKIE['a'];",
    'other function':  "function a() { $x = $_GET['x']; }\nfunction b() { echo $x; }",
}


@pytest.mark.parametrize('name', WEAK)
def test_request_data_in_a_dangerous_call_is_found(name: str) -> None:
    code, cwe = WEAK[name]

    assert [item['kind'].cwe for item in php_flows(f'<?php\n{code}\n')] == [cwe]


@pytest.mark.parametrize('name', SAFE)
def test_what_was_made_safe_is_not_reported(name: str) -> None:
    assert [(item['line'], item['kind'].cwe) for item in php_flows(f'<?php\n{SAFE[name]}\n')] == []


def test_a_value_passed_to_a_plain_function_is_followed() -> None:
    code = "function helper($value) { global $c; mysqli_query($c, 'SELECT ' . $value); }\n$q = $_GET['q'];\nhelper($q);"
    found = php_flows(f'<?php\n{code}\n')

    assert [(item['kind'].cwe, item['function']) for item in found] == [('CWE-89', 'helper()')]


def test_the_helper_is_not_flagged_when_nothing_tainted_reaches_it() -> None:
    code = "function helper($value) { global $c; mysqli_query($c, 'SELECT ' . $value); }\nhelper('fixed');"

    assert php_flows(f'<?php\n{code}\n') == []


def test_a_method_call_is_not_followed_into_its_class() -> None:
    code = "class V { function view() { $q = $_GET['q']; $this->helper($q); } function helper($value) { global $c; mysqli_query($c, 'SELECT ' . $value); } }"

    assert php_flows(f'<?php\n{code}\n') == []


def test_propagation_crosses_more_than_one_call() -> None:
    code = (
        "function helper1($value) { helper2($value); }\n"
        "function helper2($x) { global $c; mysqli_query($c, 'SELECT ' . $x); }\n"
        "$q = $_GET['q'];\nhelper1($q);"
    )
    found = php_flows(f'<?php\n{code}\n')

    assert [(item['kind'].cwe, item['function']) for item in found] == [('CWE-89', 'helper2()')]


def test_a_self_recursive_helper_does_not_hang_and_still_reports_its_own_sink() -> None:
    code = (
        "function helper($value, $n) {\n"
        "  global $c;\n"
        "  if ($n > 3) { mysqli_query($c, 'SELECT ' . $value); }\n"
        "  else { helper($value, $n + 1); }\n"
        "}\n$q = $_GET['q'];\nhelper($q, 0);"
    )
    found = php_flows(f'<?php\n{code}\n')

    assert [(item['kind'].cwe, item['function']) for item in found] == [('CWE-89', 'helper()')]


def test_a_variadic_parameter_is_not_followed() -> None:
    code = "function helper(...$values) { global $c; mysqli_query($c, 'SELECT ' . $values[0]); }\n$q = $_GET['q'];\nhelper($q);"

    assert php_flows(f'<?php\n{code}\n') == []


def test_a_name_defined_twice_is_not_guessed_at() -> None:
    code = (
        "function helper($value) { global $c; mysqli_query($c, 'SELECT ' . $value); }\n"
        "function helper($value) {}\n"
        "$q = $_GET['q'];\nhelper($q);"
    )

    assert php_flows(f'<?php\n{code}\n') == []


def test_a_project_names_the_lines_and_counts_what_it_could_not_read() -> None:
    found = read_source(archive({
        'web/item.php':   "<h1>Item</h1>\n<?php\nfunction item($db) {\n    $id = $_GET['id'];\n\n    return $db->query('SELECT * FROM t WHERE id = ' . $id);\n}\n",
        'web/broken.php': '<?php if (',
        'vendor/x.php':   "<?php echo $_GET['a'];",
    }))
    row, = found.rows

    assert (row['title'], row['affected_url'], row['affected_parameter']) == ('SQL injection in source code', 'web/item.php', 'item()')
    assert row['poc'] == "4: $id = $_GET['id'];\n6: return $db->query('SELECT * FROM t WHERE id = ' . $id);"
    assert dict(found.analysed) == {'PHP': 1} and dict(found.unparsed) == {'PHP': 1}
