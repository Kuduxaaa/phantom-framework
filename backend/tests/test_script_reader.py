"""
Reading a built bundle as text: addresses put together from pieces, the
method and fields of a call, the chunks a bundle loads, files and other
hosts. Nothing here runs the script.
"""

import pytest

from app.core.scanners.script_reader import VARIABLE, filled, read_script, shown


PAGE = 'https://a.test/app/'

SELF = 'https://a.test/app/assets/index-1.js'


def read(code: str):
    return read_script(code, SELF, PAGE)


def addresses(code: str):
    return {(call.method, shown(call.address)) for call in read(code).calls}


def test_an_address_built_from_pieces_is_one_address() -> None:
    assert ('GET', '/api/users/{value}/orders?page={value}') in addresses('e.get("/api/users/"+t+"/orders?page="+n)')
    assert (None, '/api/users/{value}/orders/') in addresses('"/api/users/".concat(e,"/orders/").concat(n)')
    assert ('DELETE', '/api/users/{value}/x?q={value}') in addresses('fetch(`/api/users/${encodeURIComponent(e.id)}/x?q=${t}`,{method:"DELETE"})')


def test_a_template_or_route_variable_becomes_one_marker() -> None:
    assert (None, '/users/{value}') in addresses('routes=[{path:"/users/:id"}]')
    assert (None, '/tasks/{value}') in addresses('`${API}/tasks/${id}`')
    assert filled(f'/api/{VARIABLE}/x') == '/api/1/x'


def test_the_method_and_fields_of_a_call_are_read() -> None:
    post, = [call for call in read('a.post("/login",{email:e,password:t,"remember-me":!0})').calls]

    assert (post.method, shown(post.address), post.fields) == ('POST', '/login', ('email', 'password', 'remember-me'))

    save, = [call for call in read('fetch("/api/save",{method:"POST",body:JSON.stringify({title:e,note:n})})').calls]

    assert (save.method, save.fields) == ('POST', ('title', 'note'))

    search, = [call for call in read('a.get("/search",{params:{q:e,page:t}})').calls]

    assert (search.method, search.query) == ('GET', ('q', 'page'))


@pytest.mark.parametrize('code, method', [
    ('$.ajax({type:"PUT",url:"/api/p",data:{a:1}})', 'PUT'),
    ('x({url:"/api/z",method:"patch"})', 'PATCH'),
    ('x.open("POST","/api/o")', 'POST'),
])
def test_the_method_is_read_from_several_shapes(code: str, method: str) -> None:
    assert (method, '/api/o' if 'open' in code else '/api/p' if 'ajax' in code else '/api/z') in addresses(code)


@pytest.mark.parametrize('code', [
    'const u = "/api/profile"; const cfg = {method:"POST",body:JSON.stringify({x})};',
    'const route = "/dashboard/settings"; const cfg = {method:"DELETE"};',
    'function f(){ const u="/api/profile"; return g({method:"POST"}); }',
])
def test_a_bare_address_does_not_borrow_a_later_statement_method(code: str) -> None:
    address = '/dashboard/settings' if 'dashboard' in code else '/api/profile'
    call, = [one for one in read(code).calls if shown(one.address) == address]

    assert (call.method, call.fields) == (None, ())


def test_a_bare_address_does_not_borrow_a_later_call_query() -> None:
    report, = [one for one in read('var p = "/api/report"; function f(){ return axios.get("/other",{params:{a:1}}) }').calls if shown(one.address) == '/api/report']

    assert (report.method, report.query) == (None, ())


def test_the_chunks_a_bundle_loads_are_found() -> None:
    scripts = read('const b=()=>import("./Users-B1f.js");__d=["assets/Admin-9.js"];import{a}from"./vendor-2.js"').scripts

    assert set(scripts) == {'https://a.test/app/assets/Users-B1f.js', 'https://a.test/app/assets/Admin-9.js', 'https://a.test/app/assets/vendor-2.js'}


def test_a_webpack_chunk_table_is_resolved() -> None:
    scripts = read('r.u=e=>"assets/"+({12:"users"}[e]||e)+"."+{12:"ab",1000:"cd"}[e]+".chunk.js";r.p="/app/"').scripts

    assert 'https://a.test/app/assets/users.ab.chunk.js' in scripts and 'https://a.test/app/assets/1000.cd.chunk.js' in scripts


def test_files_and_other_hosts_are_kept_apart() -> None:
    named = read('{"f":"/docs/report.pdf","u":"/api/v2/me"};fetch("https://api.b.test/v1/x")')

    assert named.files == ['https://a.test/docs/report.pdf']
    assert ('/api/v2/me' in {shown(call.address) for call in named.calls})
    assert [shown(call.address) for call in named.elsewhere] == ['https://api.b.test/v1/x']


def test_scripts_assets_and_escaped_slashes() -> None:
    named = read('const x="\\/api\\/v2\\/me";"http://www.w3.org/2000/svg";img.src="/logo.png"')

    assert (None, '/api/v2/me') in {(call.method, shown(call.address)) for call in named.calls}
    assert named.files == [] and named.elsewhere == []


def test_a_relative_call_joins_the_page_and_a_base_is_applied() -> None:
    assert ('GET', '/app/users') in addresses('axios.get("users")')

    under = {(call.method, shown(call.address)) for call in read_script('fetch("/tasks?x=1")', SELF, PAGE, ('/api',)).calls}

    assert ('GET', '/api/tasks?x=1') in under and ('GET', '/tasks?x=1') in under


def test_a_source_map_comment_is_read() -> None:
    assert read('x=1\n//# sourceMappingURL=index-1.js.map').map == 'https://a.test/app/assets/index-1.js.map'
    assert read('x=1\n//# sourceMappingURL=data:application/json;base64,e30=').map is None


def test_a_huge_minified_blob_is_read_quickly() -> None:
    read('"/a",{params:{' * 30_000)
    read('"/' * 200_000)
