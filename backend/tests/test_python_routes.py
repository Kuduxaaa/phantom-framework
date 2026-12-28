"""
Flask and FastAPI routes read from Python source (`routes.py`): a
decorator naming a path and the function behind it, never a finding by
itself.
"""

import pytest

from app.core.findings.formats.routes import python_routes


def rows(text: str) -> list:
    return python_routes(text, 'app.py')


def test_a_flask_route_is_read() -> None:
    found = python_routes("@app.route('/users/<int:id>')\ndef show(id):\n    pass\n", 'app/views.py')

    assert found == [{'method': 'GET', 'path': '/users/{id}', 'handler': 'show', 'file': 'app/views.py', 'line': 2}]


def test_flask_route_methods_are_read() -> None:
    assert rows("@app.route('/users', methods=['POST', 'GET'])\ndef create():\n    pass\n") == [
        {'method': 'POST', 'path': '/users', 'handler': 'create', 'file': 'app.py', 'line': 2},
        {'method': 'GET', 'path': '/users', 'handler': 'create', 'file': 'app.py', 'line': 2},
    ]


def test_a_flask_method_decorator_is_read() -> None:
    assert rows("@app.get('/users/<id>')\ndef show(id):\n    pass\n") == [
        {'method': 'GET', 'path': '/users/{id}', 'handler': 'show', 'file': 'app.py', 'line': 2},
    ]


def test_a_fastapi_route_is_read() -> None:
    assert rows("@app.post('/orders/{order_id}')\nasync def place(order_id: int):\n    pass\n") == [
        {'method': 'POST', 'path': '/orders/{id}', 'handler': 'place', 'file': 'app.py', 'line': 2},
    ]


def test_a_fastapi_api_route_with_methods_is_read() -> None:
    assert rows("@router.api_route('/health', methods=['GET', 'HEAD'])\ndef health():\n    pass\n") == [
        {'method': 'GET', 'path': '/health', 'handler': 'health', 'file': 'app.py', 'line': 2},
        {'method': 'HEAD', 'path': '/health', 'handler': 'health', 'file': 'app.py', 'line': 2},
    ]


def test_an_api_route_with_no_methods_kwarg_is_not_guessed_at() -> None:
    assert rows("@router.api_route('/health')\ndef health():\n    pass\n") == []


def test_a_dynamically_named_methods_list_is_not_guessed_at() -> None:
    assert rows("ALLOWED = ['GET']\n@app.route('/x', methods=ALLOWED)\ndef x():\n    pass\n") == []


def test_a_websocket_decorator_is_not_a_route() -> None:
    assert rows("@app.websocket('/ws')\nasync def ws(socket):\n    pass\n") == []


def test_a_dynamic_path_is_not_guessed_at() -> None:
    assert rows("prefix = '/api'\n@app.route(prefix + '/x')\ndef x():\n    pass\n") == []


def test_a_nested_route_is_still_read() -> None:
    found = rows("def create_app():\n    app = Flask(__name__)\n\n    @app.route('/ping')\n    def ping():\n        pass\n\n    return app\n")

    assert found == [{'method': 'GET', 'path': '/ping', 'handler': 'ping', 'file': 'app.py', 'line': 5}]


def test_a_route_naming_segment_is_not_templated() -> None:
    assert rows("@app.get('/v2/oauth2/users/<int:id>')\ndef show(id):\n    pass\n")[0]['path'] == '/v2/oauth2/users/{id}'


def test_unreadable_python_raises() -> None:
    with pytest.raises(ValueError):
        rows('def x(:\n')
