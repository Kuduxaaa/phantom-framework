"""
Express routes read from JavaScript/TypeScript source (`routes.py`): a
call on an app or router made directly in the file, never one received
as a function's own parameter.
"""

import pytest

from app.core.findings.formats.routes import js_routes


def rows(text: str) -> list:
    return js_routes(text, 'app.js')


def test_a_route_on_a_required_app_is_read() -> None:
    found = rows("const express = require('express');\nconst app = express();\napp.get('/users', listUsers);\n")

    assert found == [{'method': 'GET', 'path': '/users', 'handler': 'listUsers', 'file': 'app.js', 'line': 3}]


def test_a_route_on_a_router_made_from_the_module_is_read() -> None:
    found = rows("const express = require('express');\nconst router = express.Router();\nrouter.post('/orders', createOrder);\n")

    assert found == [{'method': 'POST', 'path': '/orders', 'handler': 'createOrder', 'file': 'app.js', 'line': 3}]


def test_a_route_on_a_directly_imported_router_is_read() -> None:
    found = rows("import { Router } from 'express';\nconst router = Router();\nrouter.put('/items/:id', update);\n")

    assert found == [{'method': 'PUT', 'path': '/items/{id}', 'handler': 'update', 'file': 'app.js', 'line': 3}]


def test_an_aliased_router_import_is_read() -> None:
    found = rows("import { Router as mkRouter } from 'express';\nconst router = mkRouter();\nrouter.delete('/items/:id', remove);\n")

    assert found == [{'method': 'DELETE', 'path': '/items/{id}', 'handler': 'remove', 'file': 'app.js', 'line': 3}]


def test_a_destructured_require_router_is_read() -> None:
    found = rows("const { Router } = require('express');\nconst router = Router();\nrouter.get('/x', h);\n")

    assert found == [{'method': 'GET', 'path': '/x', 'handler': 'h', 'file': 'app.js', 'line': 3}]


def test_an_es_module_default_import_is_read() -> None:
    found = rows("import express from 'express';\nconst app = express();\napp.get('/x', h);\n")

    assert found == [{'method': 'GET', 'path': '/x', 'handler': 'h', 'file': 'app.js', 'line': 3}]


def test_a_typescript_type_annotation_does_not_hide_the_router() -> None:
    found = rows("import { Router } from 'express';\nconst router: Router = Router();\nrouter.get('/x', h);\n")

    assert found == [{'method': 'GET', 'path': '/x', 'handler': 'h', 'file': 'app.js', 'line': 3}]


def test_a_middleware_chain_names_the_last_argument_as_the_handler() -> None:
    found = rows("const express = require('express');\nconst app = express();\napp.get('/x', auth, logger, getUsers);\n")

    assert found[0]['handler'] == 'getUsers'


def test_a_dotted_handler_is_read() -> None:
    found = rows("const express = require('express');\nconst app = express();\napp.get('/x', controller.getUsers);\n")

    assert found[0]['handler'] == 'controller.getUsers'


def test_an_inline_handler_is_a_placeholder() -> None:
    found = rows("const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => { res.send('ok'); });\n")

    assert found[0]['handler'] == '<inline>'


def test_all_is_not_a_recognised_method() -> None:
    assert rows("const express = require('express');\nconst app = express();\napp.all('/x', h);\n") == []


def test_a_router_received_as_a_parameter_is_not_traced() -> None:
    assert rows("module.exports = function (router) {\n  router.get('/x', h);\n};\n") == []


def test_chained_route_builder_is_not_recognised() -> None:
    found = rows("const express = require('express');\nconst app = express();\napp.route('/x').get(h).post(h2);\n")

    assert found == []


def test_a_non_express_get_call_is_not_mistaken_for_a_route() -> None:
    assert rows("const data = new Map();\ndata.get('/x');\n") == []


def test_a_dynamic_path_is_not_guessed_at() -> None:
    found = rows("const express = require('express');\nconst app = express();\nconst prefix = '/api';\napp.get(prefix + '/x', h);\n")

    assert found == []


def test_multiple_routes_on_the_same_router_are_all_read() -> None:
    found = rows("const express = require('express');\nconst router = express.Router();\nrouter.get('/x', a);\nrouter.post('/x', b);\n")

    assert [(item['method'], item['path']) for item in found] == [('GET', '/x'), ('POST', '/x')]


def test_unreadable_javascript_raises() -> None:
    with pytest.raises(ValueError):
        rows('const x = `unterminated')
