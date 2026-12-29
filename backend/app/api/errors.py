"""
HTTP error mapping.

Domain errors are translated into JSON responses in one place. Every error
body has the same shape so clients can rely on it:

    {"error": {"code": "...", "message": "...", "details": ...}}
"""

from typing import Any, Dict, Type

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, IntegrityError
from starlette.exceptions import HTTPException

from app.core.exceptions import (
    AuthenticationError,
    ConflictError,
    InvalidStateError,
    InvalidValueError,
    NotFoundError,
    PayloadTooLargeError,
    PermissionDeniedError,
    PluginFailedError,
    ProviderFailedError,
    PhantomError,
    ScopeViolationError,
    ServiceUnavailableError,
    SignatureInvalidError,
    UnsupportedProtocolError,
)
from app.engines.registry import UnknownEngineError


STATUS_BY_ERROR: Dict[Type[PhantomError], int] = {
    AuthenticationError:      status.HTTP_401_UNAUTHORIZED,
    NotFoundError:            status.HTTP_404_NOT_FOUND,
    ConflictError:            status.HTTP_409_CONFLICT,
    PermissionDeniedError:    status.HTTP_403_FORBIDDEN,
    InvalidStateError:        status.HTTP_409_CONFLICT,
    PayloadTooLargeError:     status.HTTP_413_CONTENT_TOO_LARGE,
    InvalidValueError:        status.HTTP_422_UNPROCESSABLE_CONTENT,
    ScopeViolationError:      status.HTTP_422_UNPROCESSABLE_CONTENT,
    SignatureInvalidError:    status.HTTP_422_UNPROCESSABLE_CONTENT,
    UnknownEngineError:       status.HTTP_422_UNPROCESSABLE_CONTENT,
    ServiceUnavailableError:  status.HTTP_503_SERVICE_UNAVAILABLE,
    UnsupportedProtocolError: status.HTTP_426_UPGRADE_REQUIRED,
    ProviderFailedError:      status.HTTP_502_BAD_GATEWAY,
    PluginFailedError:        status.HTTP_502_BAD_GATEWAY,
}


HTTP_CODES = {
    status.HTTP_404_NOT_FOUND:          'not_found',
    status.HTTP_405_METHOD_NOT_ALLOWED: 'method_not_allowed',
}


def error_body(code: str, message: str, details: Any = None) -> Dict[str, Any]:
    """
    Build the standard error payload.

    Args:
        code: Machine-readable code.
        message: Human readable message.
        details: Optional structured context.

    Returns:
        JSON-serialisable error body.
    """

    return {'error': {'code': code, 'message': message, 'details': details}}


def _status_for(error: PhantomError) -> int:
    """
    Resolve the HTTP status for a domain error, honouring inheritance.

    Args:
        error: Raised domain error.

    Returns:
        HTTP status code.
    """

    for cls in type(error).__mro__:
        if cls in STATUS_BY_ERROR:
            return STATUS_BY_ERROR[cls]

    return status.HTTP_400_BAD_REQUEST


async def handle_phantom_error(_request: Request, error: PhantomError) -> JSONResponse:
    """
    Convert a domain error into a JSON response.

    Args:
        _request: Incoming request (unused).
        error: Raised domain error.

    Returns:
        JSON error response.
    """

    return JSONResponse(
        status_code = _status_for(error),
        content     = error_body(error.code, error.message, error.details),
    )


async def handle_validation_error(_request: Request, error: RequestValidationError) -> JSONResponse:
    """
    Convert a malformed request into the standard error shape: 422
    `invalid_value`, the first problem as the message (after its field,
    unless the check wrote its own sentence), and every problem with its
    location under `details.errors`.

    Args:
        _request: Incoming request (unused).
        error: FastAPI's validation error.

    Returns:
        JSON error response.
    """

    problems = []

    for item in error.errors():
        location = [part for part in item.get('loc', ()) if part not in ('body', 'query', 'path')]
        problems.append({
            'loc':     list(item.get('loc', ())),
            'field':   '.'.join(str(part) for part in location),
            'message': str(item.get('msg', 'Invalid value')).removeprefix('Value error, '),
            'type':    item.get('type'),
        })

    first = problems[0] if problems else {'field': '', 'message': 'The request is not valid'}
    named = first['field'] and first.get('type') != 'value_error'
    message = f"{first['field']}: {first['message']}" if named else first['message']

    return JSONResponse(
        status_code = status.HTTP_422_UNPROCESSABLE_CONTENT,
        content     = jsonable_encoder(error_body('invalid_value', message, {'errors': problems})),
    )


async def handle_integrity_error(_request: Request, _error: IntegrityError) -> JSONResponse:
    """
    Convert a database constraint violation into a 409 response.

    Args:
        _request: Incoming request (unused).
        _error: Raised integrity error (details are not exposed).

    Returns:
        JSON error response.
    """

    return JSONResponse(
        status_code = status.HTTP_409_CONFLICT,
        content     = error_body('conflict', 'The change conflicts with existing data'),
    )


async def handle_overflow(_request: Request, error: OverflowError) -> JSONResponse:
    """
    Answer an id or number the database cannot hold as a malformed value.

    Args:
        _request: Incoming request (unused).
        error: Raised by the database driver.

    Returns:
        JSON error response.
    """

    if 'SQLite' not in str(error):
        raise error

    return JSONResponse(
        status_code = status.HTTP_422_UNPROCESSABLE_CONTENT,
        content     = error_body('invalid_value', 'A number in the request is too large'),
    )


async def handle_data_error(_request: Request, _error: DataError) -> JSONResponse:
    """
    Answer a value the database cannot store, such as a number outside its
    column's range on PostgreSQL, as a malformed value.
    """

    return JSONResponse(
        status_code = status.HTTP_422_UNPROCESSABLE_CONTENT,
        content     = error_body('invalid_value', 'A value in the request cannot be stored'),
    )


async def handle_http_exception(_request: Request, error: HTTPException) -> JSONResponse:
    """
    Give the framework's own refusals (no such route, wrong method) the
    standard error shape.
    """

    return JSONResponse(
        status_code = error.status_code,
        content     = error_body(HTTP_CODES.get(error.status_code, 'http_error'), str(error.detail)),
        headers     = error.headers,
    )


async def handle_unexpected(_request: Request, _error: Exception) -> JSONResponse:
    """
    Answer a fault of the application itself. What failed is in the log,
    under the trace id of the response, and not in the answer.
    """

    return JSONResponse(
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR,
        content     = error_body('internal_error', 'Phantom failed to handle this request; the log has the details'),
    )


def register_error_handlers(app: FastAPI) -> None:
    """
    Install the error handlers on an application.

    Args:
        app: FastAPI application.
    """

    app.add_exception_handler(PhantomError, handle_phantom_error)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(IntegrityError, handle_integrity_error)
    app.add_exception_handler(OverflowError, handle_overflow)
    app.add_exception_handler(DataError, handle_data_error)
    app.add_exception_handler(HTTPException, handle_http_exception)
    app.add_exception_handler(Exception, handle_unexpected)
