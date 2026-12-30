"""
The functions a scan's research works with, and the checks on what a model
puts into them. `test_send` is the only one that reaches a target.
"""

import re
from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator

from app.agents.providers.types import ToolSpec
from app.core.research.proof import Expect


LOOK = 'look'

TEST = 'test'

CHECK = 'check'

SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})

MAX_ADDED = 8

Line = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=300)]

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=2000)]

HeaderName = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r'^[A-Za-z0-9!#$%&\'*+.^_`|~-]+$')]

HeaderValue = Annotated[str, StringConstraints(max_length=8192, pattern=r'^[^\r\n]*$')]


def flattened(model: type) -> Dict[str, Any]:
    """
    A model's JSON schema without `$ref`, which some providers refuse.
    """

    schema = model.model_json_schema()
    shared = schema.pop('$defs', {})

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            if '$ref' in value:
                return walk(shared[value['$ref'].rsplit('/', 1)[-1]])

            return {key: ({name: walk(item) for name, item in part.items()} if key == 'properties' else walk(part)) for key, part in value.items() if key != 'title' or not isinstance(part, str)}

        return [walk(item) for item in value] if isinstance(value, list) else value

    return {'properties': {}, **walk(schema)}


class Basis(BaseModel):
    kind: Literal['flow', 'finding', 'asset'] = Field(description='What it is: flow is a recorded request.')
    id:   int = Field(ge=1)


class Cause(BaseModel):
    hypothesis_id: int = Field(ge=1)
    relation:      Literal['follows', 'narrows', 'alternative'] = Field(description='follows: its result led here. narrows: a more exact version. alternative: another explanation of the same thing.')


class HypothesisIn(BaseModel):
    statement:  Line = Field(description='One thing that may be wrong, e.g. "The invoice id is not checked against the signed-in user".')
    because:    Text = Field(description='What you saw that makes it likely, in one or two sentences.')
    confirm_if: Text = Field(description='The answer that would prove it.')
    refute_if:  Text = Field(description='The answer that would disprove it.')
    severity:   Literal['critical', 'high', 'medium', 'low', 'info'] = Field(description='How bad it would be if true.')
    priority:   int = Field(ge=1, le=5, description='1 is tested first: likely, serious and cheap to test.')
    url:        Optional[str] = Field(default=None, max_length=2000, description='Address it is about.')
    basis:      List[Basis] = Field(default_factory=list, max_length=10, description='Ids of what you read that it rests on.')
    causes:     List[Cause] = Field(default_factory=list, max_length=5, description='Earlier hypotheses it came from.')


class Extractor(BaseModel):
    """
    Captures a value from one answer into a named variable, so the next
    request in the same turn can use it as `{{name}}`.
    """

    name:      str = Field(min_length=1, max_length=40, pattern=r'^[a-zA-Z_][a-zA-Z0-9_]*$', description='The variable name; use it in a later request as {{name}}.')
    type:      Literal['regex', 'header', 'json'] = Field(default='regex', description='regex: a bounded pattern on the body. header: a response header by name. json: a dot path on a JSON body.')
    regex:     List[str] = Field(default_factory=list, max_length=4, description='For regex: bounded patterns; the first capture group of the first match is taken.')
    header:    Optional[str] = Field(default=None, max_length=80, description='For header: the response header name.')
    json_path: List[str] = Field(default_factory=list, max_length=4, description='For json: dot paths (a.b.c) into a JSON body.')

    @model_validator(mode='after')
    def filled(self) -> 'Extractor':
        if self.type == 'regex' and not self.regex:
            raise ValueError('a regex extractor needs its patterns')

        if self.type == 'header' and not self.header:
            raise ValueError('a header extractor needs its header name')

        if self.type == 'json' and not self.json_path:
            raise ValueError('a json extractor needs its paths')

        for pattern in self.regex:
            if len(pattern) > 200:
                raise ValueError(f'a regex pattern is longer than 200 characters')

            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(f'a regex pattern does not compile: {error}') from error

        return self


class Request(BaseModel):
    method:           Literal['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']
    url:              str = Field(min_length=1, max_length=8000, description='Absolute URL on the scanned host. {{name}} is replaced from what an extractor captured.')
    headers:          Dict[HeaderName, HeaderValue] = Field(default_factory=dict, max_length=40, description='Without credentials: the account adds them. {{name}} is replaced from what an extractor captured.')
    body:             Optional[str] = Field(default=None, max_length=200_000, description='Raw body. Use body_json or body_form instead when the content is structured. {{name}} is replaced from what an extractor captured.')
    body_json:        Optional[Dict[str, Any]] = Field(default=None, description='JSON body. Serialized and sent with Content-Type: application/json. Overridden by body.')
    body_form:        Optional[Dict[str, str]] = Field(default=None, description='URL-encoded form body. Serialized and sent with Content-Type: application/x-www-form-urlencoded. Overridden by body.')
    follow_redirects: bool = Field(default=False, description='Follow up to 5 redirects, each hop scope-checked.')
    extractors:       List[Extractor] = Field(default_factory=list, max_length=6, description='Values to capture from this answer into named variables, so the next request can use them as {{name}}.')
    account:          str = Field(default='scan', pattern=r'^(scan|none|[1-9][0-9]{0,8})$', description='Who sends it: "scan" for the account the scan signs in with, "none" for nobody, or the id of a session account.')


class SendIn(Request):
    why: Line = Field(description='What the answer will tell you, in one sentence. The user reads this.')


class AskIn(BaseModel):
    question: Line = Field(description='What only the user can know or provide, e.g. a second account.')


class ProofStep(BaseModel):
    """
    One step of a multi-step proof: a request that may extract values for
    the next step. The last step's answer is checked against `expect`.
    """

    request:    Request = Field(description='The request that shows the problem, or sets up the state the proof needs.')
    extractors: List[Extractor] = Field(default_factory=list, max_length=6, description='Values to capture from this step into named variables, used as {{name}} in the next step.')


class Proof(BaseModel):
    request: Request = Field(description='The request that shows the problem. Use steps instead when the proof needs to establish state first (log in, get a token).')
    expect:  List[Expect] = Field(min_length=1, max_length=6, description='Checks on the answer of the last request. All must hold.')
    control: Request = Field(description='A request that differs only in what the hypothesis is about, and must not pass the same checks.')
    steps:   List[ProofStep] = Field(default_factory=list, max_length=4, description='A chain of requests that establishes the state the proof needs before the final request. When set, request is the final step and the chain runs before each repeat. Extractors on each step capture values the next step uses as {{name}}.')

    @model_validator(mode='after')
    def positive(self) -> 'Proof':
        if all(check.negative for check in self.expect):
            raise ValueError('at least one check must say what the answer has: an error page lacks everything, so only looking for what is missing proves nothing')

        return self


class VerdictIn(BaseModel):
    verdict:     Literal['confirmed', 'refuted', 'inconclusive']
    reason:      Text = Field(description='What you did, what came back, and why that settles it.')
    evidence:    List[int] = Field(default_factory=list, max_length=20, description='flow_id of the answers it rests on.')
    proof:       Optional[Proof] = Field(default=None, description='Needed for confirmed. Phantom repeats it itself.')
    impact:      Optional[Text] = Field(default=None, description='For confirmed: what an attacker can do with it.')
    remediation: Optional[Text] = Field(default=None, description='For confirmed: how to fix it.')
    cwe:         Optional[str] = Field(default=None, pattern=r'^CWE-[1-9][0-9]{0,4}$', description='For confirmed: the weakness, e.g. "CWE-639". Leave it out when unsure.')
    parameter:   Optional[str] = Field(default=None, min_length=1, max_length=255, description='For confirmed: the parameter, field or header it is in, if it is in one.')

    @model_validator(mode='after')
    def proven(self) -> 'VerdictIn':
        if self.verdict == 'confirmed' and (self.proof is None or self.impact is None):
            raise ValueError('confirmed needs a proof and its impact')

        if self.verdict == 'refuted' and not self.evidence:
            raise ValueError('refuted needs the flow_id of what disproved it; without one it is inconclusive')

        return self


class CheckIn(BaseModel):
    verdict:  Literal['confirmed', 'refuted', 'inconclusive']
    reason:   Text = Field(description='What you checked and why that settles it.')
    severity: Optional[Literal['critical', 'high', 'medium', 'low', 'info']] = Field(default=None, description='For confirmed: how bad what the answers show is, when that is less than claimed. It never raises it.')


class CallbackIn(BaseModel):
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] = Field(default='', description='What this callback is for, shown to the user.')


class EncodeIn(BaseModel):
    operation: Literal['base64', 'base64_decode', 'base64url', 'base64url_decode', 'url_encode', 'url_decode', 'hex_encode', 'hex_decode', 'md5', 'sha1', 'sha256', 'hmac_sha256', 'hmac_sha1', 'hmac_md5', 'hmac_sha256_base64url', 'hmac_sha1_base64url', 'hmac_md5_base64url', 'rand_text_alphanumeric'] = Field(description='The transformation to apply. base64/base64_decode: encode/decode a string. base64url/base64url_decode: URL-safe base64 (JWT parts). url_encode/url_decode: percent-encode/decode. hex_encode/hex_decode: hex string. md5/sha1/sha256: a hex digest. hmac_sha256/hmac_sha1/hmac_md5: a keyed HMAC hex digest (needs key). hmac_sha256_base64url/hmac_sha1_base64url/hmac_md5_base64url: a keyed HMAC digest as base64url (for JWT HS256 signatures, needs key). rand_text_alphanumeric: a random canary of a given length.')
    input:     Optional[str] = Field(default=None, max_length=10_000, description='The text to transform. Not needed for rand_text_alphanumeric.')
    key:       Optional[str] = Field(default=None, max_length=10_000, description='For hmac_*: the secret key.')
    length:    Optional[int] = Field(default=None, ge=1, le=64, description='For rand_text_alphanumeric: how many characters to generate.')

    @model_validator(mode='after')
    def filled(self) -> 'EncodeIn':
        if self.operation == 'rand_text_alphanumeric' and self.length is None:
            raise ValueError('rand_text_alphanumeric needs a length')

        if self.operation != 'rand_text_alphanumeric' and self.input is None:
            raise ValueError(f'{self.operation} needs input')

        if self.operation.startswith('hmac_') and self.key is None:
            raise ValueError(f'{self.operation} needs a key')

        return self


FUNCTIONS: Dict[str, Tuple[type, str, Tuple[str, ...]]] = {
    'hypothesis_add':     (HypothesisIn, 'Write down one hypothesis worth testing. One call per hypothesis.', (LOOK, TEST)),
    'test_send':          (SendIn, 'Send one request to the scanned host and read the answer. Redirects are not followed. A method that changes data waits for the user.', (LOOK, TEST, CHECK)),
    'input_request':      (AskIn, 'Ask the user for something the test cannot go on without. The hypothesis waits; others go on.', (TEST,)),
    'hypothesis_verdict': (VerdictIn, 'Your decision on the hypothesis you were given. Call it once, when your tests have settled it or cannot.', (TEST,)),
    'check_verdict':      (CheckIn, 'Your decision on the claim you were given. Call it once.', (CHECK,)),
    'callback_create':    (CallbackIn, 'Mint a one-time callback URL a target can reach, to prove a blind vulnerability (SSRF, XXE, command injection). Put the URL it returns in a request; if the target calls it, the callback holds. Available only when callbacks are set up.', (LOOK, TEST, CHECK)),
    'encode':             (EncodeIn, 'Encode or transform a value: base64, base64url (JWT parts), URL-encode, hex, a hash (md5, sha1, sha256), an HMAC digest (hmac_sha256, hmac_sha1, hmac_md5 — needs key), an HMAC digest as base64url (hmac_sha256_base64url, hmac_sha1_base64url, hmac_md5_base64url — for JWT HS256 signatures, needs key), or a random canary. Use it to build a payload (a signed JWT, a URL-encoded path, a hex body, a webhook signature) or a unique marker for an enumeration test, without hand-rolling the encoding in your head.', (LOOK, TEST, CHECK)),
}


def specs(kind: str) -> Tuple[ToolSpec, ...]:
    """
    The functions of one kind of turn.
    """

    return tuple(ToolSpec(name, text, flattened(model)) for name, (model, text, kinds) in FUNCTIONS.items() if kind in kinds)


def parsed(name: str, arguments: Optional[Dict[str, Any]]) -> Any:
    """
    Raises:
        ValueError: The arguments do not fit, in words for the model.
    """

    try:
        return FUNCTIONS[name][0].model_validate(arguments or {})

    except ValidationError as error:
        first = error.errors()[0]

        raise ValueError(f'{".".join(str(part) for part in first["loc"]) or name}: {first["msg"]}') from error
