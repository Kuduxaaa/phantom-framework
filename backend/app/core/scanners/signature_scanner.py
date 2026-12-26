import asyncio
import itertools
import json
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

from app.core.signatures.parser import SignatureParser
from app.core.signatures.validator import SignatureValidator
from app.core.signatures.matchers import MatcherEngine
from app.core.signatures.executor import SignatureExecutor
from app.core.signatures.dsl import DSLEngine
from app.core.scanners.http_client import HTTPClient
from app.core.scanners.missing import MissingPaths, place_of


class ScanSkipped(Exception):
    """
    Stands for a request of a batch that was never sent because the scan
    stopped before its turn.
    """


NEWLINE = chr(10)


class SignatureScanner:
    """
	Advanced signature-based scanner with chain support.

    This class orchestrates the scanning process using declarative signatures.
    It handles parsing, validation, DSL evaluation, request execution (including
    various payload attack modes), and response matching.

    A signature that uses `{{interactsh-url}}` gets one callback URL for
    its run from the out-of-band store (`app/core/oob.py`); after its
    requests, the scanner waits up to OOB_WAIT seconds for a callback and
    matches the `interactsh_protocol` and `interactsh_request` parts on
    what arrived. Without a public callback address the signature is
    skipped, and says so.
    """
		
    
    OOB_WAIT = 5.0
    OOB_SETTLE = 1.0

    def __init__(self, http_client: Optional[HTTPClient] = None, concurrency: int = 10, oob: Optional[Any] = None, missing: Optional[MissingPaths] = None):
        """
		Initializes the SignatureScanner and its dependent engines.

        Args:
            http_client: Optional shared HTTP client for connection pooling.
            concurrency: Max concurrent HTTP requests per template scan.
            missing: What the scan knows is not there, so an address that
                answered 404 is not asked for again; None asks every time.
        """

        self.oob = oob
        self.missing = missing
        self._callback: Optional[str] = None
        self._carried: List[Dict[str, Any]] = []
        self.http_client = http_client or HTTPClient()
        self._owns_client = http_client is None
        self._concurrency = concurrency
        self.parser = SignatureParser()
        self.validator = SignatureValidator()
        self.dsl_engine = DSLEngine()
        self.matcher_engine = MatcherEngine(self.dsl_engine)
        self.executor = SignatureExecutor(self.dsl_engine)
        self.cookies = {}
        self.variables = {}
        self.found: List[Dict[str, Any]] = []
    
    async def scan_with_yaml(self, yaml_signature: str, target_url: str) -> Dict[str, Any]:
        """
		Parses a YAML signature string and executes the scan.

        Args:
            yaml_signature: The signature definition in YAML format.
            target_url: The target URL to scan.

        Returns:
            A dictionary containing the scan results or error details.
        """
		
        try:
            signature = self.parser.parse_yaml(yaml_signature)
        except ValueError as e:
            return {
                'success': False,
                'error': f'Parse error: {str(e)}'
            }
        
        return await self.scan_with_signature(signature, target_url)
    
    async def scan_with_signature(self, signature: Dict[str, Any], target_url: str) -> Dict[str, Any]:
        """
		Executes a parsed signature dictionary against a target URL.

        Performs validation, sets up the execution context, and iterates through
        defined requests.

        Args:
            signature: The parsed signature dictionary.
            target_url: The target URL to scan.

        Returns:
            A dictionary containing the scan success status, metadata, and matched results.
        """
		
        is_valid, errors = self.validator.validate(signature)
        
        if not is_valid:
            return {
                'success': False,
                'error': 'Validation failed',
                'validation_errors': errors
            }
        
        self._setup_context(target_url)
        
        self.variables = signature.get('variables', {})
        for var_name, var_value in self.variables.items():
            self.dsl_engine.set_variable(var_name, var_value)

        signature = self._with_filled_matchers(signature)

        token = None

        if self._uses_oob(signature):
            if self.oob is None or not self.oob.available:
                return {
                    'success': False,
                    'skipped': True,
                    'skip_reason': 'callback_unconfigured',
                    'error': 'A blind out-of-band check (the target calls back to prove it): set a callback address in Proxy > Callbacks to run it; skipped',
                }

            token = self.oob.mint(str(signature.get('id') or ''))
            self._callback = self.oob.host_form(token)
            self._carried = []
            self.dsl_engine.set_variable('interactsh-url', self._callback)
        
        requests = signature.get('requests', [])
        
        if not requests:
            requests = [{'method': 'GET', 'path': ['/']}]
        
        all_results = self.found = []
        stop_at_first = signature.get('stop_at_first_match', False)
        
        for idx, request_config in enumerate(requests):
            if request_config.get('req_condition'):
                if not self._check_req_condition(request_config, idx):
                    continue
            
            results = await self._execute_request(
                request_config, 
                target_url, 
                signature
            )
            
            all_results.extend(results)
            
            if stop_at_first and results:
                break
            
            if request_config.get('stop_at_first_match') and results:
                break

        if token is not None and not all_results:
            all_results.extend(await self._oob_results(token, requests, signature, target_url))

        return {
            'success': True,
            'signature_id': signature.get('id'),
            'signature_name': signature.get('name'),
            'severity': signature.get('severity', 'info'),
            'matched': len(all_results) > 0,
            'results': all_results,
        }
    
    async def _execute_request(
        self, 
        request_config: Dict[str, Any],
        target_url: str,
        signature: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
		Executes a single request configuration.

        Handles standard requests, raw requests, and payload-based attacks.
        Evaluates DSL expressions in headers, bodies, and paths.

        Args:
            request_config: Configuration for the specific request.
            target_url: The base target URL.
            signature: The full signature definition for context.

        Returns:
            A list of result dictionaries for successful matches.
        """
		
        results = []
        
        paths = request_config.get('path', ['/'])
        raw_requests = request_config.get('raw', [])
        method = request_config.get('method', 'GET')
        headers = request_config.get('headers', {})
        body = request_config.get('body')
        
        headers = {k: self.dsl_engine.evaluate(str(v)) for k, v in headers.items()}
        
        if body:
            body = self.dsl_engine.evaluate(body)
        
        payloads = request_config.get('payloads', {})
        
        if payloads:
            results.extend(
                await self._execute_with_payloads(
                    request_config, 
                    target_url, 
                    signature
                )
            )

        elif raw_requests:
            for raw in raw_requests:
                response = await self._execute_raw_request(raw, target_url, request_config)
                self._update_context(response)
                self.dsl_engine.remember(response)
                result = self._process_response(
                    response, 
                    request_config, 
                    signature,
                    target_url
                )
                if result:
                    results.append(result)

        else:
            for path in paths:
                path = self.dsl_engine.evaluate(path)
                url = self._build_url(target_url, path)
                
                spec = self._marked({'method': method, 'url': url, 'headers': headers, 'body': body})
                
                response = await self._send(spec, request_config)
                
                self._update_context(response)
                self.dsl_engine.remember(response)
                
                result = self._process_response(
                    response, 
                    request_config, 
                    signature,
                    url
                )
                
                if result:
                    results.append(result)
                    
                    if request_config.get('stop_at_first_match'):
                        break
        
        return results
    
    async def _execute_with_payloads(
        self,
        request_config: Dict[str, Any],
        target_url: str,
        signature: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
		Dispatches payload-based requests based on the attack type.

        Args:
            request_config: Configuration for the specific request.
            target_url: The base target URL.
            signature: The full signature definition.

        Returns:
            A list of result dictionaries.
        """
		
        results = []
        
        payloads = request_config.get('payloads', {})
        attack_type = request_config.get('attack', 'batteringram')
        
        if attack_type == 'batteringram':
            results.extend(
                await self._attack_batteringram(
                    request_config, 
                    target_url, 
                    signature, 
                    payloads
                )
            )

        elif attack_type == 'pitchfork':
            results.extend(
                await self._attack_pitchfork(
                    request_config, 
                    target_url, 
                    signature, 
                    payloads
                )
            )

        elif attack_type == 'clusterbomb':
            results.extend(
                await self._attack_clusterbomb(
                    request_config, 
                    target_url, 
                    signature, 
                    payloads
                )
            )
        
        return results

    async def _execute_batch(
        self,
        specs: List[Dict[str, Any]],
        request_config: Dict[str, Any],
        signature: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Execute pre-computed request specs concurrently, then match sequentially.

        Args:
            specs: List of dicts with method, url, headers, body, and optional payload/payloads.
            request_config: The request configuration for matching.
            signature: The full signature definition.

        Returns:
            A list of matched result dictionaries.
        """
        if not specs:
            return []

        specs = [self._marked(spec) for spec in specs]
        sem = asyncio.Semaphore(self._concurrency)

        async def _fire(spec):
            async with sem:
                return await self._send(spec, request_config)

        # One request per address goes first: when it answers 404, the
        # rest of the batch for that address is not sent.
        first: Dict[Any, int] = {}

        for index, spec in enumerate(specs):
            first.setdefault((str(spec['method']).upper(), *place_of(spec['url'])), index)

        leading = set(first.values()) if self.missing is not None else set(range(len(specs)))
        responses: List[Any] = [None] * len(specs)

        for wave in (sorted(leading), [index for index in range(len(specs)) if index not in leading]):
            answers = await asyncio.gather(*[_fire(specs[index]) for index in wave], return_exceptions=True)

            for index, answer in zip(wave, answers):
                responses[index] = answer

            if any(isinstance(answer, BaseException) for answer in answers):
                break

        responses = [ScanSkipped() if response is None else response for response in responses]
        stopped = next((item for item in responses if isinstance(item, BaseException) and not isinstance(item, ScanSkipped)), None)

        results = []
        for spec, response in zip(specs, responses):
            if isinstance(response, BaseException):
                continue

            self._update_context(response)
            result = self._process_response(
                response, request_config, signature, spec['url']
            )
            if result:
                if 'payload' in spec:
                    result['payload'] = spec['payload']
                if 'payloads' in spec:
                    result['payloads'] = spec['payloads']

                own = [spec.get('payload'), *(spec.get('payloads') or {}).values()]
                result['reflection'] = self._reflection(response, own) or result['reflection']
                results.append(result)

        if stopped is not None:
            self.found.extend(results)

            raise stopped

        return results

    def _with_variables(self, payload: Any, escape: bool = False) -> str:
        """
        A payload with the signature's own variables filled in. Nothing
        else in it is evaluated: `{{7*7}}` is a payload, not an expression.
        """

        text = str(payload)

        if self._callback is not None:
            text = text.replace('{{interactsh-url}}', re.escape(self._callback) if escape else self._callback)

        for name, value in (self.variables or {}).items():
            text = text.replace(f'{{{{{name}}}}}', re.escape(str(value)) if escape else str(value))

        return text

    def _with_filled_matchers(self, signature: Dict[str, Any]) -> Dict[str, Any]:
        """
        The signature with its own variables filled into what its matchers
        look for, escaped inside regular expressions.
        """

        if not self.variables:
            return signature

        def filled(matcher: Dict[str, Any]) -> Dict[str, Any]:
            changed = dict(matcher)

            for field in ('words', 'regex'):
                if isinstance(matcher.get(field), list):
                    changed[field] = [self._with_variables(text, escape=field == 'regex') if isinstance(text, str) else text for text in matcher[field]]

            return changed

        def holder(block: Dict[str, Any]) -> Dict[str, Any]:
            return {**block, 'matchers': [filled(matcher) for matcher in block['matchers']]} if block.get('matchers') else block

        return {**holder(signature), 'requests': [holder(request) for request in signature.get('requests') or []]}

    def _specs(self, request_config: Dict[str, Any], target_url: str) -> List[Dict[str, Any]]:
        """
        The requests of a block with the current variables filled in: its
        raw requests, or else one for every path.
        """

        if request_config.get('raw'):
            return [spec for raw in request_config['raw'] if (spec := self._raw_spec(raw, target_url)) is not None]

        body = request_config.get('body')

        return [{
            'method':  request_config.get('method', 'GET'),
            'url':     self._build_url(target_url, self.dsl_engine.evaluate(path)),
            'headers': {name: self.dsl_engine.evaluate(str(value)) for name, value in request_config.get('headers', {}).items()},
            'body':    self.dsl_engine.evaluate(body) if body else body,
        } for path in request_config.get('path', ['/'])]

    async def _attack_batteringram(
        self,
        request_config: Dict[str, Any],
        target_url: str,
        signature: Dict[str, Any],
        payloads: Dict[str, List[str]]
    ) -> List[Dict[str, Any]]:
        """
		Executes a 'batteringram' style attack.

        Uses the same payload from a single list for all placeholders simultaneously.

        Args:
            request_config: Configuration for the request.
            target_url: The base target URL.
            signature: The full signature definition.
            payloads: Dictionary of payload lists.

        Returns:
            A list of result dictionaries.
        """
		
        specs = []
        payload_list = list(payloads.values())[0] if payloads else []

        for payload in payload_list:
            payload = self._with_variables(payload)

            for placeholder in payloads.keys():
                self.dsl_engine.set_variable(placeholder, payload)

            specs.extend({**spec, 'payload': payload} for spec in self._specs(request_config, target_url))

        return await self._execute_batch(specs, request_config, signature)
    
    async def _attack_pitchfork(
        self,
        request_config: Dict[str, Any],
        target_url: str,
        signature: Dict[str, Any],
        payloads: Dict[str, List[str]]
    ) -> List[Dict[str, Any]]:
        """
		Executes a 'pitchfork' style attack.

        Iterates through multiple payload lists in parallel, injecting them into
        corresponding placeholders.

        Args:
            request_config: Configuration for the request.
            target_url: The base target URL.
            signature: The full signature definition.
            payloads: Dictionary of payload lists.

        Returns:
            A list of result dictionaries.
        """
		
        specs = []
        payload_names = list(payloads.keys())
        payload_lists = list(payloads.values())
        min_length = min(len(lst) for lst in payload_lists) if payload_lists else 0

        for i in range(min_length):
            current_payloads = {
                name: self._with_variables(payload_lists[idx][i])
                for idx, name in enumerate(payload_names)
            }
            for name, val in current_payloads.items():
                self.dsl_engine.set_variable(name, val)

            specs.extend({**spec, 'payloads': dict(current_payloads)} for spec in self._specs(request_config, target_url))

        return await self._execute_batch(specs, request_config, signature)
    
    async def _attack_clusterbomb(
        self,
        request_config: Dict[str, Any],
        target_url: str,
        signature: Dict[str, Any],
        payloads: Dict[str, List[str]]
    ) -> List[Dict[str, Any]]:
        """
		Executes a 'clusterbomb' style attack.

        Iterates through the Cartesian product of all payload lists, testing every
        possible combination.

        Args:
            request_config: Configuration for the request.
            target_url: The base target URL.
            signature: The full signature definition.
            payloads: Dictionary of payload lists.

        Returns:
            A list of result dictionaries.
        """
		
        specs = []
        payload_names = list(payloads.keys())
        payload_lists = list(payloads.values())

        for combination in itertools.product(*payload_lists):
            current_payloads = {
                name: self._with_variables(val) for name, val in zip(payload_names, combination)
            }
            for name, val in current_payloads.items():
                self.dsl_engine.set_variable(name, val)

            specs.extend({**spec, 'payloads': dict(current_payloads)} for spec in self._specs(request_config, target_url))

        return await self._execute_batch(specs, request_config, signature)
    
    def _raw_spec(self, raw: str, target_url: str) -> Optional[Dict[str, Any]]:
        """
        Read a raw HTTP request; None when it has no request line.
        """

        raw = self.dsl_engine.evaluate(raw)
        
        lines = raw.split('\n')
        if not lines:
            return None
        
        request_line = lines[0].split()
        if len(request_line) < 2:
            return None
        
        method = request_line[0]
        path = request_line[1]
        
        headers = {}
        body_start = 0
        
        for i, line in enumerate(lines[1:], 1):
            if not line.strip():
                body_start = i + 1
                break
            
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip()] = value.strip()
        
        body = '\n'.join(lines[body_start:]) if body_start else None
        
        url = self._build_url(target_url, path)

        return {'method': method, 'url': url, 'headers': headers, 'body': body}

    async def _execute_raw_request(self, raw: str, target_url: str, request_config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
		Parses and executes a raw HTTP request string.

        Args:
            raw: The raw HTTP request string.
            target_url: The base target URL.
            request_config: The request block, for its `redirects` and
                `max_redirects`.

        Returns:
            The HTTP response dictionary.
        """
		
        spec = self._raw_spec(raw, target_url)

        if spec is None:
            return {}

        spec = self._marked(spec)
        config = request_config or {}

        return await self._send(spec, config)

    async def _send(self, spec: Dict[str, Any], request_config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Send one request, or give back the 404 its method and path already
        got in this scan (`app/core/scanners/missing.py`).

        Args:
            spec: Method, URL, headers and body, markers filled in.
            request_config: The request block, for its `redirects` and
                `max_redirects`.

        Returns:
            The HTTP response dictionary.
        """

        if self.missing is not None:
            known = self.missing.answer(spec['method'], spec['url'])

            if known is not None:
                return known

        response = await self.http_client.request(
            method=spec['method'],
            url=spec['url'],
            headers=spec['headers'],
            body=spec['body'],
            follow=request_config.get('redirects'),
            max_redirects=request_config.get('max_redirects'),
        )

        if self.missing is not None and isinstance(response, dict):
            self.missing.learn(spec['method'], spec['url'], response)

        return response
    
    def _process_response(
        self,
        response: Dict[str, Any],
        request_config: Dict[str, Any],
        signature: Dict[str, Any],
        url: str
    ) -> Optional[Dict[str, Any]]:
        """
		Evaluates matchers against the response and extracts data.

        Checks request-specific matchers or falls back to signature-level matchers.
        If matched, executes extractors to capture data or update variables.
        A request that got no answer never matches: what a page does not say
        is no evidence when there was no page.

        Args:
            response: The HTTP response dictionary.
            request_config: The request configuration used.
            signature: The full signature definition.
            url: The URL that was requested.

        Returns:
            A dictionary containing match details if successful, otherwise None.
        """
		
        if response.get('error') and not response.get('status_code'):
            return None

        request_matchers = request_config.get('matchers', [])
        request_matchers_condition = request_config.get('matchers_condition', 'or')

        if request_matchers:
            matched = self.matcher_engine.match_all(
                request_matchers,
                response,
                request_matchers_condition,
                dsl_engine=self.dsl_engine
            )
        else:
            signature_matchers = signature.get('matchers', [])
            signature_matchers_condition = signature.get('matchers_condition', 'or')

            matched = self.matcher_engine.match_all(
                signature_matchers,
                response,
                signature_matchers_condition,
                dsl_engine=self.dsl_engine
            )
        
        if not matched:
            return None
        
        request_extractors = request_config.get('extractors', [])
        
        if request_extractors:
            extracted = self.executor.extract_all(request_extractors, response)
            
            for extractor in request_extractors:
                if extractor.get('internal') and extractor.get('name'):
                    name = extractor['name']
                    values = self.executor.extract(extractor, response)
                    if values:
                        self.dsl_engine.set_variable(name, values[0], received=True)
        else:
            signature_extractors = signature.get('extractors', [])
            extracted = self.executor.extract_all(signature_extractors, response)
        
        return {
            'matched': True,
            'signature_id': signature.get('id'),
            'signature_name': signature.get('name'),
            'severity': signature.get('severity', 'info'),
            'url': url,
            'method': request_config.get('method', 'GET'),
            'status_code': response.get('status_code'),
            'elapsed': response.get('elapsed', 0.0),
            'extracted': extracted,
            'headers': self._own_headers(request_config),
            'reflection': self._reflection(response) or self._matched_text(response, request_matchers or signature.get('matchers', [])),
            'metadata': signature.get('metadata', {}),
        }

    @staticmethod
    def _own_headers(request_config: Dict[str, Any]) -> Dict[str, str]:
        """
        The headers the signature itself asks for, such as a foreign
        `Origin`: without them the request cannot be repeated. One filled
        in for each request is left out.
        """

        headers = request_config.get('headers') or {}

        return {str(name): str(value) for name, value in headers.items() if '{{' not in f'{name}{value}'}

    @staticmethod
    def _excerpt(body: str, needle: str, radius: int = 90) -> Optional[str]:
        """
        The region of the response body around the first occurrence of a
        reflected value, with ellipses where it was trimmed.
        """

        index = body.find(needle)

        if index < 0:
            return None

        start = max(0, index - radius)
        end = min(len(body), index + len(needle) + radius)

        return ('…' if start > 0 else '') + body[start:end] + ('…' if end < len(body) else '')

    def _reflection(self, response: Dict[str, Any], values: Optional[List[Any]] = None) -> Optional[str]:
        """
        Proof that an injected payload came back in the response body
        unescaped: a bounded excerpt around its reflection, so a finding
        carries the response bytes that prove it, not only the request and
        a status code. None when no injected value is reflected verbatim.

        Args:
            response: The response to look in.
            values: The payloads this request carried; the current variables
                when left out. A batch is matched after all its requests
                were sent, when the variables hold only the last payload.
        """

        body = response.get('body')

        if not isinstance(body, str) or not body:
            return None

        for value in self.dsl_engine.variables.values() if values is None else values:
            if isinstance(value, str) and len(value) >= 4 and value in body:
                excerpt = self._excerpt(body, value)

                if excerpt:
                    return excerpt[:400]

        return None
    
    def _matched_text(self, response: Dict[str, Any], matchers: List[Dict[str, Any]]) -> Optional[str]:
        """
        The part of the body that a word or regex matcher recognised, such
        as a database error, with a little text around it; else the header
        lines it recognised. None when the match came from something else,
        such as a status or a delay.
        """

        body = response.get('body')

        if not isinstance(body, str) or not body:
            return self._matched_headers(response, matchers)

        for matcher in matchers:
            if matcher.get('negative') or matcher.get('part', 'body') != 'body':
                continue

            for pattern in matcher.get('regex') or []:
                try:
                    found = re.search(pattern, body, re.MULTILINE | re.DOTALL)

                except re.error:
                    continue

                if found and found.group(0).strip():
                    return self._excerpt(body, found.group(0)[:200])[:400]

            for word in matcher.get('words') or []:
                if isinstance(word, str) and len(word) >= 4 and word in body:
                    return self._excerpt(body, word)[:400]

        return self._matched_headers(response, matchers)

    @staticmethod
    def _matched_headers(response: Dict[str, Any], matchers: List[Dict[str, Any]]) -> Optional[str]:
        """
        The response headers that word and regex matchers recognised, one
        whole line each.
        """

        lines = [f'{name}: {value}' for name, value in (response.get('headers') or {}).items()]
        found: List[str] = []

        for matcher in matchers:
            if matcher.get('negative') or matcher.get('part') != 'header':
                continue

            for line in lines:
                try:
                    hit = any(re.search(pattern, line, re.MULTILINE) for pattern in matcher.get('regex') or [])

                except re.error:
                    hit = False

                hit = hit or any(isinstance(word, str) and len(word) >= 4 and word in line for word in matcher.get('words') or [])

                if hit and line not in found:
                    found.append(line)

        return '\n'.join(found)[:400] or None

    def _marked(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        """
        A request whose callback URL carries its number, so a callback
        says which request caused it. Requests without one are unchanged.
        """

        if self._callback is None:
            return spec

        numbered = f'{self._callback}/{len(self._carried)}'

        def fill(value: Any) -> Any:
            if isinstance(value, str):
                return value.replace(self._callback, numbered)

            if isinstance(value, dict):
                return {key: fill(item) for key, item in value.items()}

            return value

        marked = {key: fill(value) for key, value in spec.items()}

        if marked == spec:
            return spec

        self._carried.append(marked)

        return marked

    @staticmethod
    def _uses_oob(signature: Dict[str, Any]) -> bool:
        """
        Whether a signature needs a callback URL.
        """

        return 'interactsh' in json.dumps(signature.get('requests', []), default=str) or 'interactsh' in json.dumps(signature.get('matchers', []), default=str)

    async def _oob_results(self, token: str, requests: List[Dict[str, Any]], signature: Dict[str, Any], target_url: str) -> List[Dict[str, Any]]:
        """
        Match the signature on the callbacks its requests caused, one
        result for every request that caused some.
        """

        if not await self.oob.wait(token, self.OOB_WAIT):
            return []

        await asyncio.sleep(min(self.OOB_SETTLE, self.OOB_WAIT))

        caused: Dict[Optional[int], List[Any]] = {}

        for item in self.oob.interactions(token):
            number = item.path.split('?', 1)[0].strip('/').split('/', 1)[0]
            known = number.isdigit() and int(number) < len(self._carried)
            caused.setdefault(int(number) if known else None, []).append(item)

        results = []

        for number, interactions in caused.items():
            result = self._oob_result(interactions, requests, signature, target_url if number is None else self._carried[number]['url'])

            if result is None:
                continue

            if number is not None:
                sent = self._carried[number]
                result.update({name: sent[name] for name in ('method', 'payload', 'payloads') if name in sent})

            results.append(result)

        return results

    def _oob_result(self, interactions: List[Any], requests: List[Dict[str, Any]], signature: Dict[str, Any], url: str) -> Optional[Dict[str, Any]]:
        """
        The match of the signature on the callbacks one request caused.
        """

        evidence = {
            'status_code':         0,
            'headers':             {},
            'body':                '',
            **getattr(self, '_last_response', {}),
            'error':               None,
            'interactsh_protocol': NEWLINE.join(sorted({item.protocol for item in interactions})),
            'interactsh_request':  (NEWLINE * 2).join(item.raw() for item in interactions),
        }

        for request_config in requests:
            result = self._process_response(evidence, request_config, signature, url)

            if result:
                result['oob'] = [{'protocol': item.protocol, 'method': item.method, 'path': item.path, 'remote': item.remote} for item in interactions]

                return result

        return None

    def _setup_context(self, target_url: str) -> None:
        """
		Sets up the initial DSL context based on the target URL.

        Args:
            target_url: The URL to parse and set in the context.
        """
		
        parsed = urlparse(target_url)
        
        self.dsl_engine.forget()
        self.dsl_engine.set_context('base_url', target_url)
        self.dsl_engine.set_context('hostname', parsed.hostname or '')
        self.dsl_engine.set_context('host', parsed.netloc or '')
        self.dsl_engine.set_context('port', parsed.port or (443 if parsed.scheme == 'https' else 80))
        self.dsl_engine.set_context('scheme', parsed.scheme or 'https')
        self.dsl_engine.set_context('path', parsed.path or '/')
        self.dsl_engine.set_context('root_url', f'{parsed.scheme}://{parsed.netloc}')
    
    def _update_context(self, response: Dict[str, Any]) -> None:
        """
		Updates the DSL context with response metrics.

        Args:
            response: The HTTP response dictionary.
        """
		
        self._last_response = response
        self.dsl_engine.set_context('status_code', response.get('status_code', 0))
        self.dsl_engine.set_context('content_length', len(response.get('body', '')))
        self.dsl_engine.set_context('duration', response.get('elapsed', 0))
    
    def _check_req_condition(self, request_config: Dict[str, Any], idx: int) -> bool:
        """
		Checks specific preconditions for request execution.

        Args:
            request_config: The configuration for the request.
            idx: The index of the current request in the sequence.

        Returns:
            True if the condition allows execution, False otherwise.
        """
        
        return idx > 0
    
    def _build_url(self, base_url: str, path: str) -> str:
        """
		
        Constructs a full URL from a base and a path.

        Args:
            base_url: The base URL (e.g., https://example.com).
            path: The relative path (e.g., /api/v1).

        Returns:
            The joined full URL.
        """
        
        # Templates may build a full URL themselves (e.g. {{RootURL}}/...)
        if path.startswith(('http://', 'https://')):
            return path

        # Drop query/fragment from the base so template paths are not
        # appended after an existing query string (e.g. '?q=1/?url=...')
        parsed = urlparse(base_url)
        base_url = f'{parsed.scheme}://{parsed.netloc}{parsed.path}'.rstrip('/')

        if not path.startswith('/'):
            path = '/' + path
        
        return f'{base_url}{path}'
    
    async def close(self):
        """
        Closes the underlying HTTP client resources (only if owned).
        """
        if self._owns_client:
            await self.http_client.close()
