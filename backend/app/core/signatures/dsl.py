import re
import base64
import hashlib
import hmac
import secrets

from typing import Dict, Any, List, Set
from urllib.parse import quote, unquote

from app.core.signatures.expressions import ExpressionError, evaluate, parse, response_names


MAX_GENERATED = 10 * 1024 * 1024
"""
Most characters one function call may generate.
"""

MAX_EARLIER = 20
"""
Answers of one signature that conditions can ask about by number.
"""

WHOLE_ANSWER = ('all', 'raw', 'response')

_UNRESOLVED = object()
"""
Marker the legacy comparison path uses for a variable name that resolved to
nothing, so a strict comparison fails closed instead of treating the name as
literal text.
"""


def generated(length: int) -> int:
    """
    A length a function was asked for, refused when it is too large.

    Raises:
        ValueError: More than `MAX_GENERATED`.
    """

    if length > MAX_GENERATED:
        raise ValueError(f'A function may generate at most {MAX_GENERATED} characters')

    return length


class DSLEngine:
    """
	DSL (Domain Specific Language) execution engine.
    
    This engine handles the parsing and execution of dynamic expressions, variables,
    and built-in functions within the scanning signatures. It supports common
    template patterns (e.g., `{{variable}}`) and provides utilities for encoding,
    hashing, and string manipulation.

    Attributes:
        context (Dict[str, Any]): The execution context containing environment details.
        variables (Dict[str, Any]): User-defined or extracted variables.
        received (Set[str]): Names of the variables whose value came from a
            scanned site. They are inserted as plain text: placeholders and
            function calls inside them are never evaluated.
    """
		
    
    def __init__(self, context: Dict[str, Any] = None):
        """
		Initializes the DSLEngine.

        Args:
            context (Optional[Dict[str, Any]]): Initial context dictionary. 
                Defaults to None.
        """
		
        self.context = context or {}
        self.variables = {}
        self.received: Set[str] = set()
        self._mark = secrets.token_hex(8)
        self.forget()
    
    def forget(self) -> None:
        """
        Start over with no earlier answers.
        """

        self.sent = 0
        self.earlier: Dict[str, Any] = {}

    def remember(self, response: Dict[str, Any]) -> None:
        """
        Number an answer, so conditions on later ones can ask about it:
        `status_code_1` is the status of the first request. A request
        that got no answer keeps its number and has no names, so a
        condition about it is false.
        """

        self.sent += 1

        if self.sent <= MAX_EARLIER and response.get('status_code'):
            self.earlier.update({f'{name}_{self.sent}': value for name, value in response_names(response).items() if name not in WHOLE_ANSWER})

    def set_context(self, key: str, value: Any) -> None:
        """
		Sets a value in the execution context.

        Args:
            key (str): The context key.
            value (Any): The value to store.
        """
		
        self.context[key] = value
    
    def set_variable(self, name: str, value: Any, received: bool = False) -> None:
        """
		Sets a user-defined variable.

        Args:
            name (str): The variable name.
            value (Any): The variable value.
            received (bool): The value came from a scanned site, so it is
                data and never an expression.
        """
		
        self.variables[name] = value

        if received:
            self.received.add(name)

        else:
            self.received.discard(name)
    
    def evaluate(self, expression: str) -> Any:
        """
		Evaluates a DSL expression string.

        Processes variables, context placeholders, and function calls within the string.

        Args:
            expression (str): The DSL string to evaluate.

        Returns:
            Any: The evaluated result (usually a string, but can be other types depending on usage).
        """
		
        result = expression
        
        result = self._replace_variables(result)
        result = self._replace_context(result)
        result = self._evaluate_functions(result)
        
        return self._insert_received(result)
    
    def _replace_variables(self, text: str) -> str:
        """
		Replaces {{variable_name}} placeholders with their values.

        Args:
            text (str): The input text.

        Returns:
            str: The text with variables substituted.
        """
		
        for var_name, var_value in self.variables.items():
            value = self._stand_in(var_name) if var_name in self.received else str(var_value)
            text = text.replace(f'{{{{{var_name}}}}}', value)
        
        return text

    def _stand_in(self, name: str) -> str:
        """
        What stands for a received value while an expression is evaluated.
        """

        return f'\x00{self._mark}:{name}\x00'

    def _insert_received(self, text: str) -> str:
        """
        Put the received values in the place of their stand-ins, in one
        pass, so nothing inside a value is looked at again.
        """

        if self._mark not in text:
            return text

        return re.sub(f'\x00{self._mark}:([^\x00]*)\x00', lambda match: str(self.variables.get(match.group(1), '')), text)
    
    def _replace_context(self, text: str) -> str:
        """
		Replaces standard context placeholders (e.g., {{BaseURL}}) with values.

        Args:
            text (str): The input text.

        Returns:
            str: The text with context values substituted.
        """
		
        context_map = {
            'BaseURL': self.context.get('base_url', ''),
            'Hostname': self.context.get('hostname', ''),
            'Host': self.context.get('host', ''),
            'Port': str(self.context.get('port', '')),
            'Path': self.context.get('path', ''),
            'File': self.context.get('file', ''),
            'Scheme': self.context.get('scheme', 'https'),
            'RootURL': self.context.get('root_url', ''),
        }
        
        for key, value in context_map.items():
            text = text.replace(f'{{{{{key}}}}}', str(value))
        
        return text
    
    def _evaluate_functions(self, text: str) -> str:
        """
		Finds and executes DSL function calls like {{func(arg1, arg2)}}.

        Args:
            text (str): The input text containing function calls.

        Returns:
            str: The text with function results substituted.
        """
		
        pattern = r'\{\{([a-zA-Z_][a-zA-Z0-9_]*)\((.*?)\)\}\}'
        
        def replace_func(match):
            func_name = match.group(1)
            args_str = match.group(2)
            
            args = [self._insert_received(arg) for arg in self._parse_args(args_str)]
            
            if hasattr(self, f'_func_{func_name}'):
                func = getattr(self, f'_func_{func_name}')
                try:
                    return str(func(*args))
                except Exception:
                    return match.group(0)
            
            return match.group(0)
        
        return re.sub(pattern, replace_func, text)
    
    def _parse_args(self, args_str: str) -> List[str]:
        """
		Parses a comma-separated argument string into a list.

        Handles quoted strings to prevent splitting on commas inside quotes.

        Args:
            args_str (str): The raw argument string (e.g., "'a,b', c").

        Returns:
            List[str]: A list of parsed arguments.
        """
		
        if not args_str.strip():
            return []
        
        args = []
        current = []
        in_quotes = False
        quote_char = None
        
        for char in args_str:
            if char in ['"', "'"] and not in_quotes:
                in_quotes = True
                quote_char = char
            elif char == quote_char and in_quotes:
                in_quotes = False
                quote_char = None
            elif char == ',' and not in_quotes:
                args.append(''.join(current).strip().strip('"\''))
                current = []
                continue
            
            current.append(char)
        
        if current:
            args.append(''.join(current).strip().strip('"\''))
        
        return args
    
    def _func_base64(self, text: str) -> str:
        """
		Encodes text to Base64."""
		
        return base64.b64encode(text.encode()).decode()
    
    def _func_base64_decode(self, text: str) -> str:
        """
		Decodes Base64 text."""
		
        return base64.b64decode(text.encode()).decode()
    
    def _func_url_encode(self, text: str) -> str:
        """
		URL-encodes text."""
		
        return quote(text)
    
    def _func_url_decode(self, text: str) -> str:
        """
		Decodes URL-encoded text."""
		
        return unquote(text)
    
    def _func_md5(self, text: str) -> str:
        """
		Calculates MD5 hash of text."""
		
        return hashlib.md5(text.encode()).hexdigest()
    
    def _func_sha1(self, text: str) -> str:
        """
		Calculates SHA1 hash of text."""
		
        return hashlib.sha1(text.encode()).hexdigest()
    
    def _func_sha256(self, text: str) -> str:
        """
		Calculates SHA256 hash of text."""
		
        return hashlib.sha256(text.encode()).hexdigest()
    
    def _func_hex_encode(self, text: str) -> str:
        """
		Encodes text to hexadecimal string."""
		
        return text.encode().hex()
    
    def _func_hex_decode(self, text: str) -> str:
        """
		Decodes hexadecimal string to text."""
		
        return bytes.fromhex(text).decode()
    
    def _func_hmac(self, text: str, key: str, algo: str = 'sha256') -> str:
        """
		Calculates HMAC using specified algorithm (default sha256)."""
		
        algo_func = getattr(hashlib, algo, hashlib.sha256)
        return hmac.new(key.encode(), text.encode(), algo_func).hexdigest()
    
    def _func_len(self, text: str) -> int:
        """
		Returns length of text."""
		
        return len(text)
    
    def _func_to_lower(self, text: str) -> str:
        """
		Converts text to lowercase."""
		
        return text.lower()
    
    def _func_to_upper(self, text: str) -> str:
        """
		Converts text to uppercase."""
		
        return text.upper()
    
    def _func_replace(self, text: str, old: str, new: str) -> str:
        """
		Replaces substrings in text."""
		
        return text.replace(old, new)
    
    def _func_trim(self, text: str) -> str:
        """
		Removes leading/trailing whitespace."""
		
        return text.strip()
    
    def _func_repeat(self, text: str, count: str) -> str:
        """
		Repeats text a specified number of times."""
		
        times = int(count)
        generated(len(text) * times)

        return text * times
    
    def _func_reverse(self, text: str) -> str:
        """
		Reverses the input text."""
		
        return text[::-1]
    
    def _func_substr(self, text: str, start: str, end: str = None) -> str:
        """
		Extracts a substring."""
		
        start_idx = int(start)
        if end:
            return text[start_idx:int(end)]
        return text[start_idx:]
    
    def _func_rand_int(self, min_val: str, max_val: str) -> int:
        """
		Generates a random integer between min and max."""
		
        import random
        return random.randint(int(min_val), int(max_val))
    
    def _func_rand_text_alphanumeric(self, length: str) -> str:
        """
		Generates random alphanumeric text of specified length."""
		
        import random
        import string
        return ''.join(random.choices(string.ascii_letters + string.digits, k=generated(int(length))))
    
    def _func_rand_text_alpha(self, length: str) -> str:
        """
		Generates random alphabetic text of specified length."""
		
        import random
        import string
        return ''.join(random.choices(string.ascii_letters, k=generated(int(length))))
    
    def _func_rand_text_numeric(self, length: str) -> str:
        """
		Generates random numeric text of specified length."""
		
        import random
        import string
        return ''.join(random.choices(string.digits, k=generated(int(length))))
    
    def evaluate_condition(self, condition: str, response_data: Dict[str, Any]) -> bool:
        """
		Evaluates a boolean condition against response data.

        Reads it as an expression (`expressions.py`); one with placeholders
        is filled in first and compared as text, with temporary context
        variables (status_code, body, etc.) derived from the response.

        Args:
            condition (str): The boolean expression string (e.g., "status_code == 200").
            response_data (Dict[str, Any]): The HTTP response data.

        Returns:
            bool: The result of the boolean evaluation.
        """
		
        try:
            return bool(evaluate(parse(condition), {**self.variables, **self.earlier, **response_names(response_data)}))

        except ExpressionError:
            pass

        self.set_context('status_code', response_data.get('status_code', 0))
        self.set_context('content_length', len(response_data.get('body', '')))
        self.set_context('body', response_data.get('body', ''))
        self.set_context('headers', response_data.get('headers', {}))

        had_placeholder = '{{' in condition
        condition = self.evaluate(condition)

        try:
            return self._evaluate_boolean_expression(condition, response_data, strict=not had_placeholder)
        except Exception:
            return False
    
    def _evaluate_boolean_expression(self, expr: str, response_data: Dict[str, Any], strict: bool = False) -> bool:
        """
		Parses and executes simple boolean comparison logic.

        Supports operators: contains, ==, !=, >=, <=, >, <. With `strict`
        (the expression carried no placeholder, so a bare word is a variable
        name, not filled-in text), a comparison against a name that resolves
        to nothing fails closed rather than comparing the name as a string.

        Args:
            expr (str): The pre-processed expression string.
            response_data (Dict[str, Any]): The response data for lookup.
            strict (bool): Fail closed on an unresolved variable.

        Returns:
            bool: True if the expression evaluates to true, False otherwise.
        """

        expr = expr.strip()

        if 'contains' in expr:
            match = re.match(r'(.+?)\s+contains\s+["\'](.+?)["\']', expr)
            if match:
                var_name = match.group(1).strip()
                search_term = match.group(2)

                if var_name == 'body':
                    return search_term in response_data.get('body', '')
                elif var_name == 'status_code':
                    return search_term in str(response_data.get('status_code', ''))

        if '==' in expr:
            parts = expr.split('==')
            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip().strip('"\'')
                return str(left) == right

        if '!=' in expr:
            parts = expr.split('!=')

            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip().strip('"\'')
                return str(left) != right

        if '>=' in expr:
            parts = expr.split('>=')
            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip()
                return float(left) >= float(right)

        if '<=' in expr:
            parts = expr.split('<=')
            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip()
                return float(left) <= float(right)

        if '>' in expr:
            parts = expr.split('>')
            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip()
                return float(left) > float(right)

        if '<' in expr:
            parts = expr.split('<')
            if len(parts) == 2:
                left = self._get_value(parts[0].strip(), response_data, strict)
                if left is _UNRESOLVED:
                    return False
                right = parts[1].strip()
                return float(left) < float(right)

        return False

    def _get_value(self, var_name: str, response_data: Dict[str, Any], strict: bool = False) -> Any:
        """
		Retrieves a value for a variable name used in a boolean expression.

        Checks special reserved names (status_code, body) first, then context variables,
        and finally returns the raw string if no variable is found. With `strict`,
        an unresolved name returns the `_UNRESOLVED` sentinel so the caller can
        fail the comparison closed instead of treating the name as a literal.

        Args:
            var_name (str): The name of the variable to resolve.
            response_data (Dict[str, Any]): The response data.
            strict (bool): Return `_UNRESOLVED` for an unknown name.

        Returns:
            Any: The resolved value, the original string, or `_UNRESOLVED`.
        """

        if var_name == 'status_code':
            return response_data.get('status_code', 0)

        elif var_name == 'content_length':
            return len(response_data.get('body', ''))

        elif var_name.startswith('body'):
            return response_data.get('body', '')

        elif var_name in self.variables:
            return self.variables[var_name]

        return _UNRESOLVED if strict else var_name