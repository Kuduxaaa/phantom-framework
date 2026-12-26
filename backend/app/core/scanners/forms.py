"""Value-free form observations shared by HTML and browser discovery."""

from collections import defaultdict
from urllib.parse import urljoin, urlsplit

from app.core.redaction.text import redact_text


MAX_INVENTORY_CHARS = 256_000
MAX_INVENTORY_FORMS = 1_000


def form_path(start: str, document: str, action: str, base: str = '') -> str | None:
    """Resolve a form against its actual document. Keep only same-origin paths."""
    try:
        site = urlsplit(start)
        resolved = urljoin(urljoin(document, base), action) if action else document
        target = urlsplit(resolved)
        if target.scheme != site.scheme or target.hostname != site.hostname or target.username is not None:
            return None
        default = 443 if site.scheme == 'https' else 80
        if (target.port or default) != (site.port or default):
            return None
    except ValueError:
        return None
    return target.path or '/'


class FormInventory:
    """Keep distinct forms and count distinct fields independently of repeats."""

    def __init__(self) -> None:
        self.observations = 0
        self._forms: set[tuple[str, str, tuple[str, ...]]] = set()
        self._fields: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self._remaining = MAX_INVENTORY_CHARS
        self.truncated = False

    def observe(self, method: str, path: str, inputs: list[str]) -> None:
        if method not in ('GET', 'POST'):
            return
        self.observations += 1
        names = tuple(sorted({name for name in inputs if name and name.strip()}))
        self._fields[method].update((path, name) for name in names)
        key = method, path, names
        if key in self._forms:
            return
        size = len(path) + sum(len(name) for name in names)
        if len(self._forms) >= MAX_INVENTORY_FORMS or size > self._remaining:
            self.truncated = True
            return
        self._forms.add(key)
        self._remaining -= size

    def summary(self, get_parameters: int) -> dict:
        fields = {method: len(entries) for method, entries in sorted(self._fields.items())}
        return {
            'forms_found': self.observations,
            'form_fields_by_method': fields,
            'input_points': get_parameters + fields.get('POST', 0),
            'form_inventory': [
                {'method': method, 'path': redact_text(path), 'inputs': [redact_text(name) for name in names]}
                for method, path, names in sorted(self._forms)
            ],
            **({'form_inventory_truncated': True} if self.truncated else {}),
        }
