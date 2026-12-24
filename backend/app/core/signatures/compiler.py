"""
Signature compiler.

Single entry point that turns YAML text into a validated signature using the
engine's own parser and validator. Every consumer (API, scan runner,
template sync) goes through here, so there is exactly one definition of what
a valid signature is.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.core.signatures.fields import unsupported_fields
from app.core.signatures.parser import SignatureParser
from app.core.signatures.validator import SignatureValidator


@dataclass(frozen=True)
class CompiledSignature:
    """
    Outcome of compiling a template.

    Attributes:
        definition: Normalized signature dictionary, or None if parsing failed.
        errors: Parse or validation errors; empty when valid.
    """

    definition: Optional[Dict[str, Any]]
    errors:     List[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        """
        Whether the template parsed and validated cleanly.

        Returns:
            True when there are no errors.
        """

        return self.definition is not None and not self.errors


def compile_signature(template: str) -> CompiledSignature:
    """
    Parse and validate a YAML signature template.

    Args:
        template: YAML source.

    Returns:
        CompiledSignature with the normalized definition and any errors.
    """

    try:
        written = SignatureParser.load(template)
        definition = SignatureParser.normalize(written)

    except ValueError as error:
        return CompiledSignature(definition=None, errors=[str(error)])

    except (TypeError, AttributeError, KeyError) as error:
        return CompiledSignature(definition=None, errors=[f'Malformed template structure: {error}'])

    is_valid, errors = SignatureValidator.validate(definition)
    unsupported = unsupported_fields(written)

    if is_valid and not unsupported:
        return CompiledSignature(definition=definition)

    return CompiledSignature(definition=definition, errors=[*errors, *unsupported])
