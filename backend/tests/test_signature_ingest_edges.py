"""
The ingestion path turns a YAML signature into the structure the matcher
runs. These cover the slips where a signature used to parse to something
empty yet still validate, or carried a scalar where a list was meant.
"""

from app.core.signatures.parser import SignatureParser
from app.core.signatures.validator import SignatureValidator
from app.services.signature_service import columns_from_definition


def parse(text: str) -> dict:
    return SignatureParser.parse_yaml(text)


def validate(definition: dict):
    return SignatureValidator.validate(definition)


def test_a_single_matcher_written_as_a_mapping_is_recovered() -> None:
    definition = parse(
        'id: a\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n'
        '  matchers:\n    type: word\n    words: ["admin"]\n'
    )
    matchers = definition['requests'][0]['matchers']
    assert len(matchers) == 1
    assert matchers[0]['type'] == 'word'
    assert matchers[0]['words'] == ['admin']
    assert validate(definition)[0] is True


def test_a_single_request_written_as_a_mapping_is_recovered() -> None:
    definition = parse(
        'id: b\nname: n\nrequests:\n  path: ["{{BaseURL}}"]\n'
        '  matchers:\n  - type: word\n    words: ["x"]\n'
    )
    assert len(definition['requests']) == 1
    assert len(definition['requests'][0]['matchers']) == 1
    assert validate(definition)[0] is True


def test_a_size_or_binary_matcher_without_its_field_is_rejected() -> None:
    size = parse('id: t\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n  matchers:\n  - type: size\n')
    valid, errors = validate(size)
    assert valid is False and any('Size' in error for error in errors)
    binary = parse('id: t\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n  matchers:\n  - type: binary\n')
    valid, errors = validate(binary)
    assert valid is False and any('Binary' in error for error in errors)


def test_a_kval_extractor_without_its_field_is_rejected() -> None:
    definition = parse(
        'id: t\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n'
        '  matchers:\n  - type: word\n    words: ["x"]\n'
        '  extractors:\n  - type: kval\n'
    )
    valid, errors = validate(definition)
    assert valid is False and any('kval' in error for error in errors)


def test_a_signature_with_nothing_to_run_is_rejected() -> None:
    assert validate({'id': 't', 'name': 'n'})[0] is False


def test_a_scalar_status_or_words_is_coerced_to_a_typed_list() -> None:
    status = parse('id: t\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n  matchers:\n  - type: status\n    status: "200"\n')
    assert status['requests'][0]['matchers'][0]['status'] == [200]
    words = parse('id: t\nname: n\nrequests:\n- path: ["{{BaseURL}}"]\n  matchers:\n  - type: word\n    words: 12345\n')
    assert words['requests'][0]['matchers'][0]['words'] == ['12345']


def test_a_normal_list_form_signature_still_validates() -> None:
    definition = parse(
        'id: ok\nname: n\nseverity: high\nrequests:\n- path: ["{{BaseURL}}/x"]\n'
        '  matchers:\n  - type: word\n    words: ["a", "b"]\n    condition: and\n'
    )
    assert validate(definition)[0] is True
    assert definition['requests'][0]['matchers'][0]['words'] == ['a', 'b']


def test_a_null_character_in_a_description_is_written_out() -> None:
    """
    PostgreSQL stores no null character in text, and one in a shipped
    signature kept Phantom from starting there.
    """

    columns = columns_from_definition({'id': 'nul', 'name': 'a\0b', 'description': "matches '\0' by default"}, 'custom')

    assert columns['name'] == 'a\\0b'
    assert columns['description'] == "matches '\\0' by default"
