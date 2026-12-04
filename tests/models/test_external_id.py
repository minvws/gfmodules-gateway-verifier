from typing import Any

import pytest

from app.models.external_id import ExternalId, IdentifierType


@pytest.mark.parametrize(
    "value, identifier_type, identifier",
    [
        ("oin:00000099000000001000", IdentifierType.OIN, "00000099000000001000"),
        ("oin:00000004AB12345CD000", IdentifierType.OIN, "00000004AB12345CD000"),
        ("ura:12345678", IdentifierType.URA, "12345678"),
        ("ura:123", IdentifierType.URA, "00000123"),
        ("kvk:12345678", IdentifierType.KVK, "12345678"),
    ],
)
def test_should_parse_each_type(value: str, identifier_type: IdentifierType, identifier: str) -> None:
    external_id = ExternalId(value)

    assert external_id.type == identifier_type
    assert external_id.identifier == identifier
    assert str(external_id) == f"{identifier_type}:{identifier}"


@pytest.mark.parametrize(
    "value, message",
    [
        ("00000099000000001000", "Expected <type>:<identifier>"),
        ("abc:12345678", "Unknown external id type 'abc'"),
        ("OIN:00000099000000001000", "Unknown external id type 'OIN'"),
        ("oin:0000009900000000100", "Invalid OIN"),
        ("oin:00000099000000001001", "Invalid OIN"),
        ("ura:", "Invalid URA number"),
        ("ura:123456789", "Invalid URA number"),
        ("kvk:1234567", "Invalid KVK number"),
        ("kvk:1234567a", "Invalid KVK number"),
    ],
)
def test_should_reject_invalid_values(value: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ExternalId(value)


@pytest.mark.parametrize("value", [None, 12345678])
def test_should_reject_non_strings(value: Any) -> None:
    with pytest.raises(TypeError):
        ExternalId(value)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("00000099000000001000", "oin:00000099000000001000"),
        ("oin:00000099000000001000", "oin:00000099000000001000"),
        ("kvk:12345678", "kvk:12345678"),
    ],
)
def test_with_oin_fallback_should_only_prefix_bare_values(value: str, expected: str) -> None:
    assert ExternalId.with_oin_fallback(value).value == expected


def test_with_oin_fallback_should_still_validate() -> None:
    with pytest.raises(ValueError, match="Invalid OIN"):
        ExternalId.with_oin_fallback("12345678")


def test_should_compare_on_normalized_value() -> None:
    assert ExternalId("ura:123") == ExternalId("ura:00000123")
    assert ExternalId("ura:12345678") != ExternalId("kvk:12345678")
    assert ExternalId("ura:12345678") != "ura:12345678"
    assert len({ExternalId("ura:123"), ExternalId("ura:00000123")}) == 1
