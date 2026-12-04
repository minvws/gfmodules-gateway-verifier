import re
from enum import StrEnum
from typing import Any, Self

from pydantic import GetCoreSchemaHandler
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import core_schema

# prefix (8 digits) + main number (8 or 9 alphanumeric) + suffix (4 or 3 zeros), see
# https://gitdocumentatie.logius.nl/publicatie/dk/oin/3.0.0/#samenstelling-oin
_OIN_PATTERN = re.compile(r"^\d{8}(?:[A-Za-z0-9]{8}0{4}|[A-Za-z0-9]{9}0{3})$")
_URA_PATTERN = re.compile(r"^\d{1,8}$")
_KVK_PATTERN = re.compile(r"^\d{8}$")


class IdentifierType(StrEnum):
    OIN = "oin"
    URA = "ura"
    KVK = "kvk"


def _normalize(identifier_type: IdentifierType, identifier: str) -> str:
    match identifier_type:
        case IdentifierType.OIN:
            if not _OIN_PATTERN.match(identifier):
                raise ValueError(
                    f"Invalid OIN {identifier!r}. Expected 20 characters: 8 digit prefix, "
                    "8/9 alphanumeric main number and 4/3 trailing zeros."
                )
            return identifier
        case IdentifierType.URA:
            if not _URA_PATTERN.match(identifier):
                raise ValueError(f"Invalid URA number {identifier!r}. Expected 8 digits or less.")
            return identifier.zfill(8)
        case IdentifierType.KVK:
            if not _KVK_PATTERN.match(identifier):
                raise ValueError(f"Invalid KVK number {identifier!r}. Expected 8 digits.")
            return identifier


class ExternalId:
    """
    Organization identifier that carries its type as a prefix: `<type>:<identifier>`, for example
    `oin:00000099000000001000`, `ura:12345678` or `kvk:12345678`. A URA number shorter than 8 digits is left-padded
    with zeros.
    """

    type: IdentifierType
    identifier: str

    def __init__(self, value: Any) -> None:
        if isinstance(value, ExternalId):
            value = value.value

        if not isinstance(value, str):
            raise TypeError(f"External id must be a string, got {type(value).__name__}")

        prefix, separator, identifier = value.partition(":")
        if not separator:
            raise ValueError(f"Invalid external id {value!r}. Expected <type>:<identifier>")

        try:
            self.type = IdentifierType(prefix)
        except ValueError:
            allowed = ", ".join(IdentifierType)
            raise ValueError(f"Unknown external id type {prefix!r}. Expected one of: {allowed}") from None

        self.identifier = _normalize(self.type, identifier)

    @classmethod
    def with_oin_fallback(cls, value: Any) -> Self:
        """
        Parses the value, treating a value without a type prefix as an OIN. Kong and the OAuth Service send bare
        OINs until they pass external ids (gfmodules-coordination-private#1199 and #1201).
        """
        if isinstance(value, str) and ":" not in value:
            value = f"{IdentifierType.OIN}:{value}"
        return cls(value)

    @property
    def value(self) -> str:
        return f"{self.type}:{self.identifier}"

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"ExternalId({self.value})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ExternalId):
            return self.value == other.value
        return False

    def __hash__(self) -> int:
        return hash(self.value)

    @classmethod
    def __get_pydantic_core_schema__(cls, _source_type: Any, _handler: GetCoreSchemaHandler) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls._pydantic_validate,
            serialization=core_schema.to_string_ser_schema(),
        )

    @classmethod
    def _pydantic_validate(cls, value: Any) -> Self:
        if isinstance(value, cls):
            return value
        try:
            return cls(value)
        except (ValueError, TypeError) as exc:
            raise ValueError(str(exc)) from exc

    @classmethod
    def __get_pydantic_json_schema__(cls, _schema: core_schema.CoreSchema, _handler: Any) -> JsonSchemaValue:
        return {
            "type": "string",
            "pattern": r"^(oin|ura|kvk):.+$",
            "examples": ["oin:00000099000000001000", "ura:12345678", "kvk:12345678"],
            "description": "Organization identifier prefixed with its type: oin:, ura: or kvk:.",
        }
