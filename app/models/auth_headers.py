from typing import Annotated, Any, Self

from fastapi import Request
from pydantic import BaseModel, Field, ValidationError, field_validator

from app.models.external_id import ExternalId


class GatewayHeadersError(ValueError):
    """The gateway-injected identity headers are missing or invalid. Carries only header names, never values."""

    def __init__(self, invalid_headers: list[str]) -> None:
        super().__init__(f"missing or invalid gateway headers: {', '.join(invalid_headers)}")
        self.invalid_headers = invalid_headers


class AuthHeaders(BaseModel):
    """Identity headers the api-gateway derives from the client's mTLS certificate, plus the client's bearer."""

    certificate_organization_identifier: Annotated[ExternalId, Field(alias="x-gf-act-sub")]
    client_domains: Annotated[list[Annotated[str, Field(min_length=1)]], Field(alias="x-gf-act-cn", min_length=1)]
    # Supplied by the client, not the gateway, so a missing value is a client error and validated by the caller.
    bearer: Annotated[str | None, Field(alias="Authorization")] = None

    @field_validator("certificate_organization_identifier", mode="before")
    @classmethod
    def _default_to_oin(cls, value: Any) -> Any:
        if isinstance(value, str) and ":" not in value:
            return f"oin:{value}"
        return value

    @field_validator("client_domains", mode="before")
    @classmethod
    def _split_domains(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [domain.strip() for domain in value.split(",")]
        return value

    @classmethod
    def from_request(cls, req: Request) -> Self:
        aliases = [field.alias or name for name, field in cls.model_fields.items()]
        try:
            return cls.model_validate({alias: req.headers.get(alias) for alias in aliases})
        except ValidationError as e:
            # Validating by alias makes pydantic report the header name itself as the first loc element.
            invalid = dict.fromkeys(str(err["loc"][0]) for err in e.errors(include_input=False))
            raise GatewayHeadersError(list(invalid)) from None
