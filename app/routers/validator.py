import json
import logging
from typing import Annotated, Any

import gfmodules.logging as gflog
from fastapi import APIRouter, Depends, Request, Response
from starlette.responses import JSONResponse, PlainTextResponse

from app.config import Config, get_config
from app.container import get_jwt_service
from app.logging.events import Log
from app.models.auth_headers import AuthHeaders, GatewayHeadersError
from app.models.external_id import ExternalId
from app.services.jwt import JwtException, JWTService

logger = logging.getLogger(__name__)
router = APIRouter()


def _aud_str(aud: object) -> str:
    """Normalise the JWT aud claim to a string — it can legally be a string or a list."""
    if isinstance(aud, list):
        return ", ".join(str(a) for a in aud)
    return str(aud) if aud is not None else ""


def _client_fields(auth_headers: AuthHeaders, claims: dict[str, Any]) -> dict[str, Any]:
    return {
        "certificate_organization_identifier": str(auth_headers.certificate_organization_identifier),
        "client_id": claims.get("client_id"),
        "token_id": claims.get("jti"),
    }


def run_validate(
    request: Request,
    jwt_service: JWTService,
) -> Response:
    logger.debug("Received request for /validate endpoint")
    config = get_config()

    try:
        auth_headers = AuthHeaders.from_request(request)
    except GatewayHeadersError as e:
        # The gateway must inject these from the client certificate; reaching this means it was bypassed or is
        # misconfigured. Log only the header names, never their (caller-controlled) values.
        gflog.emit(
            logger,
            Log.GATEWAY_HEADERS_INVALID,
            "gateway identity headers are missing or invalid",
            fields={"invalid_headers": e.invalid_headers, "token_present": "authorization" in request.headers},
        )
        return PlainTextResponse("Unauthorized request", status_code=401)

    if auth_headers.bearer is None:
        gflog.emit(
            logger,
            Log.MISSING_AUTHORIZATION_HEADER,
            "request to protected endpoint without Authorization header",
            fields={
                "token_present": False,
                "certificate_organization_identifier": str(auth_headers.certificate_organization_identifier),
            },
        )
        return PlainTextResponse("Bearer authorization header is required", status_code=401)
    if not auth_headers.bearer.startswith("Bearer "):
        gflog.emit(
            logger,
            Log.MALFORMED_AUTHORIZATION_HEADER,
            "malformed Authorization header",
            fields={"error_reason": "malformed_authorization_header", "token_present": True},
        )
        return PlainTextResponse("Bearer authorization header is required", status_code=401)

    token = auth_headers.bearer[len("Bearer ") :]
    return _validate_token(
        auth_headers=auth_headers,
        token=token,
        jwt_service=jwt_service,
        config=config,
    )


def _parse_external_id(value: Any, with_oin_fallback: bool) -> ExternalId | None:
    try:
        return ExternalId.with_oin_fallback(value) if with_oin_fallback else ExternalId(value)
    except (TypeError, ValueError):
        return None


def _validate_token(
    auth_headers: AuthHeaders,
    token: str,
    jwt_service: JWTService,
    config: Config,
) -> Response:
    try:
        verified_token = jwt_service.verify(token, config.oin.issuer, config.oin.audience)
    except JwtException as e:
        gflog.emit(
            logger,
            Log.JWT_VERIFICATION_FAILED,
            "failed to verify JWT",
            fields={"error_reason": str(e), "token_present": True},
        )
        return PlainTextResponse("Token verification failed", status_code=400)

    claims = json.loads(verified_token.claims)

    act = claims.get("act")
    if not isinstance(act, dict):
        gflog.emit(
            logger,
            Log.MISSING_ACT_CLAIM,
            "Missing or invalid act in claims",
            fields=_client_fields(auth_headers, claims),
        )
        return PlainTextResponse("Missing or invalid `act` in claims", status_code=400)

    act_sub = act.get("sub")
    if not act_sub:
        gflog.emit(
            logger,
            Log.MISSING_ORGANIZATION_CLAIM,
            "missing organization claim in token",
            fields=_client_fields(auth_headers, claims),
        )
        return PlainTextResponse("Missing organization identifier claim in token", status_code=400)

    # A bare act.sub is an OIN, like the certificate organization identifier
    act_external_id = _parse_external_id(act_sub, with_oin_fallback=True)
    if act_external_id != auth_headers.certificate_organization_identifier:
        gflog.emit(
            logger,
            Log.ORGANIZATION_AUTHORIZATION_MISMATCH,
            "certificate organization does not match JWT organization",
            fields={**_client_fields(auth_headers, claims), "token_organization_identifier": str(act_sub)},
        )
        return PlainTextResponse(
            "Certificate organization identifier does not match JWT organization identifier", status_code=400
        )
    assert act_external_id is not None

    # The represented organization is passed on as issued: a bare sub is a URA number for the NVI and an OIN for
    # the PRS. Only a sub that carries a type is validated.
    sub = claims.get("sub")
    if isinstance(sub, str) and ":" in sub and _parse_external_id(sub, with_oin_fallback=False) is None:
        gflog.emit(
            logger,
            Log.MISSING_ORGANIZATION_CLAIM,
            "invalid represented organization claim in token",
            fields=_client_fields(auth_headers, claims),
        )
        return PlainTextResponse("Invalid `sub` organization identifier in token", status_code=400)

    act_cn = act.get("cn")
    if act_cn not in auth_headers.client_domains:
        gflog.emit(
            logger,
            Log.COMMON_NAME_AUTHORIZATION_MISMATCH,
            "JWT act.cn does not match certificate CommonName or SAN",
            fields={
                **_client_fields(auth_headers, claims),
                "token_common_name": act_cn,
                "client_domains": auth_headers.client_domains,
            },
        )

        return PlainTextResponse("JWT `act.cn` does not match certificate CommonName", status_code=400)

    headers: dict[str, str | None] = {
        "x-gf-cert-type": act_external_id.type.upper(),
        "x-gf-audience": _aud_str(claims.get("aud")),
        "x-gf-scope": claims.get("scope", ""),
        "x-gf-sub": sub,  # this is the parent org (RFC. 8693)
        "x-gf-act-sub": act_external_id.value,
        "x-gf-act-cn": act_cn,
        "x-gf-organization-name": claims.get("organization_name"),
        "x-gf-client-id": claims.get("client_id"),  # Identifier of client that requested the token (RFC. 8693)
    }

    if claims.get("source_id"):
        headers["x-gf-source-id"] = str(claims["source_id"])
    gflog.emit(
        logger,
        Log.AUTHENTICATION_SUCCESS,
        "successfully validated JWT + Client",
        fields={**_client_fields(auth_headers, claims), "represented_organization_identifier": claims.get("sub")},
    )

    return JSONResponse({key: value for key, value in headers.items() if value is not None}, status_code=200)


@router.get(
    "/validate",
    responses={
        200: {
            "description": "JWT and client identity validated successfully",
            "content": {
                "application/json": {
                    "example": {
                        "x-gf-cert-type": "OIN",
                        "x-gf-audience": "nvi",
                        "x-gf-scope": "nvi:localize",
                        "x-gf-sub": "00000001123456780000",
                        "x-gf-act-sub": "oin:00000001123456700000",
                        "x-gf-act-cn": "example-common-name",
                        "x-gf-organization-name": "Example Healthcare Organization",
                        "x-gf-client-id": "example-client-id",
                        "x-gf-source-id": "example-source-id",
                    }
                }
            },
        },
        400: {
            "description": "JWT verification failed or required claims are missing or do not match the client identity",
            "content": {
                "text/plain": {
                    "examples": {
                        "token_verification_failed": {
                            "summary": "JWT verification failed",
                            "value": "Token verification failed",
                        },
                        "missing_act": {
                            "summary": "Missing or invalid act claim",
                            "value": "Missing or invalid `act` in claims",
                        },
                        "missing_organization": {
                            "summary": "Missing acting organization identifier",
                            "value": "Missing organization identifier claim in token",
                        },
                        "organization_mismatch": {
                            "summary": "Acting organization mismatch",
                            "value": "Certificate organization identifier does not match JWT organization identifier",
                        },
                        "invalid_sub": {
                            "summary": "Represented organization identifier with an invalid type or value",
                            "value": "Invalid `sub` organization identifier in token",
                        },
                        "common_name_mismatch": {
                            "summary": "Acting common name mismatch",
                            "value": "JWT `act.cn` does not match certificate CommonName",
                        },
                    }
                }
            },
        },
        401: {
            "description": "Gateway identity headers are missing or invalid, or the Authorization header is missing "
            "or does not use the Bearer scheme",
            "content": {
                "text/plain": {
                    "examples": {
                        "gateway_headers_invalid": {
                            "summary": "Gateway identity headers missing or invalid",
                            "value": "Unauthorized request",
                        },
                        "bearer_required": {
                            "summary": "Missing or non-Bearer Authorization header",
                            "value": "Bearer authorization header is required",
                        },
                    }
                }
            },
        },
    },
)
def validate(
    request: Request,
    jwt_service: Annotated[JWTService, Depends(get_jwt_service)],
) -> Response:
    return run_validate(request, jwt_service)
