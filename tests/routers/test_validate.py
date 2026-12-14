import json
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from app.config import (
    Config,
    ConfigApp,
    ConfigKongProxy,
    ConfigOin,
    ConfigStats,
    ConfigTelemetry,
    ConfigUvicorn,
    reset_config,
    set_config,
)
from app.container import get_jwt_service
from app.routers.validator import router
from app.services.jwt import JwtException

CLIENT_ORGANIZATION_ID = "00000001123456700000"
ORGANIZATION_ID = "00000001123456780000"
OTHER_ORGANIZATION_ID = "00000002987654321000"


@pytest.fixture(autouse=True)
def test_config():
    cfg = Config(
        app=ConfigApp(),
        oin=ConfigOin(
            issuer="test-issuer",
            audience=["test-audience"],
            jwks_url="http://localhost/jwks",
        ),
        telemetry=ConfigTelemetry(endpoint=None, service_name=None, tracer_name=None),
        stats=ConfigStats(host=None, port=None, module_name=None),
        uvicorn=ConfigUvicorn(ssl_base_dir=None, ssl_cert_file=None, ssl_key_file=None),
        kong_proxy=ConfigKongProxy(url="http://kong.example.com"),
    )
    set_config(cfg)
    yield cfg
    reset_config()


@pytest.fixture
def jwt_service():
    mock = MagicMock()
    token = MagicMock()
    token.claims = json.dumps(
        {
            "oin": ORGANIZATION_ID,
            "sub": "00000123",
            "aud": "test-audience",
            "scope": "test-scope",
            "cnf": {"x5t#S256": "validthumbprint"},
        }
    )
    mock.verify.return_value = token
    return mock


ENTITY_ID = UUID("12345678-1234-5678-1234-567812345678")


def make_entity(**kwargs: object) -> MagicMock:
    entity = MagicMock()
    entity.id = kwargs.get("id", ENTITY_ID)
    entity.oin = kwargs.get("oin", ORGANIZATION_ID)
    entity.ura_number = kwargs.get("ura_number", "00000123")
    entity.source_id = kwargs.get("source_id", None)
    entity.common_name = kwargs.get("common_name", "Test Provider")
    entity.is_source = kwargs.get("is_source", True)
    entity.is_viewer = kwargs.get("is_viewer", False)
    entity.status = kwargs.get("status", "active")
    entity.deleted_at = kwargs.get("deleted_at", None)
    return entity


@pytest.fixture
def client(jwt_service):
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_jwt_service] = lambda: jwt_service
    return TestClient(app)


def headers(token: str = "valid.jwt.token") -> dict[str, str]:
    return {
        "x-gf-act-sub": CLIENT_ORGANIZATION_ID,
        "x-gf-act-cn": "common-name",
        "Authorization": "Bearer valid.jwt.token",
    }


class TestMissingOrInvalidAuthorization:
    def test_no_authorization_header_returns_401(self, client: TestClient) -> None:
        response = client.get(
            "/validate",
            headers={
                "x-gf-act-sub": CLIENT_ORGANIZATION_ID,
                "x-gf-act-cn": "common-name",
            },
        )
        assert response.status_code == 401
        assert response.text == "Bearer authorization header is required"

    def test_no_headers_at_all_returns_401(self, client: TestClient) -> None:
        response = client.get("/validate")
        assert response.status_code == 401
        assert response.text == "Unauthorized request"

    @pytest.mark.parametrize("missing", ["x-gf-act-sub", "x-gf-act-cn"])
    def test_missing_gateway_header_returns_401(self, client: TestClient, missing: str) -> None:
        request_headers = headers()
        del request_headers[missing]
        response = client.get("/validate", headers=request_headers)
        assert response.status_code == 401
        assert response.text == "Unauthorized request"

    @pytest.mark.parametrize(
        "name,value",
        [
            ("x-gf-act-sub", ""),
            ("x-gf-act-cn", ""),
            ("x-gf-act-cn", "ok-domain,,other-domain"),
            ("x-gf-act-cn", "ok-domain,"),
        ],
    )
    def test_invalid_gateway_header_returns_401(self, client: TestClient, name: str, value: str) -> None:
        response = client.get("/validate", headers={**headers(), name: value})
        assert response.status_code == 401
        assert response.text == "Unauthorized request"

    def test_non_bearer_authorization_returns_401(self, client: TestClient) -> None:
        response = client.get(
            "/validate",
            headers={
                "x-gf-act-sub": CLIENT_ORGANIZATION_ID,
                "x-gf-act-cn": "common-name",
                "Authorization": "Basic auth",
            },
        )
        assert response.status_code == 401


class TestJWTValidation:
    def test_invalid_jwt_returns_400(self, client: TestClient, jwt_service: MagicMock) -> None:
        jwt_service.verify.side_effect = JwtException("bad token")
        response = client.get("/validate", headers=headers("bad.token"))
        assert response.status_code == 400

    def test_jwt_verified_with_configured_issuer_and_audience(self, client: TestClient, jwt_service: MagicMock) -> None:
        client.get("/validate", headers=headers())
        jwt_service.verify.assert_called_once_with("valid.jwt.token", "test-issuer", ["test-audience"])


class TestORGANIZATION_IDMatching:
    def test_jwt_oin_mismatch_with_cert_oin_returns_400(self, client: TestClient, jwt_service: MagicMock) -> None:
        token = MagicMock()
        token.claims = json.dumps(
            {
                "sub": ORGANIZATION_ID,
                "aud": "test-audience",
                "cnf": {"x5t#S256": "t"},
                "act": {"sub": OTHER_ORGANIZATION_ID},
            }
        )
        jwt_service.verify.return_value = token

        response = client.get("/validate", headers=headers())
        assert response.status_code == 400
        assert "does not match JWT organization identifier" in response.text

    def test_jwt_oin_null_returns_400(self, client: TestClient, jwt_service: MagicMock) -> None:
        token = MagicMock()
        token.claims = json.dumps({"oin": None})
        jwt_service.verify.return_value = token

        response = client.get("/validate", headers=headers())
        assert response.status_code == 400


class TestIdentityHeaders:
    def test_omits_headers_for_claims_the_token_lacks(self, client: TestClient, jwt_service: MagicMock) -> None:
        token = MagicMock()
        token.claims = json.dumps({"sub": ORGANIZATION_ID, "act": {"sub": CLIENT_ORGANIZATION_ID, "cn": "common-name"}})
        jwt_service.verify.return_value = token

        response = client.get("/validate", headers=headers())

        assert response.status_code == 200
        assert None not in response.json().values()


def _validate(
    client: TestClient,
    jwt_service: MagicMock,
    certificate_organization_identifier: str,
    act_sub: str,
    sub: str = ORGANIZATION_ID,
) -> Response:
    token = MagicMock()
    token.claims = json.dumps({"sub": sub, "act": {"sub": act_sub, "cn": "common-name"}})
    jwt_service.verify.return_value = token
    response: Response = client.get(
        "/validate",
        headers={
            "x-gf-act-sub": certificate_organization_identifier,
            "x-gf-act-cn": "common-name",
            "Authorization": "Bearer valid.jwt.token",
        },
    )
    return response


class TestExternalIds:
    @pytest.mark.parametrize(
        "certificate_organization_identifier, act_sub",
        [
            (CLIENT_ORGANIZATION_ID, CLIENT_ORGANIZATION_ID),
            (f"oin:{CLIENT_ORGANIZATION_ID}", CLIENT_ORGANIZATION_ID),
            (CLIENT_ORGANIZATION_ID, f"oin:{CLIENT_ORGANIZATION_ID}"),
            (f"oin:{CLIENT_ORGANIZATION_ID}", f"oin:{CLIENT_ORGANIZATION_ID}"),
        ],
        ids=["both-bare", "prefixed-header", "prefixed-claim", "both-prefixed"],
    )
    def test_bare_values_fall_back_to_oin(
        self, client: TestClient, jwt_service: MagicMock, certificate_organization_identifier: str, act_sub: str
    ) -> None:
        response = _validate(client, jwt_service, certificate_organization_identifier, act_sub)

        assert response.status_code == 200
        assert response.json()["x-gf-act-sub"] == f"oin:{CLIENT_ORGANIZATION_ID}"
        assert response.json()["x-gf-cert-type"] == "OIN"

    @pytest.mark.parametrize(
        "external_id, cert_type",
        [("kvk:12345678", "KVK"), ("ura:12345678", "URA"), (f"oin:{CLIENT_ORGANIZATION_ID}", "OIN")],
    )
    def test_cert_type_follows_the_external_id_type(
        self, client: TestClient, jwt_service: MagicMock, external_id: str, cert_type: str
    ) -> None:
        response = _validate(client, jwt_service, external_id, external_id)

        assert response.status_code == 200
        assert response.json()["x-gf-act-sub"] == external_id
        assert response.json()["x-gf-cert-type"] == cert_type

    def test_ura_is_compared_after_zero_padding(self, client: TestClient, jwt_service: MagicMock) -> None:
        response = _validate(client, jwt_service, "ura:123", "ura:00000123")

        assert response.status_code == 200
        assert response.json()["x-gf-act-sub"] == "ura:00000123"

    @pytest.mark.parametrize(
        "certificate_organization_identifier, act_sub",
        [
            ("kvk:12345678", "ura:12345678"),
            ("kvk:12345678", "12345678"),  # a bare value is an OIN, and not a valid one
            (f"oin:{CLIENT_ORGANIZATION_ID}", f"kvk:{CLIENT_ORGANIZATION_ID[:8]}"),
            (f"oin:{CLIENT_ORGANIZATION_ID}", "abc:12345678"),
            (f"oin:{CLIENT_ORGANIZATION_ID}", "oin:invalid"),
        ],
    )
    def test_different_or_invalid_claim_returns_400(
        self, client: TestClient, jwt_service: MagicMock, certificate_organization_identifier: str, act_sub: str
    ) -> None:
        response = _validate(client, jwt_service, certificate_organization_identifier, act_sub)

        assert response.status_code == 400
        assert "does not match JWT organization identifier" in response.text

    @pytest.mark.parametrize("certificate_organization_identifier", ["kvk:1234", "abc:12345678", "12345678"])
    def test_invalid_certificate_identifier_header_returns_401(
        self, client: TestClient, jwt_service: MagicMock, certificate_organization_identifier: str
    ) -> None:
        response = _validate(client, jwt_service, certificate_organization_identifier, CLIENT_ORGANIZATION_ID)

        assert response.status_code == 401
        assert response.text == "Unauthorized request"

    @pytest.mark.parametrize("sub", ["00000123", ORGANIZATION_ID, "ura:00000123", "kvk:12345678"])
    def test_sub_is_passed_on_as_issued(self, client: TestClient, jwt_service: MagicMock, sub: str) -> None:
        response = _validate(client, jwt_service, CLIENT_ORGANIZATION_ID, CLIENT_ORGANIZATION_ID, sub=sub)

        assert response.status_code == 200
        assert response.json()["x-gf-sub"] == sub

    @pytest.mark.parametrize("sub", ["ura:123456789", "abc:12345678", "oin:"])
    def test_sub_with_an_invalid_type_or_value_returns_400(
        self, client: TestClient, jwt_service: MagicMock, sub: str
    ) -> None:
        response = _validate(client, jwt_service, CLIENT_ORGANIZATION_ID, CLIENT_ORGANIZATION_ID, sub=sub)

        assert response.status_code == 400
        assert "Invalid `sub` organization identifier" in response.text
