import pytest
from httpx import ASGITransport, AsyncClient

from src.api.server import create_app


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
async def client():
    transport = ASGITransport(app=create_app())
    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as test_client:
        yield test_client


def auth_headers(
    token: str = "valid-token",
    scopes: str = "docs:read",
    role: str = "admin",
):
    return {
        "Authorization": f"Bearer {token}",
        "X-AO-Scopes": scopes,
        "X-AO-Workspace-Role": role,
    }


@pytest.mark.anyio
class TestDocumentationAuth:
    async def test_openapi_schema_denies_anonymous_client(self, client):
        response = await client.get("/api/openapi.json")

        assert response.status_code == 401

    async def test_openapi_schema_denies_trailing_slash_anonymous_client(
        self,
        client,
    ):
        response = await client.get("/api/openapi.json/")

        assert response.status_code == 401

    async def test_swagger_docs_denies_trailing_slash_anonymous_client(
        self,
        client,
    ):
        response = await client.get("/api/docs/")

        assert response.status_code == 401

    async def test_openapi_schema_denies_malformed_credentials(self, client):
        response = await client.get(
            "/api/openapi.json",
            headers={
                "Authorization": "Token valid-token",
                "X-AO-Scopes": "docs:read",
                "X-AO-Workspace-Role": "admin",
            },
        )

        assert response.status_code == 401

    async def test_openapi_schema_denies_stale_credentials(self, client):
        response = await client.get(
            "/api/openapi.json",
            headers=auth_headers(token="stale"),
        )

        assert response.status_code == 401

    async def test_openapi_schema_denies_revoked_credentials(self, client):
        response = await client.get(
            "/api/openapi.json",
            headers=auth_headers(token="revoked"),
        )

        assert response.status_code == 401

    async def test_openapi_schema_denies_insufficient_scope(self, client):
        response = await client.get(
            "/api/openapi.json",
            headers=auth_headers(scopes="agents:read"),
        )

        assert response.status_code == 403

    async def test_openapi_schema_denies_insufficient_workspace_role(
        self,
        client,
    ):
        response = await client.get(
            "/api/openapi.json",
            headers=auth_headers(role="viewer"),
        )

        assert response.status_code == 403

    async def test_openapi_schema_allows_authorized_workspace_role(
        self,
        client,
    ):
        response = await client.get(
            "/api/openapi.json",
            headers=auth_headers(scopes="agents:read docs:read", role="admin"),
        )

        assert response.status_code == 200
        assert response.json()["info"]["title"] == "Agent Orchestrator API"

    async def test_openapi_schema_allows_case_insensitive_bearer_scheme(
        self,
        client,
    ):
        headers = auth_headers()
        headers["Authorization"] = "bearer valid-token"

        response = await client.get("/api/openapi.json", headers=headers)

        assert response.status_code == 200
        assert response.json()["info"]["title"] == "Agent Orchestrator API"

    async def test_swagger_docs_requires_authorization(self, client):
        response = await client.get("/api/docs")

        assert response.status_code == 401

    async def test_swagger_docs_allows_authorized_workspace_role(self, client):
        response = await client.get("/api/docs", headers=auth_headers())

        assert response.status_code == 200
        assert "Swagger UI" in response.text

    async def test_redoc_requires_authorization(self, client):
        response = await client.get("/api/redoc")

        assert response.status_code == 401

    async def test_redoc_allows_authorized_workspace_role(self, client):
        response = await client.get("/api/redoc", headers=auth_headers())

        assert response.status_code == 200
        assert "ReDoc" in response.text

    async def test_default_openapi_path_is_not_public(self, client):
        response = await client.get("/openapi.json")

        assert response.status_code == 401

    async def test_health_remains_public(self, client):
        response = await client.get("/health")

        assert response.status_code == 200
