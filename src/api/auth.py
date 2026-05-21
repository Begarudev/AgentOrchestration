"""Authentication and authorization helpers for API entrypoints."""

from dataclasses import dataclass
from typing import Iterable, Set

from fastapi import HTTPException, Request, status

DOCUMENTATION_SCOPE = "docs:read"
DOCUMENTATION_ROLES = {"owner", "admin"}
REVOKED_TOKENS = {"revoked", "stale", "expired"}


@dataclass(frozen=True)
class Principal:
    token: str
    scopes: Set[str]
    workspace_role: str


def _parse_scopes(raw_scopes: str) -> Set[str]:
    return {
        scope
        for scope in raw_scopes.replace(",", " ").split()
        if scope
    }


def bearer_token(request: Request) -> str:
    authorization = request.headers.get("Authorization", "")
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return ""
    return value.strip()


def authenticate_principal(request: Request) -> Principal:
    token = bearer_token(request)
    if not token or token in REVOKED_TOKENS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
        )

    return Principal(
        token=token,
        scopes=_parse_scopes(request.headers.get("X-AO-Scopes", "")),
        workspace_role=request.headers.get("X-AO-Workspace-Role", "").strip(),
    )


def require_permissions(
    request: Request,
    scopes: Iterable[str],
    workspace_roles: Iterable[str],
) -> Principal:
    principal = authenticate_principal(request)
    if set(scopes) - principal.scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden",
        )
    if principal.workspace_role not in set(workspace_roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden",
        )
    return principal


async def require_documentation_access(request: Request) -> Principal:
    return require_permissions(
        request,
        scopes={DOCUMENTATION_SCOPE},
        workspace_roles=DOCUMENTATION_ROLES,
    )
