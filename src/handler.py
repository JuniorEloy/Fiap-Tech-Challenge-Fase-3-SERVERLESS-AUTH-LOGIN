import json
from typing import Any

from config import AppSettings, ConfigProvider
from repository import DatabaseConnectionManager, PostgresAuthRepository
from schemas import (
    CredenciaisInvalidasError,
    LoginRequest,
    PayloadInvalidoError,
)
from security import PasswordVerifier, TokenService
from service import LoginService

# Estado global reutilizado entre invocações quentes da AWS Lambda
_settings = AppSettings.from_env()
_config_provider = ConfigProvider(_settings)
_conn_manager = DatabaseConnectionManager()
_password_verifier = PasswordVerifier()
_token_service = TokenService(
    algorithm=_settings.algorithm,
    issuer=_settings.jwt_issuer,
    audience=_settings.jwt_audience,
    access_token_minutes=_settings.access_token_minutes,
)


def _resposta(
    status_code: int,
    body: dict[str, Any],
    cookies: list[str] | None = None,
) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }
    if cookies:
        resp["cookies"] = cookies
    return resp


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    try:
        request = LoginRequest.from_event(event)
    except PayloadInvalidoError as exc:
        return _resposta(400, {"detail": str(exc)})

    cfg = _config_provider.get_config()
    conn = _conn_manager.get_connection(cfg)
    repository = PostgresAuthRepository(conn)

    service = LoginService(
        repository=repository,
        password_verifier=_password_verifier,
        token_service=_token_service,
        jwt_secret=cfg.jwt_secret,
        access_token_minutes=_settings.access_token_minutes,
    )

    try:
        resultado = service.executar(request)
    except CredenciaisInvalidasError as exc:
        return _resposta(401, {"detail": str(exc)})

    cookie = (
        f"refresh_token={resultado.refresh_token}; "
        "HttpOnly; Secure; SameSite=Lax; Max-Age=28800; Path=/auth/refresh"
    )

    return _resposta(
        200,
        {
            "access_token": resultado.access_token,
            "token_type": resultado.token_type,
            "expires_in_seconds": resultado.expires_in_seconds,
        },
        cookies=[cookie],
    )
