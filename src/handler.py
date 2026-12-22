import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
import jwt
import psycopg2
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from psycopg2.extras import RealDictCursor
from uuid6 import uuid7

AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
SSM_PREFIX = os.environ.get("SSM_DB_PREFIX", "/mecanicar/database")
SECRET_DB_PASSWORD_NAME = os.environ.get(
    "SECRET_DB_PASSWORD_NAME", "mecanicar/database/password"
)
SSM_JWT_SECRET_KEY = os.environ.get(
    "SSM_JWT_SECRET_KEY", "/mecanicar/jwt/secret_key"
)

ALGORITHM = os.environ.get("ALGORITHM", "HS256")
JWT_ISSUER = os.environ.get("JWT_ISSUER", "oficina-api")
JWT_AUDIENCE = os.environ.get("JWT_AUDIENCE", "oficina-web")
ACCESS_TOKEN_MINUTES = int(os.environ.get("ACCESS_TOKEN_MINUTES", "15"))

# Cache global para reaproveitamento entre invocações quentes
_ssm = boto3.client("ssm", region_name=AWS_REGION)
_secrets = boto3.client("secretsmanager", region_name=AWS_REGION)
_ph = PasswordHasher()
_config_cache: dict[str, str] | None = None
_db_conn = None


def _carregar_config() -> dict[str, str]:
    global _config_cache
    if _config_cache is not None:
        return _config_cache

    params = _ssm.get_parameters(
        Names=[
            f"{SSM_PREFIX}/host",
            f"{SSM_PREFIX}/port",
            f"{SSM_PREFIX}/name",
            f"{SSM_PREFIX}/user",
            SSM_JWT_SECRET_KEY,
        ],
        WithDecryption=True,
    )
    mapa = {p["Name"]: p["Value"] for p in params["Parameters"]}
    db_password = _secrets.get_secret_value(
        SecretId=SECRET_DB_PASSWORD_NAME
    )["SecretString"]

    _config_cache = {
        "host": mapa[f"{SSM_PREFIX}/host"],
        "port": mapa[f"{SSM_PREFIX}/port"],
        "dbname": mapa[f"{SSM_PREFIX}/name"],
        "user": mapa[f"{SSM_PREFIX}/user"],
        "password": db_password,
        "jwt_secret": mapa[SSM_JWT_SECRET_KEY],
    }
    return _config_cache


def _get_conn():
    global _db_conn
    if _db_conn is None or _db_conn.closed != 0:
        cfg = _carregar_config()
        _db_conn = psycopg2.connect(
            host=cfg["host"],
            port=int(cfg["port"]),
            dbname=cfg["dbname"],
            user=cfg["user"],
            password=cfg["password"],
            connect_timeout=5,
        )
    return _db_conn


def _gerar_hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _criar_refresh_token_bruto() -> tuple[str, str]:
    token_bruto = secrets.token_urlsafe(64)
    return token_bruto, _gerar_hash_token(token_bruto)


def _criar_access_token(usuario_id: str, role: str, jwt_secret: str) -> str:
    agora = datetime.now(timezone.utc)
    payload = {
        "sub": str(usuario_id),
        "role": role,
        "type": "access",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": agora,
        "nbf": agora,
        "exp": agora + timedelta(minutes=ACCESS_TOKEN_MINUTES),
        "jti": str(uuid7()),
    }
    return jwt.encode(payload, jwt_secret, algorithm=ALGORITHM)


def _verificar_senha(senha_crua: str, senha_hash: str) -> bool:
    try:
        return _ph.verify(senha_hash, senha_crua)
    except (VerifyMismatchError, InvalidHashError):
        return False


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
        raw_body = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            raw_body = base64.b64decode(raw_body).decode("utf-8")
        body = json.loads(raw_body)
    except (ValueError, TypeError):
        return _resposta(400, {"detail": "Payload JSON inválido."})

    email = (body.get("email") or "").strip().lower()
    senha = body.get("senha") or ""

    if not email or not senha:
        return _resposta(400, {"detail": "E-mail e senha são obrigatórios."})

    cfg = _carregar_config()
    conn = _get_conn()

    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT id, email, senha, role, ativo FROM usuarios WHERE email = %s LIMIT 1",
            (email,),
        )
        usuario = cur.fetchone()

        # Prevenção de User Enumeration (OWASP A07)
        if (
            not usuario
            or not usuario["ativo"]
            or not _verificar_senha(senha, usuario["senha"])
        ):
            return _resposta(
                401, {"detail": "Credenciais inválidas ou conta inativa."}
            )

        access_token = _criar_access_token(
            usuario_id=str(usuario["id"]),
            role=str(usuario["role"]),
            jwt_secret=cfg["jwt_secret"],
        )
        token_bruto, token_hash = _criar_refresh_token_bruto()
        agora = datetime.now(timezone.utc)
        expira_em = agora + timedelta(days=1)

        cur.execute(
            """
            INSERT INTO refresh_token_sessions (id, usuario_id, token_hash, revogado, expira_em, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid7()),
                str(usuario["id"]),
                token_hash,
                False,
                expira_em,
                agora,
            ),
        )
        conn.commit()

    cookie = (
        f"refresh_token={token_bruto}; "
        "HttpOnly; Secure; SameSite=Lax; Max-Age=28800; Path=/auth/refresh"
    )

    return _resposta(
        200,
        {
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in_seconds": ACCESS_TOKEN_MINUTES * 60,
        },
        cookies=[cookie],
    )
