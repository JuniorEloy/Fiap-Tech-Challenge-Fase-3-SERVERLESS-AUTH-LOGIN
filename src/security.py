import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from uuid6 import uuid7


class PasswordVerifier:
    """Valida senhas usando Argon2id."""

    def __init__(self, hasher: PasswordHasher | None = None) -> None:
        self._hasher = hasher or PasswordHasher()

    def verificar(self, senha_crua: str, senha_hash: str) -> bool:
        try:
            return self._hasher.verify(senha_hash, senha_crua)
        except (VerifyMismatchError, InvalidHashError):
            return False


class TokenService:
    """Responsável pela emissão de Access Tokens JWT e Refresh Tokens opacos."""

    def __init__(
        self,
        algorithm: str,
        issuer: str,
        audience: str,
        access_token_minutes: int,
    ) -> None:
        self._algorithm = algorithm
        self._issuer = issuer
        self._audience = audience
        self._access_token_minutes = access_token_minutes

    @staticmethod
    def gerar_hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def criar_refresh_token_bruto(self) -> tuple[str, str]:
        token_bruto = secrets.token_urlsafe(64)
        return token_bruto, self.gerar_hash_token(token_bruto)

    def criar_access_token(
        self,
        usuario_id: str,
        role: str,
        jwt_secret: str,
        agora: datetime | None = None,
    ) -> str:
        instante = agora or datetime.now(timezone.utc)
        payload = {
            "sub": str(usuario_id),
            "role": role,
            "type": "access",
            "iss": self._issuer,
            "aud": self._audience,
            "iat": instante,
            "nbf": instante,
            "exp": instante + timedelta(minutes=self._access_token_minutes),
            "jti": str(uuid7()),
        }
        return jwt.encode(payload, jwt_secret, algorithm=self._algorithm)
