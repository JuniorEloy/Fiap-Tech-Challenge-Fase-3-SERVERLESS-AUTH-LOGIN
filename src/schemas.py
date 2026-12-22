import base64
import json
from dataclasses import dataclass
from typing import Any


class PayloadInvalidoError(ValueError):
    """Erro de validação do payload de entrada (HTTP 400)."""


class CredenciaisInvalidasError(Exception):
    """Erro de autenticação ou conta inativa (HTTP 401)."""


@dataclass(frozen=True)
class UsuarioAuth:
    id: str
    email: str
    senha_hash: str
    role: str
    ativo: bool


@dataclass(frozen=True)
class LoginResponse:
    access_token: str
    expires_in_seconds: int
    refresh_token: str
    token_type: str = "bearer"


@dataclass(frozen=True)
class LoginRequest:
    email: str
    senha: str

    @classmethod
    def from_event(cls, event: dict[str, Any]) -> "LoginRequest":
        try:
            raw_body = event.get("body") or "{}"
            if event.get("isBase64Encoded"):
                raw_body = base64.b64decode(raw_body).decode("utf-8")
            body = json.loads(raw_body)
            if not isinstance(body, dict):
                raise PayloadInvalidoError("Payload JSON inválido.")
        except PayloadInvalidoError:
            raise
        except (ValueError, TypeError) as exc:
            raise PayloadInvalidoError("Payload JSON inválido.") from exc

        email = (body.get("email") or "").strip().lower()
        senha = body.get("senha") or ""

        if not email or not senha:
            raise PayloadInvalidoError("E-mail e senha são obrigatórios.")

        return cls(email=email, senha=senha)
