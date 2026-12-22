import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from argon2 import PasswordHasher
from uuid6 import uuid7

from schemas import (
    CredenciaisInvalidasError,
    LoginRequest,
    PayloadInvalidoError,
    UsuarioAuth,
)
from security import PasswordVerifier, TokenService
from service import LoginService


class FakeAuthRepository:
    """Repositório em memória para testar LoginService sem banco (DIP)."""

    def __init__(self, usuario: UsuarioAuth | None) -> None:
        self._usuario = usuario
        self.sessoes_salvas: list[dict] = []

    def buscar_usuario_por_email(self, email: str) -> UsuarioAuth | None:
        if self._usuario and self._usuario.email == email:
            return self._usuario
        return None

    def salvar_refresh_session(
        self,
        sessao_id: str,
        usuario_id: str,
        token_hash: str,
        expira_em: datetime,
        created_at: datetime,
    ) -> None:
        self.sessoes_salvas.append(
            {
                "id": sessao_id,
                "usuario_id": usuario_id,
                "token_hash": token_hash,
                "expira_em": expira_em,
                "created_at": created_at,
            }
        )


def test_login_service_deve_autenticar_e_registrar_sessao_em_memoria():
    secret = "segredo-jwt-service-teste"
    senha_hash = PasswordHasher().hash("SenhaSegura123!")
    usuario = UsuarioAuth(
        id=str(uuid7()),
        email="mecanico@oficina.com",
        senha_hash=senha_hash,
        role="MECANICO",
        ativo=True,
    )
    repo = FakeAuthRepository(usuario)
    service = LoginService(
        repository=repo,
        password_verifier=PasswordVerifier(),
        token_service=TokenService(
            algorithm="HS256",
            issuer="oficina-api",
            audience="oficina-web",
            access_token_minutes=15,
        ),
        jwt_secret=secret,
        access_token_minutes=15,
    )

    resp = service.executar(
        LoginRequest(email="mecanico@oficina.com", senha="SenhaSegura123!")
    )

    assert resp.token_type == "bearer"
    assert resp.expires_in_seconds == 900

    claims = jwt.decode(
        resp.access_token,
        secret,
        algorithms=["HS256"],
        audience="oficina-web",
        issuer="oficina-api",
    )
    assert claims["sub"] == usuario.id
    assert claims["role"] == "MECANICO"
    assert uuid.UUID(claims["jti"]).version == 7

    assert len(repo.sessoes_salvas) == 1
    sessao = repo.sessoes_salvas[0]
    assert uuid.UUID(sessao["id"]).version == 7
    assert sessao["usuario_id"] == usuario.id
    assert sessao["token_hash"] == hashlib.sha256(resp.refresh_token.encode()).hexdigest()
    assert sessao["expira_em"] - sessao["created_at"] == timedelta(days=1)


def test_login_service_deve_rejeitar_usuario_inativo_sem_gravar_sessao():
    senha_hash = PasswordHasher().hash("SenhaSegura123!")
    usuario = UsuarioAuth(
        id=str(uuid7()),
        email="inativo@oficina.com",
        senha_hash=senha_hash,
        role="MECANICO",
        ativo=False,
    )
    repo = FakeAuthRepository(usuario)
    service = LoginService(
        repository=repo,
        password_verifier=PasswordVerifier(),
        token_service=TokenService("HS256", "oficina-api", "oficina-web", 15),
        jwt_secret="segredo",
        access_token_minutes=15,
    )

    with pytest.raises(CredenciaisInvalidasError):
        service.executar(
            LoginRequest(email="inativo@oficina.com", senha="SenhaSegura123!")
        )

    assert repo.sessoes_salvas == []


def test_login_request_deve_rejeitar_json_nao_objeto():
    with pytest.raises(PayloadInvalidoError):
        LoginRequest.from_event({"body": "[1, 2, 3]"})
