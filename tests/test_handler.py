import base64
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest
from argon2 import PasswordHasher
from uuid6 import uuid7

from src import handler as handler_mod

JWT_SECRET_TESTE = "segredo-super-seguro-para-testes-unitarios-hs256"
SENHA_VALIDA = "SenhaSegura123!"
_ph = PasswordHasher()


@pytest.fixture(autouse=True)
def resetar_estado_global():
    """Garante isolamento total entre testes limpando os caches globais da Lambda."""
    handler_mod._config_cache = None
    handler_mod._db_conn = None
    yield
    handler_mod._config_cache = None
    handler_mod._db_conn = None


@pytest.fixture
def usuario_gerente():
    """Representa um registro válido da tabela `usuarios` com hash Argon2id real."""
    return {
        "id": str(uuid7()),
        "email": "gerente@oficina.com",
        "senha": _ph.hash(SENHA_VALIDA),
        "role": "GERENTE",
        "ativo": True,
    }


@pytest.fixture
def mock_infra(usuario_gerente):
    """Simula SSM Parameter Store, Secrets Manager e conexão PostgreSQL (psycopg2)."""
    ssm_mock = MagicMock()
    ssm_mock.get_parameters.return_value = {
        "Parameters": [
            {"Name": "/mecanicar/database/host", "Value": "localhost"},
            {"Name": "/mecanicar/database/port", "Value": "5432"},
            {"Name": "/mecanicar/database/name", "Value": "mecanicar"},
            {"Name": "/mecanicar/database/user", "Value": "postgres"},
            {"Name": "/mecanicar/jwt/secret_key", "Value": JWT_SECRET_TESTE},
        ]
    }

    secrets_mock = MagicMock()
    secrets_mock.get_secret_value.return_value = {"SecretString": "senha-rds-teste"}

    cursor_mock = MagicMock()
    cursor_mock.fetchone.return_value = usuario_gerente

    conn_mock = MagicMock()
    conn_mock.closed = 0
    conn_mock.cursor.return_value.__enter__.return_value = cursor_mock

    with (
        patch.object(handler_mod, "_ssm", ssm_mock),
        patch.object(handler_mod, "_secrets", secrets_mock),
        patch("src.handler.psycopg2.connect", return_value=conn_mock) as connect_mock,
    ):
        yield {
            "ssm": ssm_mock,
            "secrets": secrets_mock,
            "connect": connect_mock,
            "conn": conn_mock,
            "cursor": cursor_mock,
            "usuario": usuario_gerente,
        }


# =============================================================================
# 🎯 TESTES DE SUCESSO (200 OK)
# =============================================================================


def test_login_com_credenciais_validas_deve_retornar_tokens(mock_infra):
    """
    Cenário: Usuário ativo informa e-mail e senha válidos.
    Resultado esperado:
    1. Status 200 OK com access_token JWT válido (HS256, iss, aud, jti UUIDv7).
    2. Cookie refresh_token com flags HttpOnly, Secure, SameSite=Lax e Path=/auth/refresh.
    3. Persistência da sessão em `refresh_token_sessions` com hash SHA-256 e commit no banco.
    """
    evento = {
        "body": json.dumps(
            {
                "email": "gerente@oficina.com",
                "senha": SENHA_VALIDA,
            }
        )
    }

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 200
    assert resposta["headers"]["Content-Type"] == "application/json"

    body = json.loads(resposta["body"])
    assert "access_token" in body
    assert body["token_type"].lower() == "bearer"
    assert body["expires_in_seconds"] == 900

    # Valida assinatura e claims do JWT emitido
    payload_jwt = jwt.decode(
        body["access_token"],
        JWT_SECRET_TESTE,
        algorithms=["HS256"],
        audience="oficina-web",
        issuer="oficina-api",
    )
    assert payload_jwt["sub"] == mock_infra["usuario"]["id"]
    assert payload_jwt["role"] == "GERENTE"
    assert payload_jwt["type"] == "access"
    assert uuid.UUID(payload_jwt["jti"]).version == 7

    # Valida cookie HttpOnly de Refresh Token
    cookies = resposta.get("cookies", [])
    assert len(cookies) == 1
    cookie = cookies[0]
    assert cookie.startswith("refresh_token=")
    assert "httponly" in cookie.lower()
    assert "secure" in cookie.lower()
    assert "samesite=lax" in cookie.lower()
    assert "max-age=28800" in cookie.lower()
    assert "path=/auth/refresh" in cookie.lower()

    # Extrai o token bruto do cookie e confere se o hash SHA-256 foi salvo no banco
    token_bruto = cookie.split(";")[0].split("=", 1)[1]
    hash_esperado = hashlib.sha256(token_bruto.encode()).hexdigest()

    cursor = mock_infra["cursor"]
    assert cursor.execute.call_count == 2
    sql_insert, params_insert = cursor.execute.call_args_list[1][0]
    assert "INSERT INTO refresh_token_sessions" in sql_insert

    sessao_id, usuario_id, token_hash, revogado, expira_em, created_at = params_insert
    assert uuid.UUID(sessao_id).version == 7
    assert usuario_id == mock_infra["usuario"]["id"]
    assert token_hash == hash_esperado
    assert revogado is False
    assert isinstance(expira_em, datetime)
    assert expira_em - created_at == timedelta(days=1)
    assert created_at.tzinfo == timezone.utc

    mock_infra["conn"].commit.assert_called_once()


def test_login_com_email_com_espacos_e_maiusculas_deve_normalizar(mock_infra):
    """Garante que o e-mail seja normalizado (.strip().lower()) antes da consulta SQL."""
    evento = {
        "body": json.dumps(
            {
                "email": "  GERENTE@Oficina.COM  ",
                "senha": SENHA_VALIDA,
            }
        )
    }

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 200
    _, params_select = mock_infra["cursor"].execute.call_args_list[0][0]
    assert params_select == ("gerente@oficina.com",)


def test_login_com_body_base64_encoded_deve_funcionar(mock_infra):
    """Valida decodificação de payload quando API Gateway envia isBase64Encoded=True."""
    payload_bytes = json.dumps(
        {"email": "gerente@oficina.com", "senha": SENHA_VALIDA}
    ).encode("utf-8")
    evento = {
        "body": base64.b64encode(payload_bytes).decode("utf-8"),
        "isBase64Encoded": True,
    }

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 200
    assert "access_token" in json.loads(resposta["body"])


# =============================================================================
# 🔒 TESTES DE SEGURANÇA E FALHA DE AUTENTICAÇÃO (401 - OWASP A07)
# =============================================================================


@pytest.mark.parametrize(
    "cenario, senha_enviada, sobrescrever_usuario",
    [
        ("senha_incorreta", "SenhaErrada!", None),
        ("usuario_nao_encontrado", SENHA_VALIDA, lambda u: None),
        ("usuario_inativo", SENHA_VALIDA, lambda u: {**u, "ativo": False}),
        (
            "hash_corrompido_no_banco",
            SENHA_VALIDA,
            lambda u: {**u, "senha": "hash_invalido_nao_argon2"},
        ),
    ],
)
def test_login_com_credenciais_invalidas_ou_inativo_deve_retornar_401(
    mock_infra,
    cenario,
    senha_enviada,
    sobrescrever_usuario,
):
    """
    Cenário: Falha de autenticação (senha errada, e-mail inexistente, conta inativa ou hash inválido).
    Resultado esperado: 401 com mensagem genérica (prevenção de User Enumeration) e sem sessão criada.
    """
    if sobrescrever_usuario is not None:
        mock_infra["cursor"].fetchone.return_value = sobrescrever_usuario(
            mock_infra["usuario"]
        )

    evento = {
        "body": json.dumps(
            {
                "email": "gerente@oficina.com",
                "senha": senha_enviada,
            }
        )
    }

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 401, f"Falhou no cenário: {cenario}"
    body = json.loads(resposta["body"])
    assert body["detail"] == "Credenciais inválidas ou conta inativa."
    assert "cookies" not in resposta
    mock_infra["conn"].commit.assert_not_called()


# =============================================================================
# ⚠️ TESTES DE VALIDAÇÃO DE PAYLOAD (400 BAD REQUEST)
# =============================================================================


@pytest.mark.parametrize(
    "evento",
    [
        {"body": "{json_invalido"},
        {"body": "!!!nao_eh_base64!!!", "isBase64Encoded": True},
        {},
        {"body": None},
        {"body": json.dumps({"email": "   ", "senha": SENHA_VALIDA})},
        {"body": json.dumps({"email": "gerente@oficina.com", "senha": ""})},
        {"body": json.dumps({})},
    ],
)
def test_login_com_payload_invalido_ou_incompleto_deve_retornar_400(mock_infra, evento):
    """Payload malformado ou sem e-mail/senha deve falhar rápido com 400 sem tocar no banco."""
    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 400
    assert "detail" in json.loads(resposta["body"])
    mock_infra["connect"].assert_not_called()


# =============================================================================
# ⚡ TESTES DE CACHE QUENTE E RECONEXÃO AO BANCO
# =============================================================================


def test_cache_quente_deve_reaproveitar_config_e_conexao_entre_invocacoes(mock_infra):
    """Em invocações quentes, SSM, Secrets Manager e psycopg2.connect são chamados apenas 1 vez."""
    evento = {
        "body": json.dumps({"email": "gerente@oficina.com", "senha": SENHA_VALIDA})
    }

    res1 = handler_mod.handler(evento, None)
    res2 = handler_mod.handler(evento, None)

    assert res1["statusCode"] == 200
    assert res2["statusCode"] == 200
    assert mock_infra["ssm"].get_parameters.call_count == 1
    assert mock_infra["secrets"].get_secret_value.call_count == 1
    assert mock_infra["connect"].call_count == 1


def test_conexao_fechada_deve_reconectar_automaticamente(mock_infra):
    """Se a conexão em cache tiver sido encerrada pelo RDS (closed != 0), abre uma nova."""
    evento = {
        "body": json.dumps({"email": "gerente@oficina.com", "senha": SENHA_VALIDA})
    }

    res1 = handler_mod.handler(evento, None)
    assert res1["statusCode"] == 200

    # Simula conexão fechada entre invocações
    mock_infra["conn"].closed = 1

    res2 = handler_mod.handler(evento, None)
    assert res2["statusCode"] == 200
    assert mock_infra["connect"].call_count == 2
