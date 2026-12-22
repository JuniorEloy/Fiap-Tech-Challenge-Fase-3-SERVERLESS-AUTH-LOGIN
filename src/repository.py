from datetime import datetime
from typing import Any, Protocol

import psycopg2
from psycopg2.extras import RealDictCursor

from config import RuntimeConfig
from schemas import UsuarioAuth


class AuthRepositoryProtocol(Protocol):
    def buscar_usuario_por_email(self, email: str) -> UsuarioAuth | None: ...

    def salvar_refresh_session(
        self,
        sessao_id: str,
        usuario_id: str,
        token_hash: str,
        expira_em: datetime,
        created_at: datetime,
    ) -> None: ...


class DatabaseConnectionManager:
    """Gerencia a conexão psycopg2 reutilizável entre invocações quentes da Lambda."""

    def __init__(self) -> None:
        self._conn: Any = None

    def get_connection(self, cfg: RuntimeConfig) -> Any:
        if self._conn is None or self._conn.closed != 0:
            self._conn = psycopg2.connect(
                host=cfg.host,
                port=cfg.port,
                dbname=cfg.dbname,
                user=cfg.user,
                password=cfg.password,
                connect_timeout=5,
            )
        return self._conn

    def reset_connection(self) -> None:
        self._conn = None


class PostgresAuthRepository:
    """Repositório PostgreSQL para consulta de usuários e persistência de sessões."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def buscar_usuario_por_email(self, email: str) -> UsuarioAuth | None:
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT id, email, senha, role, ativo FROM usuarios WHERE email = %s LIMIT 1",
                (email,),
            )
            row = cur.fetchone()

        if not row:
            return None

        return UsuarioAuth(
            id=str(row["id"]),
            email=str(row["email"]),
            senha_hash=str(row["senha"]),
            role=str(row["role"]),
            ativo=bool(row["ativo"]),
        )

    def salvar_refresh_session(
        self,
        sessao_id: str,
        usuario_id: str,
        token_hash: str,
        expira_em: datetime,
        created_at: datetime,
    ) -> None:
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO refresh_token_sessions (id, usuario_id, token_hash, revogado, expira_em, created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    sessao_id,
                    usuario_id,
                    token_hash,
                    False,
                    expira_em,
                    created_at,
                ),
            )
        self._conn.commit()
