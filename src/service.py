from datetime import datetime, timedelta, timezone

from uuid6 import uuid7

from repository import AuthRepositoryProtocol
from schemas import CredenciaisInvalidasError, LoginRequest, LoginResponse
from security import PasswordVerifier, TokenService


class LoginService:
    """Caso de uso de autenticação (login) desacoplado de transporte e banco."""

    def __init__(
        self,
        repository: AuthRepositoryProtocol,
        password_verifier: PasswordVerifier,
        token_service: TokenService,
        jwt_secret: str,
        access_token_minutes: int,
    ) -> None:
        self._repository = repository
        self._password_verifier = password_verifier
        self._token_service = token_service
        self._jwt_secret = jwt_secret
        self._access_token_minutes = access_token_minutes

    def executar(self, request: LoginRequest) -> LoginResponse:
        usuario = self._repository.buscar_usuario_por_email(request.email)

        # Prevenção de User Enumeration (OWASP A07)
        if (
            not usuario
            or not usuario.ativo
            or not self._password_verifier.verificar(
                request.senha, usuario.senha_hash
            )
        ):
            raise CredenciaisInvalidasError(
                "Credenciais inválidas ou conta inativa."
            )

        agora = datetime.now(timezone.utc)
        access_token = self._token_service.criar_access_token(
            usuario_id=usuario.id,
            role=usuario.role,
            jwt_secret=self._jwt_secret,
            agora=agora,
        )
        token_bruto, token_hash = self._token_service.criar_refresh_token_bruto()
        expira_em = agora + timedelta(days=1)

        self._repository.salvar_refresh_session(
            sessao_id=str(uuid7()),
            usuario_id=usuario.id,
            token_hash=token_hash,
            expira_em=expira_em,
            created_at=agora,
        )

        return LoginResponse(
            access_token=access_token,
            expires_in_seconds=self._access_token_minutes * 60,
            refresh_token=token_bruto,
        )
