from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select

from app.api.deps import UNAUTHENTICATED, CurrentUser, DbSession
from app.core.config import get_settings
from app.core.security import (
    TokenError,
    create_token,
    decode_token,
    login_limiter,
    verify_password,
)
from app.models import Establishment, User
from app.schemas.auth import LoginIn, MeOut, TokenOut

router = APIRouter(prefix="/auth", tags=["auth"])
COOKIE_PATH = "/api/auth"


async def _me(db: DbSession, user: User) -> MeOut:
    establishment = await db.get(Establishment, user.establishment_id)
    return MeOut(
        id=user.id,
        email=user.email,
        role=user.role,
        establishment_id=user.establishment_id,
        establishment_name=establishment.name if establishment else "",
    )


async def _issue(db: DbSession, user: User, response: Response) -> TokenOut:
    settings = get_settings()
    access = create_token(user.id, user.establishment_id, user.role, "access")
    refresh = create_token(user.id, user.establishment_id, user.role, "refresh")
    response.set_cookie(
        settings.refresh_cookie_name,
        refresh,
        max_age=settings.refresh_token_days * 86400,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path=COOKIE_PATH,
    )
    return TokenOut(
        access_token=access,
        expires_in=settings.access_token_minutes * 60,
        user=await _me(db, user),
    )


@router.post("/login", response_model=TokenOut)
async def login(payload: LoginIn, request: Request, response: Response, db: DbSession) -> TokenOut:
    email = payload.email.lower()
    key = f"{request.client.host if request.client else 'unknown'}|{email}"
    if login_limiter.is_blocked(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Trop de tentatives. Réessayez dans quelques minutes.",
        )
    user = await db.scalar(select(User).where(func.lower(User.email) == email))
    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.password_hash)
    ):
        login_limiter.record_failure(key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="E-mail ou mot de passe incorrect."
        )
    login_limiter.reset(key)
    return await _issue(db, user, response)


@router.post("/refresh", response_model=TokenOut)
async def refresh(request: Request, response: Response, db: DbSession) -> TokenOut:
    token = request.cookies.get(get_settings().refresh_cookie_name)
    if not token:
        raise UNAUTHENTICATED
    try:
        payload = decode_token(token, "refresh")
        user_id = int(str(payload["sub"]))
    except (TokenError, KeyError, ValueError) as exc:
        raise UNAUTHENTICATED from exc
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise UNAUTHENTICATED
    return await _issue(db, user, response)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(response: Response) -> Response:
    response.delete_cookie(get_settings().refresh_cookie_name, path=COOKIE_PATH)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=MeOut)
async def me(user: CurrentUser, db: DbSession) -> MeOut:
    return await _me(db, user)
