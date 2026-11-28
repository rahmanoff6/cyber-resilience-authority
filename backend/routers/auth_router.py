"""Sign-in calls for the single owner account (see backend/auth.py)."""
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from backend import auth

router = APIRouter()


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def _sign_in(username: str, request: Request, response: Response) -> dict:
    response.set_cookie(auth.COOKIE, auth.sessions.create(username), max_age=auth.SESSION_MAX_SECONDS,
                        httponly=True, samesite="strict", secure=auth.is_https(request), path="/")
    return {"authenticated": True, "username": username}


@router.get("/status")
def status(request: Request):
    user = auth.sessions.get(request.cookies.get(auth.COOKIE))
    registered = auth.account_exists()
    return {"registered": registered, "authenticated": user is not None, "username": user,
            "can_register": not registered and auth.is_local_request(request)}


@router.post("/register", status_code=201)
def register(payload: Credentials, request: Request, response: Response):
    # A plain def: hashing the password takes a moment and runs off the event loop.
    if auth.account_exists():
        raise HTTPException(403, "The owner account already exists. Only one account is allowed.")
    if not auth.is_local_request(request):
        raise HTTPException(403, "The owner account can only be created on the computer that runs the platform.")
    username = payload.username.strip()
    if len(username) < auth.MIN_LOGIN:
        raise HTTPException(422, "Choose a login of at least 3 characters.")
    if len(payload.password) < auth.MIN_PASSWORD:
        raise HTTPException(422, "Choose a password of at least 10 characters.")
    try:
        auth.create_account(username, payload.password)
    except auth.AccountExists:
        raise HTTPException(403, "The owner account already exists. Only one account is allowed.") from None
    return _sign_in(username, request, response)


@router.post("/login")
def login(payload: Credentials, request: Request, response: Response):
    client, local = auth.client_key(request), auth.is_local_request(request)
    wait = auth.throttle.retry_after(client, local)
    if wait:
        raise HTTPException(429, "Too many wrong attempts. Try again in 15 minutes.",
                            headers={"Retry-After": str(int(wait) + 1)})
    username = auth.check_password(payload.username, payload.password)
    if username is None:
        auth.throttle.failed(client, local)
        raise HTTPException(401, "Wrong login or password.")
    auth.throttle.succeeded(client)
    return _sign_in(username, request, response)


@router.post("/logout")
def logout(request: Request, response: Response):
    auth.sessions.drop(request.cookies.get(auth.COOKIE))
    response.delete_cookie(auth.COOKIE, path="/")
    return {"authenticated": False}
