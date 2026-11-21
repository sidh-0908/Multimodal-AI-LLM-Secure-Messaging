from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta
import os
import secrets
from pathlib import Path
import time
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.database import get_connection


# ============================================================
# PASSWORD HASHING
# ============================================================

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)


# ============================================================
# JWT CONFIGURATION
# ============================================================

def _load_or_create_secret(path: Path) -> str:
    """Keep the default local installation's sessions valid across restarts.

    Exclusive creation elects one writer across concurrent startup processes;
    readers wait briefly for that writer to finish. Never replace an existing
    key automatically: doing so would invalidate otherwise valid sessions.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        descriptor = None
    if descriptor is not None:
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(secrets.token_urlsafe(48))
            output.flush()
            os.fsync(output.fileno())
    for attempt in range(100):
        key = path.read_text(encoding="ascii").strip()
        if len(key) >= 32:
            return key
        if attempt < 99:
            time.sleep(0.01)
    raise RuntimeError("The local JWT signing-key file is empty or invalid; restore its saved key or configure SECURE_MESSAGING_SECRET_KEY.")


# Explicit deployment keys always override the private local-installation key.
SECRET_KEY = os.environ.get("SECURE_MESSAGING_SECRET_KEY")
if not SECRET_KEY:
    SECRET_KEY = _load_or_create_secret(Path(os.environ.get(
        "SECURECHAT_SECRET_KEY_FILE", str(Path(__file__).resolve().parent / ".secrets" / "jwt.key")
    )))

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_HOURS = 24

bearer_scheme = HTTPBearer(auto_error=False)


# ============================================================
# PASSWORD FUNCTIONS
# ============================================================

def hash_password(password: str) -> str:
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password exceeds bcrypt's 72-byte limit")
    return pwd_context.hash(
        password
    )


def verify_password(
    password: str,
    hashed_password: str
) -> bool:
    try:
        if len(password.encode("utf-8")) > 72:
            return False
    except UnicodeEncodeError:
        return False
    return pwd_context.verify(
        password,
        hashed_password
    )


# ============================================================
# JWT TOKEN
# ============================================================

def create_access_token(user_id: int) -> str:

    expiration = (
        datetime.utcnow()
        + timedelta(
            hours=ACCESS_TOKEN_EXPIRE_HOURS
        )
    )

    payload = {
        # Use an immutable principal. A username can be reused after account
        # deletion, but an old token must never authenticate as the new owner.
        "sub": str(user_id),
        "exp": expiration
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
) -> dict[str, Any]:
    """Validate the bearer token and return its current database user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    return get_user_for_token(credentials.credentials)


def get_user_for_token(token: str) -> dict[str, Any]:
    """Share the same immutable-principal authentication with WebSockets."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        subject = payload.get("sub")
    except JWTError:
        raise unauthorized

    if (not isinstance(subject, str) or not subject.isascii() or not subject.isdecimal()
            or len(subject) > 19 or int(subject) > 9223372036854775807):
        raise unauthorized

    user_id = int(subject)

    connection = get_connection()
    try:
        user = connection.execute(
            "SELECT user_id, username FROM users WHERE user_id = ? AND is_active = 1",
            (user_id,)
        ).fetchone()
    finally:
        connection.close()

    if user is None:
        raise unauthorized

    return dict(user)
