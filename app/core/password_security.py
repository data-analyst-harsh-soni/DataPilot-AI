from __future__ import annotations

import re
import threading

from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.auth import VALID_ROLES


MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,180}\.[^@\s]{2,24}$")

_PASSWORD_HASHER = PasswordHash((Argon2Hasher(),))
_DUMMY_HASH_LOCK = threading.Lock()
_DUMMY_PASSWORD_HASH: str | None = None


class PasswordPolicyError(ValueError):
    """Raised when a password fails policy requirements."""


class UserValidationError(ValueError):
    """Raised when username, email, or role validation fails."""


def normalize_username(username: str) -> str:
    """Trim, lowercase, and validate username format."""
    if not isinstance(username, str):
        raise UserValidationError("Username must be a string.")
    clean = username.strip().lower()
    if not _USERNAME_RE.fullmatch(clean):
        raise UserValidationError(
            "Username must be 3-64 characters using lowercase letters, digits, '.', '_' or '-'."
        )
    return clean


def normalize_email(email: str) -> str:
    """Trim, lowercase, and validate email address format."""
    if not isinstance(email, str):
        raise UserValidationError("Email must be a string.")
    clean = email.strip().lower()
    if len(clean) > 255 or not _EMAIL_RE.fullmatch(clean):
        raise UserValidationError("Invalid email address format.")
    return clean


def validate_user_role(role: str) -> str:
    """Normalize and enforce membership in VALID_ROLES."""
    if not isinstance(role, str) or not role.strip():
        raise UserValidationError("Role is required.")
    clean = role.strip().lower()
    if clean not in VALID_ROLES:
        raise UserValidationError(
            f"Unsupported role {clean!r}; expected one of {sorted(VALID_ROLES)}."
        )
    return clean


def validate_password_policy(password: str) -> str:
    """Enforce password length and complexity policy without mutating password."""
    if not isinstance(password, str) or not password or not password.strip():
        raise PasswordPolicyError("Password cannot be empty.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    if len(password.encode("utf-8")) > MAX_PASSWORD_LENGTH * 2:
        raise PasswordPolicyError("Password byte length exceeds maximum allowed size.")

    classes = sum(
        [
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        ]
    )
    if classes < 3:
        raise PasswordPolicyError(
            "Password must include at least 3 character types (uppercase, lowercase, digits, symbols)."
        )
    return password


def hash_password(password: str) -> str:
    """Validate password policy and produce an Argon2id password hash."""
    validated = validate_password_policy(password)
    return _PASSWORD_HASHER.hash(validated)


def verify_and_maybe_rehash(password: str, password_hash: str) -> tuple[bool, str | None]:
    """Verify a password against an Argon2id hash and return optional upgraded hash."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        return False, None
    if not isinstance(password_hash, str) or not password_hash.startswith("$argon2"):
        return False, None
    try:
        return _PASSWORD_HASHER.verify_and_update(password, password_hash)
    except (UnknownHashError, ValueError, TypeError):
        return False, None


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plain password against an Argon2id password hash."""
    verified, _ = verify_and_maybe_rehash(password, password_hash)
    return verified


def get_dummy_password_hash() -> str:
    """Return a lazily-initialized Argon2id hash to equalize missing-user verify timing."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        with _DUMMY_HASH_LOCK:
            if _DUMMY_PASSWORD_HASH is None:
                _DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash("DummyTiming!Equalizer#993")
    return _DUMMY_PASSWORD_HASH
