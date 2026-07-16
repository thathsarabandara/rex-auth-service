import hashlib
import secrets


def generate_otp() -> str:
    """Generate a secure 6-digit numerical OTP."""
    return "".join(secrets.choice("0123456789") for _ in range(6))

def generate_secure_token() -> str:
    """Generate a secure random url-safe token (for refresh tokens, reset tokens, etc.)."""
    return secrets.token_urlsafe(32)

def hash_sha256(value: str) -> str:
    """Compute the SHA-256 hash of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
