"""Optional AES-256-GCM report encryption and age-based output retention."""
import base64
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"OSINTENC1"


def _key_from_env():
    raw = os.environ.get("OSINT_REPORT_KEY", "")
    if not raw:
        raise ValueError("OSINT_REPORT_KEY must be set when report encryption is enabled")
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError("OSINT_REPORT_KEY must be base64-encoded 32-byte key material") from exc
    if len(key) != 32:
        raise ValueError("OSINT_REPORT_KEY must decode to exactly 32 bytes")
    return key


def validate_encryption_key():
    """Fail before report generation if encryption is enabled without a valid key."""
    _key_from_env()
    return True


def protect_report(path, enabled=False):
    """Encrypt a completed report in place and remove its plaintext original."""
    if not enabled:
        return str(path)
    key = _key_from_env()
    path = Path(path)
    nonce = os.urandom(12)
    encrypted = MAGIC + nonce + AESGCM(key).encrypt(nonce, path.read_bytes(), path.name.encode())
    destination = path.with_name(path.name + ".enc")
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_bytes(encrypted)
    os.replace(temporary, destination)
    path.unlink()
    return str(destination)


def prune_reports(directory, retention_days):
    """Remove regular files older than retention_days; never follows symlinks."""
    if retention_days is None:
        return []
    if retention_days < 1:
        raise ValueError("report retention_days must be at least 1 or null")
    cutoff = time.time() - retention_days * 86400
    removed = []
    root = Path(directory)
    if not root.exists():
        return removed
    for candidate in root.iterdir():
        report_name = candidate.name.endswith(".enc") or candidate.name.endswith("_assets.csv") or "_recon." in candidate.name
        if report_name and candidate.is_file() and not candidate.is_symlink() and candidate.stat().st_mtime < cutoff:
            candidate.unlink()
            removed.append(str(candidate))
    return removed
