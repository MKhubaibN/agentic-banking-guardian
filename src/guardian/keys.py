"""Key and secret handling (task INF-02). No key ever lives in the repository.

Keys live in KEY_DIR, a folder outside the repository (default: ~/.guardian-keys):

    issuer.key           32-byte Ed25519 seed (hex) the bank signs delegation tokens with
    issuer.pub           its public key (not secret): the only issuer file the agent-facing process gets
    issuer.previous.pub  public keys of earlier issuers, one per line (base64url), still accepted
                         for verification until every token they signed has expired
    login.key            32-byte secret (hex) for the development customer login

Precedence: environment variable (GUARDIAN_ISSUER_SEED, GUARDIAN_LOGIN_SECRET), then KEY_DIR, then a
fresh random key for this process only (development; tokens then do not survive a restart).

    python -m guardian.keys init      # create keys in KEY_DIR (refuses to overwrite)
    python -m guardian.keys rotate    # new issuer key; the old public key moves to issuer.previous.pub
    python -m guardian.keys prune     # forget previous issuers (run once the longest token TTL has passed)
    python -m guardian.keys show      # public key ids only; never prints a secret

Rotation steps: docs/Key_Management.md.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

from guardian.core.crypto import KeyPair, b64d, b64e, key_id


class KeyError_(Exception):
    pass


def key_dir() -> Path:
    return Path(os.environ.get("KEY_DIR") or Path.home() / ".guardian-keys").expanduser()


def _inside_git_repo(p: Path) -> bool:
    p = p.resolve()
    return any((q / ".git").exists() for q in (p, *p.parents))


def _write_secret(path: Path, text: str, overwrite: bool = False) -> None:
    if path.exists() and not overwrite:
        raise KeyError_(f"{path} exists; refusing to overwrite (use rotate)")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + "\n")
    os.replace(tmp, path)


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip() or None
    except FileNotFoundError:
        return None


def load_issuer(d: Path | None = None) -> KeyPair:
    seed = os.environ.get("GUARDIAN_ISSUER_SEED") or _read((d or key_dir()) / "issuer.key")
    return KeyPair.from_seed(bytes.fromhex(seed)) if seed else KeyPair.generate()


def load_issuer_public(d: Path | None = None) -> bytes | None:
    """For the agent-facing process, which verifies tokens but must not be able to issue them:
    GUARDIAN_ISSUER_PUBLIC (base64url) or KEY_DIR/issuer.pub. None when neither is set."""
    v = os.environ.get("GUARDIAN_ISSUER_PUBLIC") or _read((d or key_dir()) / "issuer.pub")
    return b64d(v) if v else None


def previous_issuers(d: Path | None = None) -> list[bytes]:
    text = _read((d or key_dir()) / "issuer.previous.pub") or ""
    return [b64d(line.strip()) for line in text.splitlines() if line.strip()]


def login_secret(d: Path | None = None) -> bytes:
    s = os.environ.get("GUARDIAN_LOGIN_SECRET") or _read((d or key_dir()) / "login.key")
    return bytes.fromhex(s) if s else os.urandom(32)


def init(d: Path) -> None:
    if _inside_git_repo(d):
        raise KeyError_(f"{d} is inside a git repository; keys must live outside it (set KEY_DIR)")
    _write_secret(d / "issuer.key", secrets.token_hex(32))
    _write_secret(d / "login.key", secrets.token_hex(32))
    _write_public(d)


def rotate(d: Path) -> None:
    if _inside_git_repo(d):
        raise KeyError_(f"{d} is inside a git repository")
    old = _read(d / "issuer.key")
    if old is None:
        raise KeyError_("no issuer key yet: run init")
    prev = (_read(d / "issuer.previous.pub") or "").splitlines()
    prev.append(b64e(KeyPair.from_seed(bytes.fromhex(old)).public))
    _write_secret(d / "issuer.previous.pub", "\n".join(p for p in prev if p), overwrite=True)
    _write_secret(d / "issuer.key", secrets.token_hex(32), overwrite=True)
    _write_public(d)


def _write_public(d: Path) -> None:
    """issuer.pub is not secret: give it (alone) to the agent-facing process."""
    seed = _read(d / "issuer.key")
    _write_secret(d / "issuer.pub", b64e(KeyPair.from_seed(bytes.fromhex(seed)).public), overwrite=True)


def prune(d: Path) -> None:
    p = d / "issuer.previous.pub"
    if p.exists():
        p.unlink()


def show(d: Path) -> str:
    seed = _read(d / "issuer.key")
    lines = [f"KEY_DIR: {d}"]
    lines.append(
        "issuer: " + (key_id(KeyPair.from_seed(bytes.fromhex(seed)).public) if seed else "missing (random per process)")
    )
    lines += [f"previous issuer (still accepted): {key_id(k)}" for k in previous_issuers(d)]
    lines.append("login secret: " + ("present" if _read(d / "login.key") else "missing (random per process)"))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["init", "rotate", "prune", "show"])
    a = ap.parse_args(argv)
    d = key_dir()
    try:
        if a.command != "show":
            {"init": init, "rotate": rotate, "prune": prune}[a.command](d)
        print(show(d))
    except KeyError_ as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
