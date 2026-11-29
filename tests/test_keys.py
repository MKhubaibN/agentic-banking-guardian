"""INF-02 / TOK-02: keys live outside the repository, rotation keeps live tokens valid, pruning ends them."""

from datetime import datetime, timedelta, timezone

import pytest

from guardian import keys
from guardian.core import tokens
from guardian.core.crypto import KeyPair

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def kd(tmp_path, monkeypatch):
    monkeypatch.delenv("GUARDIAN_ISSUER_SEED", raising=False)
    monkeypatch.delenv("GUARDIAN_LOGIN_SECRET", raising=False)
    d = tmp_path / "keys"
    monkeypatch.setenv("KEY_DIR", str(d))
    return d


def _token(issuer):
    agent = KeyPair.generate()
    return tokens.issue(
        issuer,
        agent.public,
        user_id="u",
        session_id="s",
        tools=["get_balance"],
        max_per_call=1,
        budget=1,
        expires_at=NOW + timedelta(hours=2),
    )


def test_init_writes_private_files_and_refuses_to_overwrite(kd):
    keys.init(kd)
    for name in ("issuer.key", "login.key"):
        assert (kd / name).stat().st_mode & 0o077 == 0, "readable by others"
        assert len(bytes.fromhex((kd / name).read_text().strip())) == 32
    with pytest.raises(keys.KeyError_):
        keys.init(kd)
    assert keys.load_issuer().public == keys.load_issuer().public  # stable across processes
    assert keys.login_secret() == keys.login_secret()


def test_refuses_a_folder_inside_a_git_repository(tmp_path):
    (tmp_path / ".git").mkdir()
    with pytest.raises(keys.KeyError_, match="git"):
        keys.init(tmp_path / "secrets")


def test_rotation_keeps_old_tokens_valid_until_pruned(kd):
    keys.init(kd)
    old = keys.load_issuer()
    old_token = _token(old)
    keys.rotate(kd)
    new = keys.load_issuer()
    assert new.public != old.public and keys.previous_issuers() == [old.public]
    trusted = [new.public, *keys.previous_issuers()]
    assert tokens.verify_token(old_token, trusted, NOW).token_id  # still accepted
    assert tokens.verify_token(_token(new), trusted, NOW).token_id
    keys.prune(kd)
    with pytest.raises(tokens.TokenError):
        tokens.verify_token(old_token, [keys.load_issuer().public, *keys.previous_issuers()], NOW)


def test_environment_overrides_key_dir(kd, monkeypatch):
    keys.init(kd)
    seed = "11" * 32
    monkeypatch.setenv("GUARDIAN_ISSUER_SEED", seed)
    assert keys.load_issuer().public == KeyPair.from_seed(bytes.fromhex(seed)).public


def test_show_never_prints_secrets(kd):
    keys.init(kd)
    out = keys.show(kd)
    assert (kd / "issuer.key").read_text().strip() not in out
    assert (kd / "login.key").read_text().strip() not in out


def test_no_key_material_is_tracked_in_git():
    import subprocess
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    files = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True).stdout.split()
    assert not [f for f in files if f.endswith((".key", ".pem", ".p12", ".pfx")) or "issuer.previous" in f]
