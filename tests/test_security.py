import threading
import time

import pytest

from expirivo import secretbox
from expirivo.security import Limiter, PasswordHasher, equal_hash, equal_token, hash_token, new_token

FAST = {"memory_kib": 64, "time_cost": 1, "parallelism": 1}


def test_hash_and_verify():
    h = PasswordHasher(**FAST)
    enc = h.hash("correct horse battery")
    assert enc.startswith("$argon2id$v=19$m=64,t=1,p=1$")
    assert h.hash("correct horse battery") != enc  # unique salt
    assert h.verify("correct horse battery", enc) == (True, False)
    assert h.verify("wrong", enc) == (False, False)


def test_rehash_when_parameters_change():
    old = PasswordHasher(**FAST).hash("password-12345")
    stronger = PasswordHasher(memory_kib=64, time_cost=2, parallelism=1)
    assert stronger.verify("password-12345", old) == (True, True)


@pytest.mark.parametrize("bad", ["", "plain", "$argon2id$v=19$m=64,t=1,p=1$!!$!!"])
def test_malformed_hashes_never_verify(bad):
    assert PasswordHasher(**FAST).verify("x", bad) == (False, False)


def test_default_parameters_exceed_owasp_baseline():
    enc = PasswordHasher().hash("a-long-enough-password")
    assert "m=47104,t=2,p=1" in enc


def test_overlong_password_rejected():
    h = PasswordHasher(**FAST)
    with pytest.raises(ValueError, match="too long"):
        h.hash("a" * 129)
    assert h.verify("a" * 129, h.hash("b")) == (False, False)


def test_semaphore_limits_concurrency():
    h = PasswordHasher(**FAST, max_concurrent=1)
    started = []
    release = threading.Event()
    real = h._h

    def slow(pw):
        started.append(1)
        release.wait(2)
        return real.hash(pw)

    h._h = type("Stub", (), {"hash": staticmethod(slow)})()
    threads = [threading.Thread(target=h.hash, args=("password-12345",)) for _ in range(3)]
    for t in threads:
        t.start()
    time.sleep(0.3)
    assert len(started) == 1  # the others wait for the single slot
    release.set()
    for t in threads:
        t.join()


def test_tokens():
    tok, h = new_token()
    assert len(tok) >= 43 and h == hash_token(tok) and equal_hash(h, hash_token(tok))
    assert tok != new_token()[0]
    assert not equal_token("", "") and not equal_token("a", "b") and equal_token("a", "a")


def test_limiter():
    now = [1000.0]
    lim = Limiter(3, 60, clock=lambda: now[0])
    for _ in range(3):
        assert lim.blocked("k")[0] is False
        lim.fail("k")
    blocked, wait = lim.blocked("k")
    assert blocked and wait > 0
    assert lim.blocked("other")[0] is False
    now[0] += 120
    assert lim.blocked("k")[0] is False
    lim.fail("k")
    lim.reset("k")
    assert lim.blocked("k")[0] is False


def test_secretbox_roundtrip_and_tamper():
    box = secretbox.Box(bytes([7]) * 32)
    s1, s2 = box.seal("https://hooks.example.com/secret"), box.seal("https://hooks.example.com/secret")
    assert s1 != s2 and "hooks.example.com" not in s1  # random nonce, no plaintext leak
    assert box.open(s1) == "https://hooks.example.com/secret"
    with pytest.raises(secretbox.SecretError):
        box.open(s1[:-4] + "AAAA")
    with pytest.raises(secretbox.SecretError):
        secretbox.Box(bytes([9]) * 32).open(s1)
    with pytest.raises(secretbox.SecretError):
        box.open("plain")


def test_key_handling(tmp_path):
    with pytest.raises(secretbox.SecretError):
        secretbox.Box(b"short")
    key = secretbox.generate_key()
    assert len(secretbox.decode_key(key)) == 32
    with pytest.raises(secretbox.SecretError):
        secretbox.load_key("", "")
    with pytest.raises(secretbox.SecretError):
        secretbox.decode_key("not-a-key")
    f = tmp_path / "key"
    f.write_text(key + "\n")
    assert secretbox.load_key("", str(f)) == secretbox.decode_key(key)
