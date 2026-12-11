"""Scanner job envelopes: Ed25519 signatures, key ids and rotation, replay, expiry and scope binding.

The threat being tested is a compromised scanner worker (or anyone with access to the job queue) trying to
create or alter work. Scanners hold only public keys, so every forgery below must be refused."""
from __future__ import annotations

import copy
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from redteam.config import get_settings
from redteam.security import signing
from redteam.security.crypto import canonical_json
from redteam.workers.jobs import JobRejected, build_job, execute_job, scope_digest, verify_envelope
from tests.test_execution import _job, lab_snapshot

OK = httpx.MockTransport(lambda r: httpx.Response(200, text="ok"))


@pytest.fixture
def keys(monkeypatch):
    """Configure an explicit control-plane key k1 and return a helper to switch process roles."""
    priv1, pub1 = signing.generate_keypair()
    priv2, pub2 = signing.generate_keypair()
    s = get_settings()

    def role(name: str, *, verify: dict[str, str] | None = None, private: str | None = None, kid: str = "") -> None:
        monkeypatch.setattr(s, "job_signing_key", type(s.job_signing_key)(private or ""))
        monkeypatch.setattr(s, "job_signing_key_id", kid)
        monkeypatch.setattr(s, "job_verify_keys", verify or {})
        monkeypatch.setattr(s, "environment", "production" if name == "scanner" else "test")
        signing.reset_caches()

    yield {"priv1": priv1, "pub1": pub1, "priv2": priv2, "pub2": pub2, "role": role}
    signing.reset_caches()


def _resign(job: dict, key: Ed25519PrivateKey, kid: str | None = None) -> dict:
    forged = copy.deepcopy(job)
    if kid:
        forged["kid"] = kid
        forged["body"]["kid"] = kid
    forged["sig"] = signing.Signer(forged["kid"], key).sign(canonical_json(forged["body"]))
    return forged


def test_valid_job_runs_on_scanner_holding_only_the_public_key(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    assert job["kid"] == "k1" and job["body"]["engagement_id"] == "as1" and job["body"]["nonce"]
    assert job["body"]["scope_digest"] == scope_digest(job["body"]["authorization"])
    keys["role"]("scanner", verify={"k1": keys["pub1"]})
    with pytest.raises(signing.SigningUnavailable):
        signing.job_signer()  # the scanner cannot mint jobs
    out = execute_job(job, transport=OK)
    assert out["status"] in ("succeeded", "partial"), out


def test_scanner_cannot_forge_a_job_with_its_own_key(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    keys["role"]("scanner", verify={"k1": keys["pub1"]})
    attacker = Ed25519PrivateKey.generate()
    widened = copy.deepcopy(job)
    widened["body"]["target"] = "http://127.0.0.1:9/admin"
    with pytest.raises(JobRejected, match="signature invalid"):
        execute_job(_resign(widened, attacker))  # claims k1, signed by attacker
    with pytest.raises(JobRejected, match="unknown key id"):
        execute_job(_resign(widened, attacker, kid="attacker"))


@pytest.mark.parametrize("field,value", [
    ("target", "http://127.0.0.1:9/admin"),
    ("tool", "rt-exposure"),
    ("category", "web.exposure"),
    ("mode", "intrusive"),
    ("params", {"approval_id": "forged"}),
    ("budget", 10_000_000),
    ("expires_at", 4_000_000_000),
    ("engagement_id", "someone-elses-assessment"),
])
def test_any_modified_field_is_rejected(keys, field, value) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    keys["role"]("scanner", verify={"k1": keys["pub1"]})
    tampered = copy.deepcopy(job)
    tampered["body"][field] = value
    with pytest.raises(JobRejected):
        execute_job(tampered)


def test_widened_scope_is_rejected_even_with_recomputed_digest(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    keys["role"]("scanner", verify={"k1": keys["pub1"]})
    tampered = copy.deepcopy(job)
    snap = tampered["body"]["authorization"]["scope_snapshot"]
    snap["allowed_hosts"] = [*snap["allowed_hosts"], "*"]
    with pytest.raises(JobRejected, match="signature invalid"):
        execute_job(tampered)
    tampered["body"]["scope_digest"] = scope_digest(tampered["body"]["authorization"])
    with pytest.raises(JobRejected, match="signature invalid"):
        execute_job(tampered)


def test_scope_digest_mismatch_rejected_even_if_signed(keys) -> None:
    """Defence in depth: a control-plane bug that signs a body whose digest does not match is still refused."""
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    bad = copy.deepcopy(job)
    bad["body"]["scope_digest"] = "0" * 64
    bad = _resign(bad, Ed25519PrivateKey.from_private_bytes(signing._b64d(keys["priv1"])))
    with pytest.raises(JobRejected, match="scope digest"):
        execute_job(bad)


def test_replayed_job_is_rejected(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    execute_job(job, transport=OK)
    with pytest.raises(JobRejected, match="replayed"):
        execute_job(copy.deepcopy(job), transport=OK)


def test_expired_future_and_overlong_jobs_are_rejected(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    key = Ed25519PrivateKey.from_private_bytes(signing._b64d(keys["priv1"]))
    now = int(time.time())
    for issued, expires, reason in [(now - 2000, now - 10, "expired"), (now + 3600, now + 3700, "future"),
                                    (now, now + 86_400, "exceeds")]:
        j = copy.deepcopy(_job())
        j["body"]["issued_at"], j["body"]["expires_at"] = issued, expires
        with pytest.raises(JobRejected, match=reason):
            verify_envelope(_resign(j, key))


def test_key_rotation_accepts_listed_keys_and_retires_old_ones(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    old_job = _job()
    keys["role"]("control", private=keys["priv2"], kid="k2")
    new_job = _job()
    assert new_job["kid"] == "k2"
    keys["role"]("scanner", verify={"k1": keys["pub1"], "k2": keys["pub2"]})  # rotation window: both accepted
    verify_envelope(old_job)
    verify_envelope(new_job)
    keys["role"]("scanner", verify={"k2": keys["pub2"]})  # k1 retired
    with pytest.raises(JobRejected, match="unknown key id"):
        verify_envelope(old_job)
    verify_envelope(new_job)


def test_production_scanner_without_verify_keys_rejects_everything(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    keys["role"]("scanner")
    with pytest.raises(JobRejected, match="unknown key id"):
        execute_job(job)


def test_control_plane_refuses_to_sign_for_tampered_authorization(keys) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    snap = lab_snapshot()
    good = _job()["body"]["authorization"]
    bad = copy.deepcopy(good)
    bad["scope_snapshot"]["allowed_hosts"] = ["*"]
    with pytest.raises(JobRejected, match="refusing to sign"):
        build_job(task_id="t", assessment_id="a", tool="rt-web-config", category_key="web.headers", mode="passive",
                  asset=dict(snap.assets[0]), target="http://127.0.0.1:9/", params={}, authorization=bad, budget=1,
                  identities=[], secrets={})


def test_scanner_needs_no_hmac_signing_key(keys, monkeypatch) -> None:
    keys["role"]("control", private=keys["priv1"], kid="k1")
    job = _job()
    keys["role"]("scanner", verify={"k1": keys["pub1"]})

    def no_key(*_a, **_k):
        raise AssertionError("scanner used the shared HMAC signing key")

    monkeypatch.setattr(type(get_settings()), "signing_key_bytes", property(no_key))
    out = execute_job(job, transport=OK)
    assert out["status"] in ("succeeded", "partial")
    assert "alice-secret" not in json.dumps(job)
