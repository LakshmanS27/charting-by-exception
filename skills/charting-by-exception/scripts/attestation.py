#!/usr/bin/env python3
"""Cryptographic span binding, anti-boilerplate validation, and hash-chained audit ledger."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SIGNATURE_NAMESPACE = "cbe-rationale-v1"
DEFAULT_CHALLENGE_TTL_SECONDS = 900
_CHALLENGE_ID_RE = re.compile(r"^ch_[0-9a-f]{12}$")

DEFAULT_REASON_CODES: dict[str, str] = {
    "EMERG_MITIGATION": "Active production incident or outage containment requiring immediate deviation",
    "SECURITY_PATCH": "Urgent vulnerability, credential exposure, or integrity remediation",
    "API_DEPRECATION": "Upstream or downstream contract break requiring fallback path",
    "DEPENDENCY_CONFLICT": "Version lock or transitive build blocker preventing nominal flow",
    "DATA_INTEGRITY_GUARD": "Preventing data loss, corruption, or split-brain state",
    "LATENCY_SLO_BREACH": "Immediate latency or resource saturation mitigation",
    "ENVIRONMENT_DRIFT": "Runtime or infrastructure divergence outside nominal configuration",
    "SCHEMA_BACKFILL": "Non-standard migration or backfill sequencing",
    "GOVERNANCE_UPDATE": "Authorized update to pathway.yaml, allowed_signers, or CBE hooks",
}

_BOILERPLATE_BLOCKLIST = {
    "none",
    "n/a",
    "na",
    "nil",
    "null",
    "nothing",
    "no alternative",
    "no alternatives",
    "needed",
    "needed to fix",
    "quick fix",
    "hotfix",
    "urgent",
    "emergency",
    "bypass",
    "override",
    "skipped",
    "skip",
    "test",
    "testing",
    "because",
    "as requested",
    "required",
    "fixing bug",
    "fix bug",
    "todo",
    "tbd",
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime | None = None) -> str:
    dt = dt or utc_now()
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> datetime:
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_prefixed(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def compute_action_fingerprint(
    event_type: str,
    tool_name: str | None = None,
    tool_args: Any = None,
    tree_hash: str | None = None,
) -> str:
    """Compute deterministic fingerprint binding the attestation to exact action/diff."""
    if event_type == "pre_commit":
        body = {"event_type": "pre_commit", "tree_hash": tree_hash or ""}
    else:
        body = {
            "event_type": event_type,
            "tool_name": tool_name or "",
            "tool_args": tool_args if tool_args is not None else {},
        }
    return sha256_prefixed(canonical_json(body))


def parse_allowed_signers(path: Path) -> dict[str, list[str]]:
    """Return mapping of principal -> list of public key entries from OpenSSH allowed_signers."""
    principals: dict[str, list[str]] = {}
    if not path.is_file():
        return principals
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        principal_field, key_type, key_body = parts[0], parts[1], parts[2]
        # Skip options column if present (allowed_signers can have principals [options] keytype key)
        if key_type not in (
            "ssh-ed25519",
            "ssh-rsa",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ):
            sub = line.split(None, 3)
            if len(sub) < 4:
                continue
            principal_field, key_type, key_body = sub[0], sub[2], sub[3]
        for principal in principal_field.split(","):
            principal = principal.strip()
            if principal:
                principals.setdefault(principal, []).append(f"{key_type} {key_body}")
    return principals


def validate_rationale(
    rejected_alternative: str,
    reason_code: str,
    attested_approver: str,
    allowed_reason_codes: dict[str, str] | list[str] | None = None,
    allowed_signers_path: Path | None = None,
    attestation_mode: str = "ssh-sig",
) -> list[str]:
    """Validate 3-field counterfactual record against anti-boilerplate and identity policy."""
    errors: list[str] = []
    alt = (rejected_alternative or "").strip()
    code = (reason_code or "").strip()
    approver = (attested_approver or "").strip()

    if not alt:
        errors.append("rejected_alternative is required")
    else:
        normalized = re.sub(r"\s+", " ", alt.lower()).strip(" .!?:;")
        words = re.findall(r"[A-Za-z0-9_./-]{2,}", alt)
        if normalized in _BOILERPLATE_BLOCKLIST:
            errors.append(
                f"rejected_alternative '{alt}' rejected as generic boilerplate; state the concrete nominal option/alternative not taken"
            )
        elif len(alt) < 20 or len(words) < 4:
            errors.append(
                "rejected_alternative must be substantive (>=20 chars and >=4 words describing the rejected nominal alternative)"
            )
        elif len(set(w.lower() for w in words)) < 3:
            errors.append("rejected_alternative has insufficient information content (repetitive tokens)")

    valid_codes: set[str]
    if isinstance(allowed_reason_codes, dict) and allowed_reason_codes:
        valid_codes = set(allowed_reason_codes.keys())
    elif isinstance(allowed_reason_codes, list) and allowed_reason_codes:
        valid_codes = set(str(c) for c in allowed_reason_codes)
    else:
        valid_codes = set(DEFAULT_REASON_CODES.keys())

    if not code:
        errors.append("reason_code is required")
    elif code not in valid_codes:
        errors.append(
            f"reason_code '{code}' is not in taxonomy ({', '.join(sorted(valid_codes))})"
        )

    if alt and code and alt.strip().lower() == code.lower():
        errors.append("rejected_alternative cannot simply repeat reason_code")

    if not approver:
        errors.append("attested_approver is required")
    elif attestation_mode == "ssh-sig":
        if allowed_signers_path is None or not allowed_signers_path.is_file():
            errors.append(
                f"allowed_signers file missing at {allowed_signers_path}; cannot verify accountable identity '{approver}'"
            )
        else:
            signers = parse_allowed_signers(allowed_signers_path)
            if approver not in signers:
                errors.append(
                    f"attested_approver '{approver}' is not registered in {allowed_signers_path}"
                )

    return errors


def build_signed_payload(
    challenge: dict[str, Any],
    rejected_alternative: str,
    reason_code: str,
    attested_approver: str,
) -> dict[str, Any]:
    return {
        "schema": "cbe.v1",
        "challenge_id": challenge["challenge_id"],
        "nonce": challenge["nonce"],
        "issued_at": challenge["issued_at"],
        "expires_at": challenge["expires_at"],
        "trace_id": challenge["trace_id"],
        "span_id": challenge["span_id"],
        "event_type": challenge["event_type"],
        "action_fingerprint": challenge["action_fingerprint"],
        "diverged_rules": sorted(challenge["diverged_rules"]),
        "rejected_alternative": rejected_alternative.strip(),
        "reason_code": reason_code.strip(),
        "attested_approver": attested_approver.strip(),
    }


def sign_payload_ssh(payload_bytes: bytes, key_path: Path) -> str:
    """Sign canonical payload using OpenSSH ssh-keygen -Y sign."""
    if not key_path.exists():
        raise FileNotFoundError(f"Signing key not found: {key_path}")
    with tempfile.TemporaryDirectory(prefix="cbe_sign_") as tmpdir:
        msg_path = Path(tmpdir) / "payload.json"
        msg_path.write_bytes(payload_bytes)
        cmd = [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(key_path),
            "-n",
            SIGNATURE_NAMESPACE,
            str(msg_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"ssh-keygen -Y sign failed (exit {proc.returncode}): {proc.stderr.strip()}"
            )
        sig_path = Path(str(msg_path) + ".sig")
        if not sig_path.is_file():
            raise RuntimeError("ssh-keygen -Y sign did not produce .sig file")
        return sig_path.read_text(encoding="utf-8")


def verify_payload_ssh(
    payload_bytes: bytes,
    signature_armored: str,
    allowed_signers_path: Path,
    approver_id: str,
) -> tuple[bool, str]:
    """Verify armored SSHSIG signature against allowed_signers for exact approver_id."""
    if allowed_signers_path.is_symlink() or not allowed_signers_path.is_file():
        return False, f"allowed_signers missing or symlink: {allowed_signers_path}"
    if "-----BEGIN SSH SIGNATURE-----" not in (signature_armored or ""):
        return False, "invalid or missing SSH signature armor"
    signers = parse_allowed_signers(allowed_signers_path)
    if approver_id not in signers:
        return False, f"approver '{approver_id}' not authorized in allowed_signers"

    with tempfile.TemporaryDirectory(prefix="cbe_verify_") as tmpdir:
        sig_path = Path(tmpdir) / "payload.sig"
        sig_path.write_text(signature_armored, encoding="utf-8")
        cmd = [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(allowed_signers_path),
            "-I",
            approver_id,
            "-n",
            SIGNATURE_NAMESPACE,
            "-s",
            str(sig_path),
        ]
        proc = subprocess.run(cmd, input=payload_bytes, capture_output=True, timeout=10, check=False)
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            return False, f"SSH signature verification failed: {stderr or 'mismatch'}"
    return True, "verified"


def sign_payload_hmac(payload_bytes: bytes, secret: str) -> str:
    if not secret:
        raise RuntimeError("CBE_HMAC_SECRET must be set for dev-hmac attestation mode")
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def verify_payload_hmac(payload_bytes: bytes, signature: str, secret: str) -> tuple[bool, str]:
    if not secret:
        return False, "CBE_HMAC_SECRET is not set"
    if not (signature or "").startswith("hmac-sha256:"):
        return False, "invalid hmac-sha256 signature format"
    expected = sign_payload_hmac(payload_bytes, secret)
    if not hmac.compare_digest(expected, signature):
        return False, "HMAC signature mismatch"
    return True, "verified (dev-hmac)"


def cbe_dir(repo_root: Path) -> Path:
    return repo_root / ".cbe"


def create_challenge(
    repo_root: Path,
    event_type: str,
    trace_id: str,
    span_id: str,
    action_fingerprint: str,
    diverged_rules: list[dict[str, Any]],
    summary: str,
    ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
) -> dict[str, Any]:
    """Create or reuse an active unexpired challenge for this exact action_fingerprint."""
    challenges_dir = cbe_dir(repo_root) / "challenges"
    challenges_dir.mkdir(parents=True, exist_ok=True)
    now = utc_now()

    # Reuse matching unexpired pending challenge to avoid proliferating duplicate files
    for existing_path in sorted(challenges_dir.glob("ch_*.json")):
        try:
            existing = json.loads(existing_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if (
            existing.get("status") == "pending"
            and existing.get("action_fingerprint") == action_fingerprint
            and existing.get("trace_id") == trace_id
            and parse_iso_utc(existing["expires_at"]) > now
        ):
            return existing

    challenge_id = "ch_" + secrets.token_hex(6)
    challenge = {
        "schema": "cbe.v1",
        "challenge_id": challenge_id,
        "nonce": secrets.token_hex(16),
        "status": "pending",
        "issued_at": iso_utc(now),
        "expires_at": iso_utc(now + timedelta(seconds=ttl_seconds)),
        "event_type": event_type,
        "trace_id": trace_id,
        "span_id": span_id,
        "action_fingerprint": action_fingerprint,
        "diverged_rules": [r["rule_id"] for r in diverged_rules],
        "rule_details": diverged_rules,
        "summary": summary,
    }
    (challenges_dir / f"{challenge_id}.json").write_text(
        json.dumps(challenge, indent=2) + "\n", encoding="utf-8"
    )
    return challenge


def _assert_not_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked CBE governance path: {path}")


def load_challenge(repo_root: Path, challenge_id: str) -> dict[str, Any]:
    if not _CHALLENGE_ID_RE.fullmatch(challenge_id or ""):
        raise ValueError(f"Invalid challenge_id format: {challenge_id!r}")
    path = cbe_dir(repo_root) / "challenges" / f"{challenge_id}.json"
    _assert_not_symlink(path)
    if not path.is_file():
        raise FileNotFoundError(f"Challenge '{challenge_id}' not found at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def append_ledger_entry(
    repo_root: Path,
    signed_payload: dict[str, Any],
    span_digest: str,
    signature: str,
    attestation_mode: str,
) -> dict[str, Any]:
    """Append hash-chained entry to .cbe/trace_ledger.jsonl under advisory file lock."""
    ledger_path = cbe_dir(repo_root) / "trace_ledger.jsonl"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    _assert_not_symlink(ledger_path)

    with ledger_path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
            seq = 1
            prev_hash = "GENESIS"
            if lines:
                last = json.loads(lines[-1])
                seq = int(last["seq"]) + 1
                prev_hash = last["record_hash"]

            body = {
                "seq": seq,
                "timestamp": iso_utc(),
                "prev_hash": prev_hash,
                "span_digest": span_digest,
                "event_type": signed_payload["event_type"],
                "trace_id": signed_payload["trace_id"],
                "span_id": signed_payload["span_id"],
                "action_fingerprint": signed_payload["action_fingerprint"],
                "diverged_rules": signed_payload["diverged_rules"],
                "rationale": {
                    "rejected_alternative": signed_payload["rejected_alternative"],
                    "reason_code": signed_payload["reason_code"],
                    "attested_approver": signed_payload["attested_approver"],
                },
                "attestation_mode": attestation_mode,
                "signed_payload": signed_payload,
                "signature": signature,
            }
            record_hash = sha256_prefixed(canonical_json(body))
            entry = dict(body)
            entry["record_hash"] = record_hash

            fh.write(json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n")
            fh.flush()
            return entry
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def attest_challenge(
    repo_root: Path,
    challenge_id: str,
    rejected_alternative: str,
    reason_code: str,
    attested_approver: str,
    key_path: Path | None = None,
    attestation_mode: str = "ssh-sig",
    allowed_reason_codes: dict[str, str] | list[str] | None = None,
    hmac_secret: str | None = None,
    debounce_key: str | None = None,
) -> dict[str, Any]:
    """Validate rationale, cryptographically sign span payload, store token, and append ledger."""
    challenge = load_challenge(repo_root, challenge_id)
    if challenge.get("status") != "pending":
        raise ValueError(f"Challenge '{challenge_id}' is already {challenge.get('status')}")
    if parse_iso_utc(challenge["expires_at"]) <= utc_now():
        raise ValueError(f"Challenge '{challenge_id}' expired at {challenge['expires_at']}")

    signers_path = cbe_dir(repo_root) / "allowed_signers"
    errors = validate_rationale(
        rejected_alternative=rejected_alternative,
        reason_code=reason_code,
        attested_approver=attested_approver,
        allowed_reason_codes=allowed_reason_codes,
        allowed_signers_path=signers_path,
        attestation_mode=attestation_mode,
    )
    if errors:
        raise ValueError("Invalid counterfactual rationale: " + "; ".join(errors))

    signed_payload = build_signed_payload(
        challenge=challenge,
        rejected_alternative=rejected_alternative,
        reason_code=reason_code,
        attested_approver=attested_approver,
    )
    payload_bytes = canonical_json(signed_payload).encode("utf-8")
    span_digest = sha256_prefixed(payload_bytes)

    if attestation_mode == "ssh-sig":
        if key_path is None:
            default_key = Path.home() / ".ssh" / "id_ed25519"
            key_path = default_key
        signature = sign_payload_ssh(payload_bytes, key_path)
        ok, msg = verify_payload_ssh(payload_bytes, signature, signers_path, attested_approver.strip())
        if not ok:
            raise ValueError(f"Self-check signature verification failed: {msg}")
    elif attestation_mode == "dev-hmac":
        secret = hmac_secret if hmac_secret is not None else os.environ.get("CBE_HMAC_SECRET", "")
        signature = sign_payload_hmac(payload_bytes, secret)
    else:
        raise ValueError(f"Unsupported attestation_mode: {attestation_mode}")

    # Mark challenge attested
    challenge["status"] = "attested"
    challenge["attested_at"] = iso_utc()
    challenge["span_digest"] = span_digest
    (cbe_dir(repo_root) / "challenges" / f"{challenge_id}.json").write_text(
        json.dumps(challenge, indent=2) + "\n", encoding="utf-8"
    )

    ledger_entry = append_ledger_entry(
        repo_root=repo_root,
        signed_payload=signed_payload,
        span_digest=span_digest,
        signature=signature,
        attestation_mode=attestation_mode,
    )

    token = {
        "schema": "cbe.v1",
        "challenge_id": challenge_id,
        "span_digest": span_digest,
        "ledger_seq": ledger_entry["seq"],
        "ledger_hash": ledger_entry["record_hash"],
        "action_fingerprint": challenge["action_fingerprint"],
        "trace_id": challenge["trace_id"],
        "diverged_rules": sorted(challenge["diverged_rules"]),
        "expires_at": challenge["expires_at"],
        "attestation_mode": attestation_mode,
        "signed_payload": signed_payload,
        "signature": signature,
        "consumed": False,
        "debounce_key": debounce_key,
    }
    att_dir = cbe_dir(repo_root) / "attestations"
    att_dir.mkdir(parents=True, exist_ok=True)
    fp_hash = challenge["action_fingerprint"].split(":", 1)[-1]
    (att_dir / f"{fp_hash}.json").write_text(json.dumps(token, indent=2) + "\n", encoding="utf-8")

    if debounce_key:
        (att_dir / f"debounce_{debounce_key}.json").write_text(
            json.dumps(token, indent=2) + "\n", encoding="utf-8"
        )

    return token


def verify_and_consume_attestation(
    repo_root: Path,
    action_fingerprint: str,
    trace_id: str,
    diverged_rule_ids: list[str],
    attestation_mode: str = "ssh-sig",
    hmac_secret: str | None = None,
    allow_debounce_key: str | None = None,
    consume: bool = True,
) -> tuple[bool, dict[str, Any] | str]:
    """Verify a matching cryptographic attestation token for this exact action or debounced scope."""
    att_dir = cbe_dir(repo_root) / "attestations"
    fp_hash = action_fingerprint.split(":", 1)[-1]
    exact_path = att_dir / f"{fp_hash}.json"
    token_path: Path | None = None
    is_debounced = False

    if exact_path.is_file():
        token_path = exact_path
    elif allow_debounce_key:
        deb_path = att_dir / f"debounce_{allow_debounce_key}.json"
        if deb_path.is_file():
            token_path = deb_path
            is_debounced = True

    if token_path is None:
        return False, "no matching attestation token"
    if token_path.is_symlink():
        return False, f"refusing symlinked attestation token: {token_path}"

    try:
        token = json.loads(token_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"corrupt attestation token: {exc}"

    if not is_debounced and token.get("consumed"):
        return False, "attestation token already consumed"

    if token.get("trace_id") != trace_id:
        return False, "attestation trace_id mismatch"

    if not is_debounced and token.get("action_fingerprint") != action_fingerprint:
        return False, "attestation action_fingerprint mismatch"

    if sorted(token.get("diverged_rules", [])) != sorted(diverged_rule_ids):
        if not set(diverged_rule_ids).issubset(set(token.get("diverged_rules", []))):
            return False, "attestation does not cover all diverged rules"

    if parse_iso_utc(token["expires_at"]) <= utc_now():
        return False, "attestation token expired"

    signed_payload = token.get("signed_payload")
    if not isinstance(signed_payload, dict):
        return False, "missing signed_payload"

    payload_bytes = canonical_json(signed_payload).encode("utf-8")
    expected_digest = sha256_prefixed(payload_bytes)
    if expected_digest != token.get("span_digest"):
        return False, "span_digest mismatch (payload tampered)"

    token_mode = token.get("attestation_mode", "ssh-sig")
    if attestation_mode == "ssh-sig" and token_mode != "ssh-sig":
        return False, f"policy requires ssh-sig attestation, found {token_mode}"

    signers_path = cbe_dir(repo_root) / "allowed_signers"
    approver = signed_payload.get("attested_approver", "")
    if token_mode == "ssh-sig":
        ok, msg = verify_payload_ssh(
            payload_bytes, token.get("signature", ""), signers_path, approver
        )
    elif token_mode == "dev-hmac":
        secret = hmac_secret if hmac_secret is not None else os.environ.get("CBE_HMAC_SECRET", "")
        ok, msg = verify_payload_hmac(payload_bytes, token.get("signature", ""), secret)
    else:
        return False, f"unknown attestation_mode: {token_mode}"

    if not ok:
        return False, msg

    if consume and not is_debounced:
        token["consumed"] = True
        token["consumed_at"] = iso_utc()
        token_path.write_text(json.dumps(token, indent=2) + "\n", encoding="utf-8")

    return True, token


def verify_ledger(
    repo_root: Path, hmac_secret: str | None = None
) -> tuple[bool, list[str], int]:
    """Verify hash-chain integrity and cryptographic signatures across .cbe/trace_ledger.jsonl."""
    ledger_path = cbe_dir(repo_root) / "trace_ledger.jsonl"
    if ledger_path.is_symlink():
        return False, ["trace_ledger.jsonl must not be a symlink"], 0
    if not ledger_path.is_file():
        return True, [], 0

    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    errors: list[str] = []
    expected_prev = "GENESIS"
    signers_path = cbe_dir(repo_root) / "allowed_signers"

    for idx, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except Exception as exc:
            errors.append(f"line {idx}: invalid JSON ({exc})")
            continue

        if entry.get("seq") != idx:
            errors.append(f"line {idx}: expected seq {idx}, got {entry.get('seq')}")
        if entry.get("prev_hash") != expected_prev:
            errors.append(f"line {idx}: prev_hash mismatch (chain broken)")

        recorded_hash = entry.get("record_hash", "")
        body = {k: v for k, v in entry.items() if k != "record_hash"}
        recomputed_hash = sha256_prefixed(canonical_json(body))
        if recorded_hash != recomputed_hash:
            errors.append(f"line {idx}: record_hash mismatch (tampered entry)")
        expected_prev = recorded_hash

        signed_payload = entry.get("signed_payload")
        if not isinstance(signed_payload, dict):
            errors.append(f"line {idx}: missing signed_payload")
            continue
        payload_bytes = canonical_json(signed_payload).encode("utf-8")
        if sha256_prefixed(payload_bytes) != entry.get("span_digest"):
            errors.append(f"line {idx}: span_digest mismatch")

        mode = entry.get("attestation_mode", "ssh-sig")
        sig = entry.get("signature", "")
        approver = signed_payload.get("attested_approver", "")
        if mode == "ssh-sig":
            ok, msg = verify_payload_ssh(payload_bytes, sig, signers_path, approver)
        elif mode == "dev-hmac":
            secret = hmac_secret if hmac_secret is not None else os.environ.get("CBE_HMAC_SECRET", "")
            ok, msg = verify_payload_hmac(payload_bytes, sig, secret)
        else:
            ok, msg = False, f"unsupported mode {mode}"
        if not ok:
            errors.append(f"line {idx}: cryptographic signature invalid ({msg})")

    return len(errors) == 0, errors, len(lines)
