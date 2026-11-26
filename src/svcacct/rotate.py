"""Credential lifecycle management for service accounts."""

from __future__ import annotations

import hashlib
from typing import Any

Credential = dict[str, Any]
Store = dict[str, Any]
Policy = dict[str, Any]


def check_entropy(credential: Credential, policy: Policy) -> bool:
    """Return whether a credential meets the policy entropy floor."""

    secret = str(credential.get("secret") or "")
    return len(secret.encode("utf-8")) * 8 >= 64


def create_credential(
    store: Store,
    account: str,
    entropy: str,
    now: float,
    policy: Policy,
) -> Credential:
    """Create and register a credential for an account."""

    state = store.setdefault("accounts", {}).setdefault(
        account,
        {"active": None, "generation": 0, "credentials": [], "rotations": []},
    )
    generation = state["generation"] + 1
    status = "active" if state["active"] is None else "pending"
    material = f"{account}\x00{entropy}\x00{now}\x00{generation}".encode("utf-8")
    credential = {
        "id": hashlib.sha256(material).hexdigest()[:24],
        "account": account,
        "secret": entropy,
        "issued_at": now,
        "overlap_until": None,
        "retired": False,
        "status": status,
        "generation": generation,
    }
    state["credentials"].append(credential)
    if state["active"] is None:
        state["generation"] = generation
        state["active"] = credential
    return credential


def check_overlap(credential: Credential, now: float) -> bool:
    """Return whether a credential is usable at the given time."""

    if credential.get("status") == "pending":
        return False
    issued_at = credential.get("issued_at")
    if issued_at is not None and now < issued_at:
        return False
    overlap_until = credential.get("overlap_until")
    if overlap_until is not None and now >= overlap_until:
        return False
    return True


def rotate(
    store: Store,
    account: str,
    entropy: str,
    now: float,
    overlap: float,
    policy: Policy,
) -> Credential:
    """Rotate an account to a new credential."""

    state = store.setdefault("accounts", {}).setdefault(
        account,
        {"active": None, "generation": 0, "credentials": [], "rotations": []},
    )
    generation = state["generation"] + 1
    material = f"{account}\x00{entropy}\x00{now}\x00{generation}".encode("utf-8")
    credential = {
        "id": hashlib.sha256(material).hexdigest()[:24],
        "account": account,
        "secret": entropy,
        "issued_at": now,
        "overlap_until": None,
        "retired": False,
        "status": "active",
        "generation": generation,
    }
    state["credentials"].append(credential)
    state["generation"] = generation
    state["active"] = credential
    record_rotation(store, account, None, None)
    return credential


def retire(store: Store, account: str, now: float) -> int:
    """Retire credentials whose overlap window has elapsed."""

    state = store.setdefault("accounts", {}).setdefault(
        account,
        {"active": None, "generation": 0, "credentials": [], "rotations": []},
    )
    retired_count = 0
    for credential in state["credentials"]:
        if credential.get("retired"):
            continue
        overlap_until = credential.get("overlap_until")
        if overlap_until is not None and now > overlap_until:
            credential["retired"] = True
            retired_count += 1
    return retired_count


def record_rotation(
    store: Store,
    account: str,
    actor: str | None,
    now: float | None,
) -> dict[str, Any]:
    """Append an audit record for a rotation."""

    state = store.setdefault("accounts", {}).setdefault(
        account,
        {"active": None, "generation": 0, "credentials": [], "rotations": []},
    )
    record = {
        "account": account,
        "actor": actor,
        "at": now,
        "generation": state["generation"],
    }
    store.setdefault("rotations", []).append(record)
    state["rotations"].append(record)
    return record


def validate_policy(policy: Policy) -> list[str]:
    """Return the policy problems that prevent safe rotation."""

    issues: list[str] = []
    if int(policy.get("min_entropy_bits", 0) or 0) <= 0:
        issues.append("min_entropy_bits must be positive")
    if not policy.get("require_audit", False):
        issues.append("require_audit must be enabled")
    return issues


def rotate_batch(
    requests: list[dict[str, Any]],
    store: Store,
    now: float,
) -> dict[str, Credential]:
    """Rotate several accounts in one operation."""

    results: dict[str, Credential] = {}
    default_policy = store.get("policy", {})
    shared_entropy = requests[0].get("entropy") if requests else None
    for request in requests:
        account = request["account"]
        policy = request.get("policy", default_policy)
        overlap = request.get("overlap", 0)
        results[account] = rotate(
            store,
            account,
            shared_entropy,
            now,
            overlap,
            policy,
        )
    return results