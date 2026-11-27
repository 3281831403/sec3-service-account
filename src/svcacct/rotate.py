"""Credential lifecycle management for service accounts."""

from __future__ import annotations

import hashlib
import threading
from typing import Any

Credential = dict[str, Any]
Store = dict[str, Any]
Policy = dict[str, Any]

# Rotations mutate a check-then-act sequence (detect replay -> demote the
# current generation -> insert the new one).  Serialize that critical section
# process-wide so concurrent identical rotations collapse onto one generation
# instead of racing into two active generations.
_ROTATION_LOCK = threading.RLock()


def _account_state(store: Store, account: str) -> dict[str, Any]:
    return store.setdefault("accounts", {}).setdefault(
        account,
        {"active": None, "generation": 0, "credentials": [], "rotations": []},
    )


def _policy_int(policy: Policy | None, key: str, default: int = 0) -> int:
    try:
        return int((policy or {}).get(key, default) or default)
    except (TypeError, ValueError):
        return default


def check_entropy(credential: Credential, policy: Policy) -> bool:
    """Return whether a credential meets the policy entropy floor."""

    secret = str(credential.get("secret") or "")
    # The byte length is an upper bound on the secret's entropy; count bits and
    # compare against the policy-declared floor (never a hard-coded constant).
    bits = len(secret.encode("utf-8")) * 8
    min_entropy_bits = _policy_int(policy, "min_entropy_bits", 0)
    return bits >= min_entropy_bits


def _require_entropy(entropy: Any, policy: Policy) -> None:
    candidate = {"secret": entropy}
    if not check_entropy(candidate, policy):
        bits = len(str(entropy if entropy is not None else "").encode("utf-8")) * 8
        floor = _policy_int(policy, "min_entropy_bits", 0)
        raise ValueError(
            f"credential entropy too low: approximately {bits} bits, "
            f"policy requires min_entropy_bits={floor}"
        )


def create_credential(
    store: Store,
    account: str,
    entropy: str,
    now: float,
    policy: Policy,
) -> Credential:
    """Create and register a credential for an account."""

    _require_entropy(entropy, policy)

    with _ROTATION_LOCK:
        state = _account_state(store, account)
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
    """Return whether a credential is usable at the given time.

    The overlap window is closed on both endpoints: the credential is usable
    at ``issued_at`` and at ``overlap_until`` itself, and unusable strictly
    after ``overlap_until`` or once retired.
    """

    if credential.get("retired"):
        return False
    if credential.get("status") in ("pending", "retired"):
        return False
    issued_at = credential.get("issued_at")
    if issued_at is not None and now < issued_at:
        return False
    overlap_until = credential.get("overlap_until")
    if overlap_until is not None and now > overlap_until:
        return False
    return True


def _validate_overlap(overlap: float, policy: Policy) -> None:
    cap = (policy or {}).get("max_overlap_seconds")
    if cap is None:
        # The policy validation function is responsible for flagging a missing
        # cap; without a declared cap there is nothing to enforce here.
        return
    try:
        overlap_value = float(overlap)
        cap_value = float(cap)
    except (TypeError, ValueError):
        raise ValueError("overlap and max_overlap_seconds must be numbers") from None
    if overlap_value < 0:
        raise ValueError("overlap must not be negative")
    # "不得超过上限": equality with the cap is still allowed.
    if overlap_value > cap_value:
        raise ValueError(
            f"overlap {overlap_value}s exceeds max_overlap_seconds={cap_value}s"
        )


def _find_replay(
    state: dict[str, Any],
    account: str,
    entropy: str,
    now: float,
    overlap: float,
    idempotency_key: Any,
) -> Credential | None:
    """Return the credential for an already-applied rotation request.

    Explicit idempotency keys take precedence (first write wins).  Without
    one, an identical rotation (same new secret and same issue time for the
    account) is treated as a retry and returns the original generation.
    """

    keys = state.setdefault("idempotency_keys", {})
    if idempotency_key is not None:
        token = f"key:{idempotency_key}"
        existing_id = keys.get(token)
        if existing_id is not None:
            for credential in state["credentials"]:
                if credential.get("id") == existing_id:
                    return credential
        return None

    token = (
        "req:"
        + hashlib.sha256(
            f"{account}\x00{entropy}\x00{now}\x00{overlap}".encode("utf-8")
        ).hexdigest()
    )
    existing_id = keys.get(token)
    if existing_id is not None:
        for credential in state["credentials"]:
            if credential.get("id") == existing_id:
                return credential

    # Fallback for stores/records produced without the key index.
    for credential in reversed(state["credentials"]):
        if (
            credential.get("secret") == entropy
            and credential.get("issued_at") == now
            and credential.get("status") == "active"
        ):
            keys[token] = credential["id"]
            return credential
    return None


def rotate(
    store: Store,
    account: str,
    entropy: str,
    now: float,
    overlap: float,
    policy: Policy,
    actor: str | None = None,
    idempotency_key: Any = None,
    **extra: Any,
) -> Credential:
    """Rotate an account to a new credential.

    The previous active generation enters an ``overlapping`` state until
    ``now + overlap``.  Repeating the same rotation request returns the
    original credential instead of creating another generation.
    """

    if idempotency_key is None:
        idempotency_key = extra.get("key") or extra.get("request_id")
    if actor is None:
        actor = extra.get("operator")
    if actor is None and isinstance(store, dict):
        actor = store.get("actor")

    # Validate the requested new material and overlap before touching state.
    _require_entropy(entropy, policy)
    _validate_overlap(overlap, policy)

    with _ROTATION_LOCK:
        state = _account_state(store, account)

        replay = _find_replay(
            state, account, entropy, now, overlap, idempotency_key
        )
        if replay is not None:
            return replay

        current = state.get("active")
        if current is not None and not current.get("retired", False):
            current["status"] = "overlapping"
            current["overlap_until"] = float(now) + float(overlap)

        generation = int(state.get("generation", 0)) + 1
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

        keys = state.setdefault("idempotency_keys", {})
        keys[
            "req:"
            + hashlib.sha256(
                f"{account}\x00{entropy}\x00{now}\x00{overlap}".encode("utf-8")
            ).hexdigest()
        ] = credential["id"]
        if idempotency_key is not None:
            keys[f"key:{idempotency_key}"] = credential["id"]

        record_rotation(store, account, actor, now)
        return credential


def retire(store: Store, account: str, now: float) -> int:
    """Retire credentials whose overlap window has elapsed."""

    with _ROTATION_LOCK:
        state = _account_state(store, account)
        retired_count = 0
        for credential in state["credentials"]:
            if credential.get("retired"):
                continue
            overlap_until = credential.get("overlap_until")
            # Strict comparison: overlap_until itself is still inside the
            # inclusive overlap window; only instants after it are "elapsed".
            if overlap_until is not None and now > overlap_until:
                credential["retired"] = True
                credential["status"] = "retired"
                retired_count += 1
        return retired_count


def record_rotation(
    store: Store,
    account: str,
    actor: str | None,
    now: float | None,
) -> dict[str, Any]:
    """Append an audit record for a rotation."""

    state = _account_state(store, account)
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
    """Return every problem that prevents safe rotation under this policy."""

    issues: list[str] = []

    min_entropy_bits = (policy or {}).get("min_entropy_bits")
    if min_entropy_bits is None:
        issues.append("min_entropy_bits must be declared")
    else:
        try:
            if int(min_entropy_bits) <= 0:
                issues.append("min_entropy_bits must be positive")
        except (TypeError, ValueError):
            issues.append("min_entropy_bits must be a positive integer")

    max_overlap_seconds = (policy or {}).get("max_overlap_seconds")
    if max_overlap_seconds is None:
        issues.append("max_overlap_seconds must be declared")
    else:
        try:
            if float(max_overlap_seconds) <= 0:
                issues.append("max_overlap_seconds must be positive")
        except (TypeError, ValueError):
            issues.append("max_overlap_seconds must be a positive number")

    if not (policy or {}).get("require_audit", False):
        issues.append("require_audit must be enabled")

    return issues


def rotate_batch(
    requests: list[dict[str, Any]],
    store: Store,
    now: float,
    policy: Policy | None = None,
) -> dict[str, Credential]:
    """Rotate several accounts in one operation.

    Every request uses its own entropy material and account state; no
    credential is ever shared or reused between accounts.  An explicit
    ``policy`` argument overrides the policy stored on the store; requests may
    still carry their own per-request policy.
    """

    results: dict[str, Credential] = {}
    default_policy = policy or (store or {}).get("policy") or {}
    for request in requests:
        account = request["account"]
        request_policy = request.get("policy") or default_policy
        overlap = request.get("overlap", 0)
        entropy = request.get("entropy", request.get("secret"))
        results[account] = rotate(
            store,
            account,
            entropy,
            now,
            overlap,
            request_policy,
            actor=request.get("actor"),
            idempotency_key=request.get("idempotency_key"),
        )
    return results
