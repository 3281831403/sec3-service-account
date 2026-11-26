from svcacct.rotate import (
    check_entropy,
    check_overlap,
    create_credential,
    rotate,
    rotate_batch,
)


def test_create_credential_rejects_weak_secret(store, policy):
    rejected = False
    try:
        create_credential(store, "svc-weak", "password", 1_700_000_000.0, policy)
    except ValueError:
        rejected = True

    assert rejected, "weak credential must be rejected"


def test_check_entropy_enforces_policy_floor(policy):
    weak = {
        "account": "svc-weak",
        "secret": "password",
        "status": "active",
    }

    assert check_entropy(weak, policy) is False


def test_rotate_opens_overlap_for_previous_credential(store, policy):
    old = create_credential(
        store,
        "svc-a",
        "0123456789abcdef" * 4,
        1_700_000_000.0,
        policy,
    )

    new = rotate(
        store,
        "svc-a",
        "fedcba9876543210" * 4,
        1_700_000_010.0,
        60,
        policy,
    )

    assert new["id"] != old["id"]
    assert old["status"] == "overlapping"
    assert old["overlap_until"] == 1_700_000_070.0
    assert new["status"] == "active"


def test_check_overlap_includes_endpoint(policy):
    credential = {
        "account": "svc-a",
        "secret": "0123456789abcdef" * 4,
        "issued_at": 1_700_000_000.0,
        "overlap_until": 1_700_000_060.0,
        "retired": False,
        "status": "overlapping",
    }

    assert check_overlap(credential, 1_700_000_000.0) is True
    assert check_overlap(credential, 1_700_000_060.0) is True


def test_rotate_batch_does_not_reuse_credentials(store):
    requests = [
        {
            "account": "svc-a",
            "entropy": "0123456789abcdef" * 4,
            "overlap": 30,
        },
        {
            "account": "svc-b",
            "entropy": "fedcba9876543210" * 4,
            "overlap": 30,
        },
    ]

    results = rotate_batch(requests, store, 1_700_000_000.0)

    assert set(results) == {"svc-a", "svc-b"}
    assert results["svc-a"]["secret"] == "0123456789abcdef" * 4
    assert results["svc-b"]["secret"] == "fedcba9876543210" * 4