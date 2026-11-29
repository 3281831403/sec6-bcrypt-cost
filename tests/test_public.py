"""Public contract tests for bcrypt-style cost handling."""

from __future__ import annotations

import pytest

from bcryptc import check_cost, hash_password, verify_password

PASSWORD = b"correct horse battery staple"
SALT = bytes(range(16))


def test_public_roundtrip_accepts_correct_password() -> None:
    encoded = hash_password(PASSWORD, SALT, 5)
    assert verify_password(PASSWORD, encoded) is True
    assert verify_password(b"wrong password", encoded) is False


def test_public_cost_below_four_is_rejected() -> None:
    assert check_cost(3) is False
    with pytest.raises(ValueError):
        hash_password(PASSWORD, SALT, 3)


def test_public_cost_above_thirty_one_is_rejected() -> None:
    assert check_cost(32) is False
    with pytest.raises(ValueError):
        hash_password(PASSWORD, SALT, 32)


def test_public_encoded_cost_is_two_decimal_digits() -> None:
    encoded = hash_password(PASSWORD, SALT, 4)
    assert encoded.startswith("$2b$04$")
    assert len(encoded) == 60
    assert "=" not in encoded


def test_public_short_salt_is_rejected() -> None:
    with pytest.raises(ValueError):
        hash_password(PASSWORD, b"01234567", 5)
    with pytest.raises(ValueError):
        hash_password(PASSWORD, bytes(17), 5)