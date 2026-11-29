"""Cost-bounded password hashing in the bcrypt encoded-string style.

The tag is derived by an iterated BLAKE2b chain whose iteration count is
``2 ** cost``; the full sixteen-byte salt is absorbed on every round and the
encoded form is canonical (bcrypt alphabet, two-digit cost, no padding).
"""

from __future__ import annotations

import hashlib
import hmac
import re

_ERROR = "invalid bcrypt params"
_COST_MIN = 4
_COST_MAX = 31
_PASSWORD_MIN = 1
_PASSWORD_MAX = 72
_SALT_BYTES = 16
_TAG_BYTES = 23
_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_INDEX = {char: index for index, char in enumerate(_ALPHABET)}
_SALT_CHARS = 22
_TAG_CHARS = 31
_VERSION = "2b"
_COST_FIELD = re.compile(r"^(0[4-9]|[12][0-9]|3[01])$")
_FIELD = re.compile(r"^[./A-Za-z0-9]+$")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_cost(cost):
    """Return True only for an integer cost from four through thirty-one."""
    if not _is_int(cost):
        return False
    return _COST_MIN <= cost <= _COST_MAX


def check_password(password):
    """Return True only for a byte password of one to seventy-two bytes."""
    if not isinstance(password, (bytes, bytearray)):
        return False
    return _PASSWORD_MIN <= len(password) <= _PASSWORD_MAX


def _encode(raw):
    """Encode raw bytes with the bcrypt Base64 variant, without padding."""
    out = []
    for start in range(0, len(raw), 3):
        chunk = raw[start:start + 3]
        value = 0
        for byte in chunk:
            value = (value << 8) | byte
        value <<= 8 * (3 - len(chunk))
        count = 4 if len(chunk) == 3 else (3 if len(chunk) == 2 else 2)
        for step in range(count):
            shift = 18 - 6 * step
            out.append(_ALPHABET[(value >> shift) & 0x3F])
    return "".join(out)


def _decode(text, size):
    """Decode exactly ``size`` bytes from a bcrypt-Base64 field.

    Raises ValueError for non-alphabet characters, too few characters, or
    non-zero unused tail bits.
    """
    if not isinstance(text, str) or not text:
        raise ValueError(_ERROR)
    if any(char not in _INDEX for char in text):
        raise ValueError(_ERROR)
    if len(text) * 6 < size * 8:
        raise ValueError(_ERROR)
    value = 0
    for char in text:
        value = (value << 6) | _INDEX[char]
    unused = len(text) * 6 - size * 8
    if value & ((1 << unused) - 1):
        raise ValueError(_ERROR)
    value >>= unused
    return value.to_bytes(size, "big")


def derive(password, salt, cost):
    """Derive the raw twenty-three byte tag.

    Runs exactly ``2 ** cost`` rounds; the full sixteen-byte salt is mixed
    into the state on every round. Passwords longer than seventy-two bytes
    are rejected, never truncated or padded.
    """
    if not check_cost(cost):
        raise ValueError(_ERROR)
    if not check_password(password):
        raise ValueError(_ERROR)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != _SALT_BYTES:
        raise ValueError(_ERROR)
    raw_salt = bytes(salt)
    raw_password = bytes(password)
    state = hashlib.sha512(
        b"bcrypt-lite$" + raw_salt + raw_password + bytes([cost])
    ).digest()
    for _ in range(1 << cost):
        state = hashlib.blake2b(state + raw_salt, digest_size=64).digest()
    out = bytearray()
    while len(out) < _TAG_BYTES:
        out += hashlib.blake2b(
            state + len(out).to_bytes(1, "big"), digest_size=32
        ).digest()
    return bytes(out[:_TAG_BYTES])


def hash_password(password, salt, cost):
    """Return the canonical encoded string."""
    tag = derive(password, salt, cost)
    return "$2b${:02d}${}{}".format(cost, _encode(bytes(salt)), _encode(tag))


def parse_encoded(encoded):
    """Split a canonical encoded string or raise ValueError."""
    if not isinstance(encoded, str):
        raise ValueError(_ERROR)
    # Exactly four segments: empty leading segment, version, cost, body.
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "":
        raise ValueError(_ERROR)
    if parts[1] != _VERSION:
        raise ValueError(_ERROR)
    if not _COST_FIELD.match(parts[2]):
        raise ValueError(_ERROR)
    body = parts[3]
    if len(body) != _SALT_CHARS + _TAG_CHARS:
        raise ValueError(_ERROR)
    salt_field = body[:_SALT_CHARS]
    tag_field = body[_SALT_CHARS:]
    if not _FIELD.match(salt_field) or not _FIELD.match(tag_field):
        raise ValueError(_ERROR)
    salt = _decode(salt_field, _SALT_BYTES)
    tag = _decode(tag_field, _TAG_BYTES)
    cost = int(parts[2])
    if not check_cost(cost):
        raise ValueError(_ERROR)
    # Only the unique canonical encoding is acceptable: this rejects non-zero
    # unused tail bits and any alternate spelling of the same bytes.
    if _encode(salt) != salt_field or _encode(tag) != tag_field:
        raise ValueError(_ERROR)
    return {"cost": cost, "salt": salt, "tag": tag}


def verify_password(password, encoded):
    """Return True when the password reproduces the encoded tag.

    Re-derives with the cost stored in the record and compares in constant
    time. Any unparseable record yields False; there is no default-cost
    fallback.
    """
    if not check_password(password):
        return False
    try:
        parsed = parse_encoded(encoded)
    except (ValueError, TypeError):
        return False
    expected = derive(bytes(password), parsed["salt"], parsed["cost"])
    return hmac.compare_digest(expected, parsed["tag"])
