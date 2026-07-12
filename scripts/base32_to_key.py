#!/usr/bin/env python3
"""Convert a Base32 TOTP secret (Google Authenticator) to a C byte array."""

import base64
import re
import sys

BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def decode_base32_secret(secret: str) -> bytes:
    cleaned = re.sub(r"[^A-Z2-7]", "", secret.upper())
    if not cleaned:
        raise ValueError("Secret is empty after removing spaces/dashes")

    padding = (-len(cleaned)) % 8
    padded = cleaned + ("=" * padding)
    return base64.b32decode(padded, casefold=True)


def to_c_array(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 8):
        chunk = data[i : i + 8]
        hexes = ", ".join(f"0x{b:02x}" for b in chunk)
        lines.append(f"    {hexes}")
    return ",\n".join(lines)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python base32_to_key.py <BASE32_SECRET>")
        print("Example: python base32_to_key.py JBSWY3DPEHPK3PXP")
        return 1

    secret = sys.argv[1]
    try:
        key = decode_base32_secret(secret)
    except Exception as exc:
        print(f"Error decoding secret: {exc}")
        return 1

    print("// Paste into include/secrets.h")
    print("static const uint8_t TOTP_SECRET[] = {")
    print(to_c_array(key) + ",")
    print("};")
    print(f"static const size_t TOTP_SECRET_LEN = {len(key)};")
    print()
    print(f"// {len(key)} bytes decoded from: {secret}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())