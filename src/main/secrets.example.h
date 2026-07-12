#pragma once

// Copy this file to secrets.h and fill in your values.
// secrets.h is gitignored — never commit WiFi credentials or TOTP keys.

#define WIFI_SSID "YOUR_WIFI_SSID"
#define WIFI_PASS "YOUR_WIFI_PASSWORD"

// TOTP secret as raw bytes (use scripts/base32_to_key.py to convert from
// the Base32 secret shown in Google Authenticator setup).
// Example below matches secret "JBSWY3DPEHPK3PXP" (RFC 6238 test vector).
static uint8_t TOTP_SECRET[] = {
    0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad,
    0xbe, 0xef
};
static const size_t TOTP_SECRET_LEN = sizeof(TOTP_SECRET);