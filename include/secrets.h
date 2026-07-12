#pragma once

// Development defaults — copy secrets.example.h and replace before deploying.

#define WIFI_SSID "YOUR_WIFI_SSID"
#define WIFI_PASS "YOUR_WIFI_PASSWORD"

// RFC 6238 test secret "JBSWY3DPEHPK3PXP" -> bytes for Hello!......
static uint8_t TOTP_SECRET[] = {
    0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad,
    0xbe, 0xef
};
static const size_t TOTP_SECRET_LEN = sizeof(TOTP_SECRET);