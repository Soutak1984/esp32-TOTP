/**
 * ESP32 TOTP Relay
 *
 * Validates Google Authenticator (RFC 6238) codes and controls a relay.
 * Uses the same TOTP library as https://github.com/hpsaturn/esp32_potp
 *
 * Wiring:
 *   Relay IN  -> GPIO 26 (active HIGH; use LOW-active module if needed)
 *   Relay VCC -> 5V (or 3.3V for 3.3V modules)
 *   Relay GND -> GND
 */

#include <Arduino.h>
#include <WebServer.h>
#include <WiFi.h>
#include <time.h>

#include "TOTP.h"
#include "secrets.h"

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

static const int RELAY_PIN = 26;
static const bool RELAY_ACTIVE_HIGH = true;

static const uint32_t RELAY_ON_MS = 5000;
static const int TOTP_WINDOW_STEPS = 1;
static const int MAX_FAILED_ATTEMPTS = 5;
static const uint32_t LOCKOUT_MS = 60000;

static const char *NTP_SERVER_1 = "pool.ntp.org";
static const char *NTP_SERVER_2 = "time.nist.gov";
static const char *TIMEZONE = "UTC0";

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

TOTP totp(TOTP_SECRET, TOTP_SECRET_LEN);
WebServer server(80);

bool relayOn = false;
uint32_t relayOffAt = 0;
bool timeSynced = false;

int failedAttempts = 0;
uint32_t lockoutUntil = 0;
long lastAcceptedStep = -1;

String serialBuffer;

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

void setRelay(bool on) {
  relayOn = on;
  digitalWrite(RELAY_PIN, (RELAY_ACTIVE_HIGH ? on : !on) ? HIGH : LOW);
}

void activateRelay() {
  setRelay(true);
  relayOffAt = millis() + RELAY_ON_MS;
  Serial.printf("Relay ON for %lu ms\n", static_cast<unsigned long>(RELAY_ON_MS));
}

void serviceRelay() {
  if (relayOn && millis() >= relayOffAt) {
    setRelay(false);
    Serial.println("Relay OFF (auto)");
  }
}

// ---------------------------------------------------------------------------
// Time / NTP
// ---------------------------------------------------------------------------

bool waitForTimeSync() {
  configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2);
  setenv("TZ", TIMEZONE, 1);
  tzset();

  Serial.print("Syncing time");
  for (int i = 0; i < 30; i++) {
    time_t now = time(nullptr);
    if (now > 1600000000) {
      timeSynced = true;
      Serial.println(" OK");
      struct tm timeinfo;
      localtime_r(&now, &timeinfo);
      char buf[32];
      strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &timeinfo);
      Serial.printf("Current time: %s\n", buf);
      return true;
    }
    Serial.print(".");
    delay(500);
  }

  Serial.println(" FAILED");
  return false;
}

// ---------------------------------------------------------------------------
// TOTP verification
// ---------------------------------------------------------------------------

bool isLockedOut() {
  return failedAttempts >= MAX_FAILED_ATTEMPTS && millis() < lockoutUntil;
}

uint32_t lockoutRemainingSec() {
  if (!isLockedOut()) return 0;
  return (lockoutUntil - millis() + 999) / 1000;
}

bool verifyTotp(const String &code) {
  if (code.length() != 6) return false;
  for (unsigned int i = 0; i < 6; i++) {
    if (!isDigit(code[i])) return false;
  }

  if (!timeSynced) return false;

  time_t now = time(nullptr);
  long currentStep = now / 30;

  for (int offset = -TOTP_WINDOW_STEPS; offset <= TOTP_WINDOW_STEPS; offset++) {
    long step = currentStep + offset;
    char *expected = totp.getCodeFromSteps(step);

    if (code == expected) {
      if (step == lastAcceptedStep) {
        Serial.println("TOTP replay rejected");
        return false;
      }
      lastAcceptedStep = step;
      failedAttempts = 0;
      return true;
    }
  }

  failedAttempts++;
  if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
    lockoutUntil = millis() + LOCKOUT_MS;
    Serial.printf("Locked out for %lu s\n", static_cast<unsigned long>(LOCKOUT_MS / 1000));
  }
  return false;
}

// ---------------------------------------------------------------------------
// Web UI
// ---------------------------------------------------------------------------

String htmlPage(const String &message = "", bool isError = false) {
  String statusColor = relayOn ? "#22c55e" : "#64748b";
  String statusText = relayOn ? "ON" : "OFF";
  String msgBlock = "";

  if (message.length() > 0) {
    String color = isError ? "#ef4444" : "#22c55e";
    msgBlock = "<p style=\"color:" + color + ";font-weight:600\">" + message + "</p>";
  }

  String lockoutNote = "";
  if (isLockedOut()) {
    lockoutNote = "<p style=\"color:#ef4444\">Too many failures. Try again in " +
                  String(lockoutRemainingSec()) + "s.</p>";
  }

  String timeNote = timeSynced
                        ? "<p style=\"color:#64748b;font-size:0.85rem\">Time synced via NTP</p>"
                        : "<p style=\"color:#ef4444;font-size:0.85rem\">Time not synced — codes will not work</p>";

  return R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TOTP Relay</title>
  <style>
    * { box-sizing: border-box; }
    body {
      font-family: system-ui, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1rem;
    }
    .card {
      background: #1e293b;
      border-radius: 12px;
      padding: 2rem;
      width: 100%;
      max-width: 360px;
      box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    }
    h1 { margin: 0 0 0.25rem; font-size: 1.4rem; }
    .status {
      display: inline-block;
      padding: 0.25rem 0.75rem;
      border-radius: 999px;
      font-size: 0.85rem;
      font-weight: 600;
      background: )rawliteral" +
         statusColor + R"rawliteral(;
      color: #fff;
      margin-bottom: 1.5rem;
    }
    label { display: block; margin-bottom: 0.5rem; font-size: 0.9rem; color: #94a3b8; }
    input {
      width: 100%;
      font-size: 1.5rem;
      letter-spacing: 0.4rem;
      text-align: center;
      padding: 0.75rem;
      border: 2px solid #334155;
      border-radius: 8px;
      background: #0f172a;
      color: #e2e8f0;
      margin-bottom: 1rem;
    }
    input:focus { outline: none; border-color: #3b82f6; }
    button {
      width: 100%;
      padding: 0.85rem;
      font-size: 1rem;
      font-weight: 600;
      background: #3b82f6;
      color: #fff;
      border: none;
      border-radius: 8px;
      cursor: pointer;
    }
    button:hover { background: #2563eb; }
    button:disabled { background: #475569; cursor: not-allowed; }
  </style>
</head>
<body>
  <div class="card">
    <h1>TOTP Relay</h1>
    <div class="status">Relay: )rawliteral" +
         statusText + R"rawliteral(</div>
    )rawliteral" +
         msgBlock + lockoutNote + timeNote + R"rawliteral(
    <form method="POST" action="/verify">
      <label for="code">Google Authenticator code</label>
      <input type="text" id="code" name="code" inputmode="numeric"
             pattern="[0-9]{6}" maxlength="6" placeholder="000000"
             autocomplete="one-time-code" required )rawliteral" +
         (isLockedOut() ? "disabled" : "") + R"rawliteral(>
      <button type="submit" )rawliteral" +
         (isLockedOut() ? "disabled" : "") + R"rawliteral(>Unlock Relay</button>
    </form>
  </div>
</body>
</html>
)rawliteral";
}

void handleRoot() {
  server.send(200, "text/html", htmlPage());
}

void handleVerify() {
  if (isLockedOut()) {
    server.send(200, "text/html",
                htmlPage("Too many failed attempts. Wait " + String(lockoutRemainingSec()) + "s.", true));
    return;
  }

  if (!server.hasArg("code")) {
    server.send(400, "text/html", htmlPage("Missing code.", true));
    return;
  }

  String code = server.arg("code");
  code.trim();

  if (verifyTotp(code)) {
    activateRelay();
    server.send(200, "text/html", htmlPage("Code accepted — relay ON for " + String(RELAY_ON_MS / 1000) + "s."));
    Serial.println("Web: valid TOTP, relay activated");
  } else {
    String msg = timeSynced ? "Invalid code." : "Invalid code (or time not synced).";
    if (failedAttempts > 0 && failedAttempts < MAX_FAILED_ATTEMPTS) {
      msg += " " + String(MAX_FAILED_ATTEMPTS - failedAttempts) + " attempts left.";
    }
    server.send(200, "text/html", htmlPage(msg, true));
    Serial.println("Web: invalid TOTP");
  }
}

void handleStatus() {
  String json = "{\"relay\":\"" + String(relayOn ? "on" : "off") +
                "\",\"time_synced\":" + String(timeSynced ? "true" : "false") +
                ",\"locked_out\":" + String(isLockedOut() ? "true" : "false") + "}";
  server.send(200, "application/json", json);
}

void handleNotFound() {
  server.send(404, "text/plain", "Not found");
}

// ---------------------------------------------------------------------------
// Serial fallback — type 6 digits + Enter in Serial Monitor
// ---------------------------------------------------------------------------

void handleSerialInput() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (serialBuffer.length() == 0) continue;

      if (isLockedOut()) {
        Serial.printf("Locked out. Wait %lu s.\n", static_cast<unsigned long>(lockoutRemainingSec()));
      } else if (verifyTotp(serialBuffer)) {
        activateRelay();
        Serial.println("Serial: valid TOTP, relay activated");
      } else {
        Serial.println("Serial: invalid TOTP");
      }
      serialBuffer = "";
    } else if (isDigit(c) && serialBuffer.length() < 6) {
      serialBuffer += c;
      if (serialBuffer.length() == 6) {
        if (isLockedOut()) {
          Serial.printf("Locked out. Wait %lu s.\n", static_cast<unsigned long>(lockoutRemainingSec()));
        } else if (verifyTotp(serialBuffer)) {
          activateRelay();
          Serial.println("Serial: valid TOTP, relay activated");
        } else {
          Serial.println("Serial: invalid TOTP");
        }
        serialBuffer = "";
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Setup / loop
// ---------------------------------------------------------------------------

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println("=== ESP32 TOTP Relay ===");

  pinMode(RELAY_PIN, OUTPUT);
  setRelay(false);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.printf("Connecting to %s", WIFI_SSID);

  uint32_t start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 20000) {
    Serial.print(".");
    delay(300);
  }
  Serial.println();

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi failed. Restarting in 10s...");
    delay(10000);
    ESP.restart();
  }

  Serial.print("WiFi OK — IP: ");
  Serial.println(WiFi.localIP());

  waitForTimeSync();

  server.on("/", HTTP_GET, handleRoot);
  server.on("/verify", HTTP_POST, handleVerify);
  server.on("/status", HTTP_GET, handleStatus);
  server.onNotFound(handleNotFound);
  server.begin();

  Serial.println("Web UI: http://" + WiFi.localIP().toString());
  Serial.println("Serial: enter 6-digit code to activate relay");
}

void loop() {
  server.handleClient();
  serviceRelay();
  handleSerialInput();
}