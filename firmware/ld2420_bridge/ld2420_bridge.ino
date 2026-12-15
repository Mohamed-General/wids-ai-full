// LD2420 <-> USB UART bridge for the wids-ai human-presence radar.
//
// The ESP32 does no processing: it copies bytes between UART0 (the CP210x USB
// bridge) and UART2 (the radar), both at 256000 8N1. The PC then speaks the
// LD2420 protocol directly (radar/protocol.py), so all parsing, debouncing and
// logging lives in Python where it can be tested.
//
// Wiring (LD2420 5V module -> ESP32 DevKit):
//   LD2420 VCC  -> 5V (VIN)
//   LD2420 GND  -> GND
//   LD2420 TX   -> GPIO16  (ESP32 RX2)
//   LD2420 RX   -> GPIO17  (ESP32 TX2)
//
// Build and flash with arduino-cli (ESP32 core installed):
//   arduino-cli compile --fqbn esp32:esp32:esp32 firmware/ld2420_bridge
//   arduino-cli upload  --fqbn esp32:esp32:esp32 -p COM17 firmware/ld2420_bridge
// Or open the sketch in the Arduino IDE, select "ESP32 Dev Module" and upload.
//
// IMPORTANT: do not print anything to Serial. UART0 carries the radar stream at
// 256000 baud, so a single Serial.print() corrupts frames on the host side.
// The onboard LED is the only status indicator.

#include <Arduino.h>

namespace {
constexpr uint32_t RADAR_BAUD = 256000;
constexpr int RADAR_RX_PIN = 16;  // ESP32 RX2 <- LD2420 TX
constexpr int RADAR_TX_PIN = 17;  // ESP32 TX2 -> LD2420 RX
constexpr int LED_PIN = 2;
}  // namespace

void setup() {
  Serial.begin(RADAR_BAUD);
  Serial2.begin(RADAR_BAUD, SERIAL_8N1, RADAR_RX_PIN, RADAR_TX_PIN);

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, HIGH);  // bridge is up
}

void loop() {
  // Byte-at-a-time copy keeps latency low and memory flat.
  while (Serial.available() > 0) {
    Serial2.write(static_cast<uint8_t>(Serial.read()));
  }
  while (Serial2.available() > 0) {
    Serial.write(static_cast<uint8_t>(Serial2.read()));
  }
}
