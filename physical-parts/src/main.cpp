#include <Arduino.h>
#include <ArduinoJson.h>
#include <Adafruit_Fingerprint.h>

Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial2);

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n\nESP32 Fingerprint + ArduinoJsonn Test");

    finger.begin(57600);
    if (finger.verifyPassword()){
        Serial.println("Found fingerprint sensor!");
    } else{
        Serial.println("Did not find fingerprint sensor : (");
    }
}

void loop() {
    JsonDocument doc;
    doc["device"] = "ESP32";
    doc["sensor"] = "fingerprint_sensor";
    doc["status"] = finger.verifyPassword() ? "connected" : "error";
    doc["uptime_ms"] = millis();

    serializeJson(doc, Serial);
    Serial.println();
    delay(500);

}