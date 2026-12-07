#include <Arduino.h>
#include <ArduinoJson.h>
#include <Adafruit_Fingerprint.h>

Adafruit_Fingerprint finger = Adafruit_Fingerprint(&Serial0);

//TIME TO SCAN FINGERPRINT (10 sec)
const unsigned long FINGER_TIMEOUT_MS = 10000;
bool sensorFound = false;

// JSONS
void sendJson(JsonDocument& doc){
    serializeJson(doc, Serial);
    Serial.println();
}

void sendPrompt(const char* msg){
    JsonDocument doc;
    doc["event"] = "prompt";
    doc["msg"] = msg;
    sendJson(doc);
}

void SendError(const char* msg){
    JsonDocument doc;
    doc["event"] = "error";
    doc["msg"] = msg;
    sendJson(doc);
}
// EVENTS
bool checkSensor(){
    bool wasFound = sensorFound;
    sensorFound = finger.verifyPassword();

    if (sensorFound && !wasFound){
        finger.getParameters();
    }
    return sensorFound;
}
bool WaitForFinger(){
    unsigned long start = millis();
    while (millis() - start < FINGER_TIMEOUT_MS){
        if (finger.getImage() == FINGERPRINT_OK){
            return true;
        }
        delay(50);
    }
    return false;
}

bool WaitForFingerRemove(){
    unsigned long start = millis();
    while (millis() - start < FINGER_TIMEOUT_MS){
        //Case for if no image read
        if (finger.getImage() == FINGERPRINT_NOFINGER){
            return true;
        }
        delay(90);
    }
    return false;
}

//MAKES SURE THAT THE ID IS A REAL SLOT NUMBER
bool isValidID(int id){
    return id >= 1 && id <= finger.capacity;
}

// PROMPTS
void addFinger(int id){
    if(!isValidID(id)){
        SendError("invalid id");
        return;
    }
    if(finger.loadModel(id) != FINGERPRINT_OK){
        SendError("empty slot");
        return;
    }
    //Cases with first finger addition
    sendPrompt("place finger");
    if (!WaitForFinger()){
        SendError("timeout");
        return;
    }
    if (finger.image2Tz(1) != FINGERPRINT_OK){
        SendError("image sucks"); 
        return;
    }
    sendPrompt("remove finger");
    if (!WaitForFingerRemove()){
        SendError("timeout");
        return;
    }
    //Finger addition failure -> retry
    sendPrompt("place finger again");
    if (!WaitForFinger()){
        SendError("timeout");
        return;
    }
    if (finger.image2Tz(2) != FINGERPRINT_OK){
        SendError("image sucks"); 
        return;
    }
    //Scan Test
    if (finger.createModel() != FINGERPRINT_OK){
        SendError("prints did not match");
        return;
    }
    //Failure to store fingerprint ID
    if (finger.storeModel(id) != FINGERPRINT_OK){
        SendError("failure to store");
        return;
    }
    //SUCCESSFUL ADDITION JSON RETURN
    JsonDocument doc;
    doc["event"] = "create";
    doc["id"] = id;
    sendJson(doc);
}

void checkFinger(){
    sendPrompt("place finger");
    if (!WaitForFinger()){
        SendError("timeout");
        return;
    }
    if (finger.image2Tz(1) != FINGERPRINT_OK){
        SendError("image sucks"); 
        return;
    }
    //RESULTING "PIN"/ FINGERPRINT 
    uint8_t result = finger.fingerSearch();

    JsonDocument doc;
    if (result == FINGERPRINT_OK){
        doc["event"] = "matching print";
        doc["id"] = finger.fingerID;
        //CONFIDENCE THAT IT IS CORRECT
        doc["confidence"] = finger.confidence;
    }
    else if (result == FINGERPRINT_NOTFOUND){
        doc["event"] = "no match";
    }
    else{
        doc["event"] = "error";
        doc["msg"] = "failure";
    }
    sendJson(doc);
}

void deleteFinger(int id) {
    //DELETE FUNCTION FOR MEMORY SPACE
    if (!isValidID(id)){
        SendError("invalid id");
        return;
    }
    if (finger.deleteModel(id) != FINGERPRINT_OK){
        SendError("deletion failure");
        return;
    }

    JsonDocument doc;
    doc["event"] = "deleted";
    doc["id"] = id;
    sendJson(doc);
}

void sendStatus(){
    //STATUS SENT TO SQL TO TELL DB
    JsonDocument doc;
    doc["event"] = "status";
    if (finger.verifyPassword()){
        finger.getTemplateCount();
        doc["sensor"] = "connected";
        doc["stored"] = finger.templateCount;
        doc["capacity"] = finger.capacity;
    }
    else{
        doc["sensor"] = "not found";
    }
    doc["runtime_ms"] = millis();
    sendJson(doc);
}
//Handles all the commands that are put in the JSON
void Commands(String line){
    JsonDocument doc;
    if (deserializeJson(doc, line)){
        SendError("invalid json");
        return;
    }

    String cmd = doc["cmd"] | "";
    int id = doc["id"] | 0;

    if (cmd == "status"){
        sendStatus();
    }
    else if (!checkSensor()){
        SendError("sensor not found");
        return;
    }
    else if (cmd == "create"){
        addFinger(id);
    }
    else if (cmd == "check"){
        checkFinger();
    }
    else if (cmd == "delete"){
        deleteFinger(id);
    }
    else{
        SendError("unknown");
    }
}

//BASIC ARDUINO EXECUTION FUNCTIONS
void setup() {
    Serial.begin(115200);
    delay(500);

    finger.begin(57600);
    sensorFound = finger.verifyPassword();
    if (sensorFound){
        finger.getParameters();
    }

    JsonDocument doc;
    doc["event"] = "ready";
    if (sensorFound){
        doc["sensor"] = "connected";
    }
    else{
        doc["sensor"] = "not found";
    } 
    sendJson(doc);
}
String inputLine = "";

void loop() {
    while (Serial.available()){
        char c = Serial.read();
        if (c == '\n') {
            inputLine.trim();
            if (inputLine.length() > 0){
                Commands(inputLine);
            }
            inputLine = "";
        }
        else if (inputLine.length() < 200){
            inputLine += c;
        }
    }
}