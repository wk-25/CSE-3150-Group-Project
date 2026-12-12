#include "read.h"
#include <cstdlib>

static const char* CMD_STATUS = "status";
static const char* CMD_ENROLL = "create";
static const char* CMD_CHECK = "check";
static const char* CMD_DELETE = "delete";
static const int QUICK_TIMEOUT_MS = 3000;
static const int FINGER_TIMEOUT_MS = 40000;

static json makeError(const std::string& msg){
    return json{{"event", "error"}, {"msg", msg}};
}

bool FingerReader::tryPort(const std::string& portToTry){
    if (!port.open(portToTry)){
        return false;
    }
    port.clearInput();
    json reply = sendCommand(json{{"cmd", CMD_STATUS}}, nullptr, 1500);
    if (reply.value("event", "") == "status"){
        name = portToTry;
        return true;
    }
    port.close();
    return false;
}
bool FingerReader::connect(){
    disconnect();
    const char* forced = std::getenv("READER_PORT");
    if (forced != nullptr && forced[0] != '\0'){
        return tryPort(forced);
    }
    for (const std::string& candidate : SerialPort::listPorts()){
        if (tryPort(candidate)){
            return true;
        }
    }
    return false;
}
void FingerReader::disconnect(){
    port.close();
    name.clear();
}
json FingerReader::sendCommand(const json& command, PromptCallBack onPrompt, int timeoutMs){
    if (!port.isOpen()){
        return makeError("not_connected");
    }
    if (!port.writeLine(command.dump())){
        disconnect();
        return makeError("disconnected");
    }

    while (true){
        std::string line;
        int result = port.readLine(line, timeoutMs);
        if (result == 0){
            return makeError("no_reply");
        }
        if (result < 0){
            disconnect();
            return makeError("disconnected");
        }
        json reply = json::parse(line, nullptr, false);
        if (reply.is_discarded() || !reply.is_object()){
            continue;
        }
        std::string event = reply.value("event", "");
        if (event == "prompt"){
            if (onPrompt){
                onPrompt(reply.value("msg", ""));
            }
            continue;
        }
        if (event == "ready"){
            continue;
        }
        return reply;
    }
}
json FingerReader::status(){
    return sendCommand(json{{"cmd", CMD_STATUS}}, nullptr, QUICK_TIMEOUT_MS);
}
json FingerReader::enroll(int id, PromptCallBack onPrompt){
    return sendCommand(json{{"cmd", CMD_ENROLL}, {"id", id}}, onPrompt, FINGER_TIMEOUT_MS);
}
json FingerReader::check(PromptCallBack onPrompt){
    return sendCommand(json{{"cmd", CMD_CHECK}}, onPrompt, FINGER_TIMEOUT_MS);
}
json FingerReader::remove(int id){
    return sendCommand(json{{"cmd", CMD_DELETE}, {"id", id}}, nullptr, QUICK_TIMEOUT_MS);
}