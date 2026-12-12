#pragma once

#include "serial.h"
#include <nlohmann/json.hpp>
#include <functional>
#include <string>

using json = nlohmann::json;

using PromptCallBack = std::function<void(const std::string& msg)>;

class FingerReader {
public:
    bool connect();
    bool isConnected() const{
        return port.isOpen();
    }
    std::string portName() const{
        return name;
    }
    void disconnect();

    json status();
    json enroll(int id, PromptCallBack onPrompt);
    json check(PromptCallBack onPrompt);
    json remove(int id);
    json sendCommand(const json& command, PromptCallBack onPrompt, int timeoutMs);

private:
    bool tryPort(const std::string& portToTry);
    SerialPort port;
    std::string name;
};