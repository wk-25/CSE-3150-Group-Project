#pragma once

#include <string>
#include <vector>

#ifdef _WIN32
    #include <windows.h>
#endif

class SerialPort{
public:
    SerialPort() = default;
    ~SerialPort(){ close(); }

    SerialPort(const SerialPort&) = delete;
    SerialPort& operator=(const SerialPort&) = delete; //SINGLETON YAY

    bool open(const std::string& portName);

    void close();
    bool isOpen() const;
    bool writeLine(const std::string& text);

    int readLine(std::string& line, int timeoutMs);
    void clearInput();

    static std::vector<std::string> listPorts();

private:
    bool readSome(int waitMs);
    std::string buffer;
#ifdef _WIN32
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif
};