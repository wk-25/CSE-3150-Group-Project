#include "serial.h"
#include <chrono>

#ifndef _WIN32
    #include <cerrno>
    #include <fcntl.h>
    #include <glob.h>
    #include <sys/select.h>
    #include <termios.h>
    #include <unistd.h>
#endif

static long long nowMs(){
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}
int SerialPort::readLine(std::string& line, int timeoutMs){
    long long deadline = nowMs() + timeoutMs;

    while (true){
        size_t newline = buffer.find('\n');
        if (newline != std::string::npos){
            line = buffer.substr(0, newline);
            buffer.erase(0, newline + 1);
            if(!line.empty() && line.back() == '\r'){
                line.pop_back();
            }
            return 1;
        }
        long long left = deadline - nowMs();
        if (left <= 0){
            return 0;
        }
        if (!readSome(left < 100 ? (int)left : 100)){
            return -1;
        }
    }
}
void SerialPort::clearInput(){
    buffer.clear();
    long long end = nowMs() + 100;
    while (nowMs() < end && readSome(20)){
        buffer.clear();
    }
}
#ifdef _WIN32

bool SerialPort::open(const std::string& portName){
    close();

    std::string path = "\\\\.\\" + portName;
    handle = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE){
        return false;
    }
    DCB dcb = {};
    dcb.DCBlength = sizeof(dcb);
    if (!GetCommState(handle, &dcb)){
        close();
        return false;
    }
    dcb.BaudRate = 115200;
    dcb.ByteSize = 8;
    dcb.Parity = NOPARITY;
    dcb.StopBits = ONESTOPBIT;
    dcb.fBinary = TRUE;
    dcb.fDtrControl = DTR_CONTROL_ENABLE;
    dcb.fRtsControl = RTS_CONTROL_ENABLE;
    dcb.fOutxCtsFlow = FALSE;
    dcb.fOutxDsrFlow = FALSE;
    if (!SetCommState(handle, &dcb)){
        close();
        return false;
    }
    COMMTIMEOUTS timeouts = {};
    timeouts.ReadIntervalTimeout = MAXDWORD;
    timeouts.ReadTotalTimeoutMultiplier = 0;
    timeouts.ReadTotalTimeoutConstant = 0;
    timeouts.WriteTotalTimeoutConstant = 1000;
    SetCommTimeouts(handle, &timeouts);
    buffer.clear();
    return true;
}
void SerialPort::close(){
    if (handle != INVALID_HANDLE_VALUE){
        CloseHandle(handle);
        handle = INVALID_HANDLE_VALUE;
    }
    buffer.clear();
}
bool SerialPort::isOpen() const{
    return handle != INVALID_HANDLE_VALUE;
}
bool SerialPort::writeLine(const std::string& text){
    if (!isOpen()){
        return false;
    }
    std::string data = text + "\n";
    DWORD written = 0;
    if (!WriteFile(handle, data.data(), (DWORD)data.size(), &written, nullptr)){
        return false;
    }
    return written == data.size();
}
bool SerialPort::readSome(int waitMs){
    if (!isOpen()){
        return false;
    }
    long long end = nowMs() + waitMs;
    while (true){
        char chunk[256];
        DWORD got = 0;
        if (!ReadFile(handle, chunk, sizeof(chunk), &got, nullptr)){
            return false;
        }
        if (got > 0){
            buffer.append(chunk, got);
            return true;
        }
        if (nowMs() >= end){
            return true;
        }
        Sleep(5);
    }
}
std::vector<std::string> SerialPort::listPorts(){
    std::vector<std::string> ports;
    char target[256];
    for (int i = 1; i <= 64l; i++){
        std::string name = "COM" + std::to_string(i);
        if (QueryDosDeviceA(name.c_str(), target, sizeof(target)) != 0){
            ports.push_back(name);
        }
    }
    return ports;
}
#else

bool SerialPort::open(const std::string& portName){
    close();
    fd = ::open(portName.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd< 0){
        return false;
    }
    termios settings = {};
    if (tcgetattr(fd, &settings) != 0){
        close();
        return false;
    }
    cfmakeraw(&settings);
    cfsetispeed(&settings, B115200);
    cfsetospeed(&settings, B115200);
    settings.c_cflag |= (CLOCAL | CREAD);
    if (tcsetattr(fd, TCSANOW, &settings) != 0){
        close();
        return false;
    }
    buffer.clear();
    return true;
}
void SerialPort::close(){
    if (fd >= 0){
        ::close(fd);
        fd = -1;
    }
    buffer.clear();
}
bool SerialPort::isOpen() const{
    return fd >= 0;
}
bool SerialPort::writeLine(const std::string& text){
    if (!isOpen()){
        return false;
    }
    std::string data = text + "\n";
    size_t sent = 0;
    while (sent < data.size()){
        ssize_t n = ::write(fd, data.data() + sent, data.size() - sent);
        if (n < 0){
            if (errno == EAGAIN){
                usleep(1000); 
                continue;
            }
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}
bool SerialPort::readSome(int waitMs){
    if (!isOpen()){
        return false;
    }
    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(fd, &readSet);

    timeval wait;
    wait.tv_sec = waitMs / 1000;
    wait.tv_usec = (waitMs % 1000) * 1000;

    int ready = select(fd + 1, &readSet, nullptr, nullptr, &wait);
    if (ready < 0){
        return false;
    }
    if (ready == 0){
        return true;
    }

    char chunk[256];
    ssize_t n = ::read(fd, chunk, sizeof(chunk));
    if (n < 0){
        return errno == EAGAIN;
    }
    if (n == 0){
        return false;
    }
    buffer.append(chunk, (size_t)n);
    return true;
}
std::vector<std::string> SerialPort::listPorts(){
    std::vector<std::string> ports;
    const char* patterns[] = {"/dev/cu.usbmodem*", "/dev/ttyACM*"};
    for (const char* pattern : patterns){
        glob_t found;
        if (glob(pattern, 0, nullptr, &found) == 0){
            for (size_t i = 0; i < found.gl_pathc; i++){
                ports.push_back(found.gl_pathv[i]);
            }
        }
        globfree(&found);
    }
    return ports;
}
#endif