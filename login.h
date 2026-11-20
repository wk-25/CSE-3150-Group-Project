#pragma once

enum class Result {
    Success,
    PasswordError,
    LogInError,
    SystemError
};

Result checkLogin(const char* user, const char* pass){
    return Result::LogInError;
}

Result checkPassword(const char* pass){
    return Result::PasswordError;
}

Result checkSystem(){
    return Result::SystemError;
}  

//THIS IS INCOMPLETE AND PROBABLY WRONG. DO NOT REFERENCE THIS.
