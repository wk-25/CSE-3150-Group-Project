#pragma once
#include <string>

enum class LogInResult {
    Success,
    PassTooShort,
    PassCapLetterMiss,
    PassSpecialCharMiss,
    LogUserNotFound,
    LogPassWrong,
    LogAccountLocked,
    SysKeyNotSet,
    SysDatabaseError,
    SysPinHashFail,
    SysCryptoLibFail
};

LogInResult CheckLogin(const std::string& user, const std::string& pass, int& userid);

LogInResult CheckPassword(const std::string& pass);

LogInResult OpenDB(const std::string& filename);

LogInResult CloseDB();

LogInResult CreateNewAccount(const std::string& user, const std::string& pass, int& userid);

LogInResult GetUserID(const std::string& user, int& userid);