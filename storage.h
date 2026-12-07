// HEADER FILE FOR PIN STORAGE.

#pragma once
#include <string>
#include "login.h"

// HEADER FILE NOW COMPLETED

LogInResult insertUser(const std::string& username, const std::string& hash, int& userid);

LogInResult findUser(const std::string& username, int& userid, std::string& hash, int& failCount);

LogInResult updateFailCount(int userid, int failCount);