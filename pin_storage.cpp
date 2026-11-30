// THIS WILL BE WHERE ALL THE SQL ACTIONS OCCUR. MY AUTH FILE CALLS THIS FILE.

#include "login.h"
#include "storage.h"
#include <cstdlib>
#include <cstring>
#include <sodium.h>
#include <sqlite3.h>

static sqlite3* sqlptr = nullptr;

LogInResult OpenDB(const std::string& filename){

    int sodiumResult = sodium_init();
    if(sodiumResult < 0){
        return LogInResult::SysCryptoLibFail;
    }

    const char* dbKey = std::getenv("DATABASE_KEY");
    if(dbKey == nullptr){
        return LogInResult::SysKeyNotSet;
    }
    if(strlen(dbKey) == 0){
        return LogInResult::SysKeyNotSet;
    }

    int result = sqlite3_open(filename.c_str(), &sqlptr);
    if(result != SQLITE_OK){
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_key(sqlptr, dbKey, static_cast<int>(strlen(dbKey)));
    if(result != SQLITE_OK){
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_exec(sqlptr, "SELECT COUNT(*) FROM sqlite_master", nullptr, nullptr, nullptr);
    if(result != SQLITE_OK){
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_exec(sqlptr, "CREATE TABLE IF NOT EXISTS "  
        "passwords(userid integer PRIMARY KEY, users text NOT NULL, hashed_pass text NOT NULL, "
        "failed_attempts integer NOT NULL DEFAULT 0)", nullptr, nullptr, nullptr);
    if(result != SQLITE_OK){
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    return LogInResult::Success;
}

LogInResult CloseDB(){
    if(sqlptr != nullptr){
        sqlite3_close(sqlptr);
    }
    sqlptr = nullptr;
    return LogInResult::Success;
}
