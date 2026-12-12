// THIS WILL BE WHERE ALL THE SQL ACTIONS OCCUR. MY AUTH FILE CALLS THIS FILE.

#include "login.h"
#include "storage.h"
#include <cstdlib>
#include <cstring>
#include <sodium.h>
#include <sqlite3.h>

// DB handling functions THIS FILE NOW COMPLETED !!
//adding some comments for clarity bc ik this all looks coocoo

static sqlite3* sqlptr = nullptr; // DB pointer

LogInResult OpenDB(const std::string& filename){ 

    int sodiumResult = sodium_init(); //initialize sodium library
    if(sodiumResult < 0){ // failed to init sodium check
        return LogInResult::SysCryptoLibFail;
    }

    const char* dbKey = std::getenv("DATABASE_KEY"); // get DB key from env, THIS IS UNIVERSAL FOR OUR SQL (i think?)
    if(dbKey == nullptr){ // no key set check
        return LogInResult::SysKeyNotSet;
    }
    if(strlen(dbKey) == 0){ // empty key check
        return LogInResult::SysKeyNotSet;
    }

    int result = sqlite3_open(filename.c_str(), &sqlptr); // open DB
    if(result != SQLITE_OK){ // failed to open DB check
        sqlite3_close(sqlptr); // close on fail
        sqlptr = nullptr; // reset pointer on fail
        return LogInResult::SysDatabaseError; 
    }

    result = sqlite3_key(sqlptr, dbKey, static_cast<int>(strlen(dbKey))); // set key
    if(result != SQLITE_OK){ // failed to set key check
        sqlite3_close(sqlptr); // close on fail
        sqlptr = nullptr; // reset pointer
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_exec(sqlptr, "SELECT COUNT(*) FROM sqlite_master", nullptr, nullptr, nullptr); // test DB
    if(result != SQLITE_OK){ // failed test
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_exec(sqlptr, "CREATE TABLE IF NOT EXISTS "  
        "passwords(userid integer PRIMARY KEY, users text NOT NULL, hashed_pass text NOT NULL, "
        "failed_attempts integer NOT NULL DEFAULT 0)", nullptr, nullptr, nullptr); // create table if not exists
    if(result != SQLITE_OK){ // failed to create table check
        sqlite3_close(sqlptr); // close on fail
        sqlptr = nullptr; // reset pointer
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_exec(sqlptr, "CREATE UNIQUE INDEX IF NOT EXISTS unique_users ON passwords(users)", nullptr, nullptr, nullptr);
    if(result != SQLITE_OK){
        sqlite3_close(sqlptr);
        sqlptr = nullptr;
        return LogInResult::SysDatabaseError;
    }

    return LogInResult::Success; // success
}

LogInResult CloseDB(){ // close DB if open
    if(sqlptr != nullptr){
        sqlite3_close(sqlptr);
    }
    sqlptr = nullptr;
    return LogInResult::Success;
}

LogInResult insertUser(const std::string& username, const std::string& hash, int& userid){ // insert user function
    if(sqlptr == nullptr){ // DB not open check
        return LogInResult::SysDatabaseError;
    }
    sqlite3_stmt* statement = nullptr; // prepare statement
    int result = sqlite3_prepare_v2(sqlptr, "INSERT INTO passwords (users, hashed_pass) "
        "VALUES (?, ?);", -1, &statement, nullptr); // prepare insert
    
    if(result != SQLITE_OK){ // failed to prepare statement check
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_bind_text(statement, 1, username.c_str(), -1, SQLITE_TRANSIENT); // bind username (handle ?s)
    if(result != SQLITE_OK){
        sqlite3_finalize(statement); // cleanup on fail
        return LogInResult::SysDatabaseError;
    }
    
    result = sqlite3_bind_text(statement, 2, hash.c_str(), -1, SQLITE_TRANSIENT); // bind hash
    if(result != SQLITE_OK){
        sqlite3_finalize(statement); // cleanup on fail
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_step(statement); // execute insert
    sqlite3_finalize(statement); // cleanup
    if(result != SQLITE_DONE){ // check insert success
        return LogInResult::SysDatabaseError;
    }

    userid = static_cast<int>(sqlite3_last_insert_rowid(sqlptr)); // get last ID (have to static cast because it returns a type sqlite3_int64)

    return LogInResult::Success;
}

LogInResult findUser(const std::string& username, int& userid, std::string& hash, int& failCount){ // find user
    if(sqlptr == nullptr){
        return LogInResult::SysDatabaseError;
    }
    sqlite3_stmt* statement = nullptr; // prepare statement
    int result = sqlite3_prepare_v2(sqlptr, "SELECT userid, hashed_pass, failed_attempts FROM passwords WHERE users = ?", -1, &statement, nullptr);
    if(result != SQLITE_OK){ // failed to prepare check
        return LogInResult::SysDatabaseError;
    }
    result = sqlite3_bind_text(statement, 1, username.c_str(), -1, SQLITE_TRANSIENT); // bind username
    if(result != SQLITE_OK){
        sqlite3_finalize(statement);
        return LogInResult::SysDatabaseError;
    }
    result = sqlite3_step(statement); // execute query
    if(result == SQLITE_ROW){
        userid = sqlite3_column_int(statement, 0); // get id
        hash = reinterpret_cast<const char*>(sqlite3_column_text(statement, 1)); // get hash
        failCount = sqlite3_column_int(statement, 2); // get fail count
        sqlite3_finalize(statement);
        return LogInResult::Success;
    }
    if(result == SQLITE_DONE){ // no rows found check
        sqlite3_finalize(statement);
        return LogInResult::LogUserNotFound;
    }

    sqlite3_finalize(statement); // cleanup
    return LogInResult::SysDatabaseError;
}

LogInResult updateFailCount(int userid, int failCount){ // update fail count
    if(sqlptr == nullptr){
        return LogInResult::SysDatabaseError;
    }

    sqlite3_stmt* statement = nullptr; // prepare statement
    int result = sqlite3_prepare_v2(sqlptr, "UPDATE passwords SET failed_attempts = ? WHERE userid = ?", -1, &statement, nullptr);
    if(result != SQLITE_OK){
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_bind_int(statement, 1, failCount); // bind fail count
    if(result != SQLITE_OK){
        sqlite3_finalize(statement);
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_bind_int(statement, 2, userid); // bind userid
    if(result != SQLITE_OK){
        sqlite3_finalize(statement);
        return LogInResult::SysDatabaseError;
    }

    result = sqlite3_step(statement); // execute update
    sqlite3_finalize(statement);
    if(result != SQLITE_DONE){ // check update success
        return LogInResult::SysDatabaseError;
    }
    return LogInResult::Success;
}

LogInResult GetUserID(const std::string& user, int& userid){ //ger userid for given username
    int fail = 0;
    std::string hash;

    LogInResult result = findUser(user, userid, hash, fail);

    if(result == LogInResult::LogUserNotFound){
        return LogInResult::LogUserNotFound;
    }

    if(result == LogInResult::SysDatabaseError){
        return LogInResult::SysDatabaseError;
    }

    return LogInResult::Success;
}