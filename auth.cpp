#include "login.h"
#include "storage.h"
#include <string>
#include <cctype>
#include <sodium.h>
using namespace std;

// AUTH.CPP COMPLETED WOOHOO

LogInResult CheckPassword(const std::string& pass) { // check basic rules
    if(pass.length() < 8) { // too short
        return LogInResult::PassTooShort;  
    }

    int caps = 0; // count caps
    for(char c : pass) if((isupper((unsigned char)c))) { 
        caps++;
    }
    if(caps == 0) { 
        return LogInResult::PassCapLetterMiss; 
    }

    int specials = 0; // count special chars
    for(char c : pass) if((ispunct((unsigned char)c))) {
        specials++;
    }
    if(specials == 0) {
        return LogInResult::PassSpecialCharMiss;
    }

    return LogInResult::Success;
}

LogInResult Hash_Pass(const std::string& pass, std::string& hashOut){ // hash password

    char hash[crypto_pwhash_STRBYTES]; // buffer for hash
    if (crypto_pwhash_str( // hash it
        hash,
        pass.c_str(),
        pass.length(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE
    ) != 0){
        return LogInResult::SysPinHashFail;
    }
    hashOut = string(hash); // set output
    return LogInResult::Success;

}

LogInResult Verify_Pass(const std::string& pass, const std::string& hash_pass){ // verify password

    if (crypto_pwhash_str_verify( // verify hash against pass
        hash_pass.c_str(),
        pass.c_str(),
        pass.length()
    ) == 0){
        return LogInResult::Success;
    }
    else { // wrong password
        return LogInResult::LogPassWrong;
    }
}

LogInResult CreateNewAccount(const std::string& user, const std::string& pass, int& userid){ // create account
    string hash;

    LogInResult result = CheckPassword(pass); // check rules
    if(result != LogInResult::Success){
        return result;
    }
    
    result = Hash_Pass(pass, hash); // hash password
    if(result != LogInResult::Success){
         return result;
    }
    
    return insertUser(user, hash, userid); // insert user to DB
}

LogInResult CheckLogin(const std::string& user, const std::string& pass, int& userid){ // check login
    string hash;
    int failCount = 0;
    
    LogInResult result = findUser(user, userid, hash, failCount); // find user
    if(result != LogInResult::Success){
        return result;
    }

    if(failCount >= 3){ // too many fails
        return LogInResult::LogAccountLocked;
    }

    result = Verify_Pass(pass, hash); // verify password
    if(result != LogInResult::Success){
        updateFailCount(userid, (failCount+1));
        return LogInResult::LogPassWrong;
    }

    updateFailCount(userid, 0); // reset on success
    return LogInResult::Success;
}