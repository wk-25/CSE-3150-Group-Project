#include "login.h"
#include <iostream>
#include <string>
#include <cctype>
#include <sodium.h>
#include <stdexcept>
#include <fstream>
using namespace std;

LogInResult CheckPassword(const std::string& pass) {
    if(pass.length() < 8) {
        return LogInResult::PassTooShort;  
    }

    int caps = 0;
    for(char c : pass) if(isupper(c)) {
        caps++;
    }
    if(caps == 0) { 
        return LogInResult::PassCapLetterMiss; 
    }

    int specials = 0;
    for(char c : pass) if(!ispunct(c)) {
        specials++;
    }
    if(specials == 0) {
        return LogInResult::PassSpecialCharMiss;
    }

    return LogInResult::Success;
};

LogInResult Hash_Pass(const std::string& pass, std::string& hashOut){

    char hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(
        hash,
        pass.c_str(),
        pass.length(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE
    ) != 0){
        return LogInResult::SysPinHashFail;
    }
    hashOut = string(hash);
    return LogInResult::Success;

}

LogInResult Verify_Pass(const std::string& pass, const std::string& hash_pass){

    if (crypto_pwhash_str_verify(
        hash_pass.c_str(),
        pass.c_str(),
        pass.length()
    ) == 0){
        return LogInResult::Success;
    }
    else {
        return LogInResult::LogPassWrong;
    }
}

LogInResult OpenDB(const std::string& filename){
    ifstream f(filename);
    if(!f) return LogInResult::SysDatabaseError;
    return LogInResult::Success;
} //incomplete but going to bed