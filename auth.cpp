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
