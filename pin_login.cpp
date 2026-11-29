//BTW IF U FORGET THIS IS THE OLD CPP FILE IM USING FOR REFERENCE, ITLL BE DELETED AFTER MY FILES R COMPLETE.

#include <iostream>
#include <string>
#include <cctype>
#include <sodium.h>
#include <stdexcept>
#include <fstream>
using namespace std;

bool Validate_Pin(std::string pin){

    int length = pin.length();
    if (length != 4){
        cout << "sorry we cant make that ur pin, your pin has to be 4 numbers long, try again" << endl;
        return 0;
    }

    if (pin[0]==pin[1] && pin[1]==pin[2] && pin[2]==pin[3]){
        cout << "sorry we cant make that ur pin, all 4 numbers can not be the same, try again" << endl;
        return 0;
    }

    for (int i = 0; i <= 3; i++){
        int curr = pin[i];
        bool check = isdigit(curr);
        if (check != 0){
            continue;
        }
        else {
            cout << "sorry we cant make that ur pin, it has to be 4 numbers each 0-9, try again" << endl;
            return 0;
        }
    }
    return 1;
}

string Hash_Pin(std::string pin){

    char hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(
        hash,
        pin.c_str(),
        pin.length(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE
    ) != 0){
        throw runtime_error("PIN hashing failed");
    }
    return string(hash);

}

void Save_Info(std::string username, std::string hash_pin){
    
    ofstream file("users.txt", ios::app);

    if (!file.is_open()) {
    cout << "Error opening users.txt" << endl;
    return;
    }

    file << username << "|" << hash_pin << endl;
    file.close();

}

string Find_User(std::string username){
    
    ifstream file("users.txt");

    string line;
    while(getline(file, line)){
        size_t position = line.find("|");

        if (position == string::npos) {
            continue;
        }

        string saved_username = line.substr(0, position);
        
        if (saved_username == username){
            string saved_hash = line.substr(position + 1);
            return saved_hash;
        }
    
    }

    return "";
}

bool Verify_Pin(std::string pin, std::string hash_pin){

    if (crypto_pwhash_str_verify(
        hash_pin.c_str(),
        pin.c_str(),
        pin.length()
    ) == 0){
        return 1;
    }
    else {
        return 0;
    }
}

int main(){

    int sodiumn = sodium_init();
    if (sodiumn < 0){
        cout << "sodium initialization failed" << endl;
        return 1;
    }

    string username;
    string new_acc_trigger = "new";

    cout << "hello! type your username here for log in (if youre new pls type new to set up an acc): ";
    cin >> username;

    if (username == new_acc_trigger){
        cout << "welcome! please set ur new username: ";
        cin >> username;
        cout << "please set your pin (make sure it is 4 numbers each 0-9, all 4 numbers can not be the same): ";
        string pin;
        cin >> pin;

        bool valid = Validate_Pin(pin);
        
        while(valid != 1){
            cout << "please set your pin (make sure it is 4 numbers each 0-9, all 4 numbers can not be the same): ";
            cin >> pin;
            valid = Validate_Pin(pin);
        }

        
        string hashed_pin = Hash_Pin(pin);
        Save_Info(username, hashed_pin);
        cout << "your account is now set up, please restart the program to log in!" << endl;
        return 0;
    }

    string hash_pin = Find_User(username);

    if (hash_pin.empty()) {
        cout << "User not found." << endl;
        return 1;
    }

    cout << "please enter your pin: " << endl;
    string pin;
    cin >> pin;
    int match = Verify_Pin(pin, hash_pin);

    int i = 0;
    while (match == 0){
        cout << "sorry that pin is not correct. this is your " << i+1 << "/3 attempt at log in." << endl;
        cout << "please enter your pin: " << endl;
        cin >> pin;
        match = Verify_Pin(pin, hash_pin);
        i++;
        
        if (i == 3){
            cout << "too many failed log in attempts. terminating session." << endl;
            return 0;
        }
    }

    cout << "Welcome " << username << "! Successful login!" << endl;
    return 0;
}