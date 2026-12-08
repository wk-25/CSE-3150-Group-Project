#include "read.h"
#include <iostream>

void showPrompt(const std::string& msg){
    std::cout << " >> " << msg << std::endl;
}
int main(){
    FingerReader reader;

    std::cout <<"Looking for the fingerprint reader. . " << std::endl;
    if (!reader.connect()){
        std::cout << "Reader was not found" << std::endl;
        return 1;
    }
    std::cout << "Found it on " << reader.portName() << std::endl;

    while (true){
        std::cout << "\n1) status 2) enroll 3) check 4) delete 5) quit\nChoice: ";
        int choice = 0;
        if(!(std::cin >> choice) || choice == 5){
            break;
        }
        json reply;
        if (choice == 1){
            reply = reader.status();
        }
        else if (choice == 2 || choice == 4){
            int id = 0;
            std::cout << "Slot id: ";
            std::cin >> id;
            reply = (choice == 2) ? reader.enroll(id, showPrompt) : reader.remove(id);
        }
        else if (choice == 3){
            reply = reader.check(showPrompt);
        }
        else{
            continue;
        }
        std::cout << "Board replied: " << reply.dump() << std::endl;

        if (!reader.isConnected()){
            std::cout << "Lost the reader, searching again . . " << std::endl;
            if (!reader.connect()){
                std::cout << "Still not found." << std::endl;
            }
        }
    }
    return 0;
}