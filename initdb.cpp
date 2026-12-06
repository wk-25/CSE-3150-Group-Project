#include <sqlite3.h>
#include <iostream>

//This will be used to create the tables
sqlite3* initdb(){
    //initialize bridge as pointer of sqlite type (doesn't point to anything here)
    sqlite3* bridge = nullptr;

    //checks if we are not able to access database
    //If we can, then the bridge points to the sql database
    if (sqlite3_open("data.sqlite", &bridge) != SQLITE_OK) {
        std::cerr << "Can't open database: " << sqlite3_errmsg(bridge) << "\n";
        sqlite3_close(bridge);
        return nullptr;
    }
    //add in for database reset check
    //if reset_db

    const char* table = R"(
    CREATE TABLE IF NOT EXISTS files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER, --id of logged in user
    file_name TEXT NOT NULL, --name of the file that user picked
    file_type TEXT NOT NULL, --type of file
    file_size INTEGER,
    file_path TEXT NOT NULL
    );
    )";

    //makes the table
    //could add a legit pointer to last position for error messages
    sqlite3_exec(bridge, table, nullptr, nullptr,nullptr);

    return bridge;

}




