#include <sqlite3.h>
#include "file_encrypt.cpp"
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include "storage.h"
#include "login.h"

using namespace std;

//the bytes of each file live at data/<file_id>; the id comes from SQLite,
//so the path never contains anything the user typed
static const filesystem::path DATA_DIR = "data";

//holds some basic data for the file listing
//needs to be the same in the newui
struct FileInfo {
    int id;
    string name;
    string type;
    size_t size;
};

//returns the path for different files
//optional allows us the flexibility of either having or not having a value
static optional<string> get_path(sqlite3* db, uint64_t owner_id, int file_id) {
    sqlite3_stmt* st;
    if (sqlite3_prepare_v2(db,
            "SELECT file_path FROM files WHERE file_id = ? AND owner_id = ?;",
            -1, &st, nullptr) != SQLITE_OK)
        return nullopt;
    sqlite3_bind_int(st, 1, file_id);
    sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(owner_id));

    optional<string> path;
    if (sqlite3_step(st) == SQLITE_ROW) {
        auto p = sqlite3_column_text(st, 0);
        if (p) path = reinterpret_cast<const char*>(p);
    }
    sqlite3_finalize(st);
    return path;
}

//helper function for storing files in database
optional<int> insert_file(sqlite3* db, uint64_t owner_id, const string& file_name, const string& file_type, size_t file_size, const string& file_path){
    
    sqlite3_stmt* st;
    if (sqlite3_prepare_v2(db, "INSERT INTO files (owner_id, file_name, file_type, file_size, file_path) VALUES(?,?,?,?,?);", -1, &st, nullptr) != SQLITE_OK) return nullopt;
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(owner_id));
    sqlite3_bind_text(st, 2, file_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, file_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, static_cast<sqlite3_int64>(file_size));
    sqlite3_bind_text(st, 5, file_path.c_str(), -1, SQLITE_TRANSIENT);
    //gets sqlite code
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    //uses sqlite code from rc to verify that the insertion worked correctly
    if (rc != SQLITE_DONE) return nullopt;
    return static_cast<int>(sqlite3_last_insert_rowid(db));

}

//fills in the path once the id is known
static bool update_path(sqlite3* db, int file_id, const string& path) {
    sqlite3_stmt* st;
    if (sqlite3_prepare_v2(db, "UPDATE files SET file_path = ? WHERE file_id = ?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, file_id);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

//Function to store files, if a file directory does not exist, the function will create one
optional<int> store_file(sqlite3* db, uint64_t owner_id, const string& file_name, const string& file_type, const vector<unsigned char>& data) {
    error_code ec;
    //creates the directory to insert the data
    filesystem::create_directories(DATA_DIR, ec);
    if (ec) return nullopt;

    //SAVEPOINT works whether or not the caller already has a transaction open
    //if update is called and fails, transaction goes back to insert file
    sqlite3_exec(db, "SAVEPOINT store_file;", nullptr, nullptr, nullptr);
    auto undo = [&] { sqlite3_exec(db, "ROLLBACK TO store_file; RELEASE store_file;", nullptr, nullptr, nullptr); };

    //file_path is NOT NULL but depends on the id, so insert with an empty path first
    auto id = insert_file(db, owner_id, file_name, file_type, data.size(), "");
    if (!id) { undo(); return nullopt; }

    //only encrypted bytes ever touch the disk (file_size above stays the real size)
    const auto sealed = encrypt_bytes(data, owner_id, *id);
    if (!sealed) { undo(); return nullopt; }

    //path for the file
    string path = (DATA_DIR / to_string(*id)).string();
    ofstream out(path, ios::binary);
    //writes data to the file
    out.write(reinterpret_cast<const char*>(sealed->data()), static_cast<streamsize>(sealed->size()));
    out.close();
    if (!out || !update_path(db, *id, path)) {
        filesystem::remove(path, ec);
        undo();
        return nullopt;
    }

    if (sqlite3_exec(db, "RELEASE store_file;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        filesystem::remove(path, ec);
        undo();
        return nullopt;
    }
    return id;

}

//Loads the bytes of the file, frontend will be used to display this
//char vector is used so we get the bytes
std::optional<vector<unsigned char>> load_file(sqlite3* db, uint64_t owner_id,
                                           const int file_id) {
    auto path = get_path(db, owner_id, file_id);
    if (!path) return std::nullopt;

    ifstream in(*path, std::ios::binary);
    if (!in) return nullopt;
    const std::vector<unsigned char> sealed(std::istreambuf_iterator<char>(in), {});
    return decrypt_bytes(sealed, owner_id, file_id);
}

//Returns a list of files belonging to a user
vector<FileInfo> list_files(sqlite3* db, uint64_t owner_id){

    vector<FileInfo> files;
    sqlite3_stmt* st;
    if (sqlite3_prepare_v2(db, "SELECT file_id, file_name, file_type, file_size FROM files WHERE owner_id = ?;", -1, &st, nullptr)) return files;
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(owner_id));

    while (sqlite3_step(st) == SQLITE_ROW){
        
        files.push_back({
        sqlite3_column_int(st, 0),
        string(reinterpret_cast<const char*>(sqlite3_column_text(st, 1))),
        string(reinterpret_cast<const char*>(sqlite3_column_text(st, 2))),
        static_cast<size_t>(sqlite3_column_int64(st, 3))
});
    }
    sqlite3_finalize(st);
    return files;
}

//Deletes a file in the database
//parameters are the database, the current user's id, and the id of the file
bool delete_file(sqlite3* db, uint64_t owner_id, const int file_id){
    auto path = get_path(db, owner_id, file_id);
    if (!path) return false;

    sqlite3_stmt* st;
    if( sqlite3_prepare_v2(db, "DELETE FROM files WHERE file_id = ? AND owner_id = ?;", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, file_id);
    sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(owner_id));
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return false;

    error_code ec;
    filesystem::remove(*path, ec);
    return true;

}

//total bytes one user has stored (for the quota check)
size_t bytes_used(sqlite3* db, uint64_t owner_id){
    sqlite3_stmt* st;
    if (sqlite3_prepare_v2(db, "SELECT COALESCE(SUM(file_size), 0) FROM files WHERE owner_id = ?;", -1, &st, nullptr) != SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(owner_id));
    size_t total = 0;
    if (sqlite3_step(st) == SQLITE_ROW) total = static_cast<size_t>(sqlite3_column_int64(st, 0));
    sqlite3_finalize(st);
    return total;
}