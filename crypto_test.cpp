//IGNORE THIS! It's just a quick test for the encryption
//tests storing + encrypting files without the GUI or the fingerprint reader
//works in its own temporary folder, so it never touches your real files
#include "files_api.cpp"
#include <algorithm>
#include <iostream>

sqlite3* initdb();

static int failed = 0;
static void check(const string& what, bool ok) {
    cout << (ok ? "PASS  " : "FAIL  ") << what << "\n";
    if (!ok) failed++;
}

static vector<unsigned char> read_raw(int id) {
    ifstream in(DATA_DIR / to_string(id), ios::binary);
    return vector<unsigned char>(istreambuf_iterator<char>(in), {});
}

int main() {
    if (!getenv("DATABASE_KEY")) {
        cout << "Set DATABASE_KEY first\n";
        return 1;
    }
    const auto folder = filesystem::temp_directory_path() / ("key_crypto_test_" + to_string(randombytes_random()));
    filesystem::create_directories(folder);
    filesystem::current_path(folder);

    sqlite3* db = initdb();
    if (!db) return 1;

    const string text = "this is my secret text file";
    const vector<unsigned char> original(text.begin(), text.end());

    const auto id = store_file(db, 1, "secret.txt", "text/plain", original);
    check("file is stored", id.has_value());
    if (!id) return 1;

    auto raw = read_raw(*id);
    check("text is not readable on disk", search(raw.begin(), raw.end(), original.begin(), original.end()) == raw.end());
    check("disk copy is 40 bytes bigger (nonce + tag)", raw.size() == original.size() + 40);
    check("owner gets the original back", load_file(db, 1, *id) == original);
    check("another user is refused", !load_file(db, 2, *id));

    //pretend someone edited data.sqlite to give the file to user 2
    sqlite3_exec(db, "UPDATE files SET owner_id = 2;", nullptr, nullptr, nullptr);
    check("changing the owner in the database is refused", !load_file(db, 2, *id));
    sqlite3_exec(db, "UPDATE files SET owner_id = 1;", nullptr, nullptr, nullptr);

    //change one byte of the encrypted file
    raw[30] ^= 1;
    ofstream(DATA_DIR / to_string(*id), ios::binary).write(reinterpret_cast<const char*>(raw.data()), static_cast<streamsize>(raw.size()));
    check("changed file is refused", !load_file(db, 1, *id));

    check("file is deleted", delete_file(db, 1, *id) && !filesystem::exists(DATA_DIR / to_string(*id)));

    sqlite3_close(db);
    cout << (failed ? "\nSOMETHING FAILED\n" : "\nALL PASSED\n") << "Test folder: " << folder.string() << "\n";
    return failed;
}