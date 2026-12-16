//For the encryption/decryption of a stored file (used by store_file and load_file in files_api)
//the key comes from DATABASE_KEY, the same variable that opens allura.db
#include <sodium.h>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

using namespace std;

//what a file in data/ looks like: [nonce, 24 bytes][encrypted bytes][tag, 16 bytes]
//nonce: random number used once, so the same file never encrypts to the same bytes twice (not secret)
//tag: checksum only the key can make, so decrypting fails if anything was changed
static const size_t NONCE_SIZE = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
static const size_t TAG_SIZE = crypto_aead_xchacha20poly1305_ietf_ABYTES;
//FileKey = name for a 32 byte array, the type that holds the key
using FileKey = array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>;

//turns DATABASE_KEY into a 32 byte key
static optional<FileKey> make_key() {
    if (sodium_init() < 0) return nullopt;
    const char* secret = getenv("DATABASE_KEY");
    if (!secret || !*secret) return nullopt;

    //must be exactly 16 bytes. DO NOT CHANGE: every stored file would become unreadable
    static const unsigned char SALT[] = "KEY-file-salt-v1";
    static_assert(sizeof(SALT) - 1 == crypto_pwhash_SALTBYTES, "salt must be 16 bytes");

    //Creates the array for the key
    FileKey key;
    if (crypto_pwhash(key.data(), key.size(), secret, strlen(secret), SALT,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
        return nullopt;
    return key;
}

//making the key is slow, do it once per run
static const FileKey* get_key() {
    static optional<FileKey> key;
    if (!key) key = make_key();
    return key ? &*key : nullptr;
}

//ties the encrypted bytes to one owner and one file,
//so swapping files around inside data/ makes decryption fail
static string file_label(uint64_t owner_id, int file_id) {
    return to_string(owner_id) + ":" + to_string(file_id);
}

//below is for encrypting the bytes of the file
//returns nullopt if there is no key
static optional<vector<unsigned char>> encrypt_bytes(const vector<unsigned char>& plain,
                                                     uint64_t owner_id, int file_id) {
    const FileKey* key = get_key();
    if (!key) return nullopt;

    vector<unsigned char> out(NONCE_SIZE + plain.size() + TAG_SIZE);
    randombytes_buf(out.data(), NONCE_SIZE);   //new random nonce for every file
    const string ad = file_label(owner_id, file_id);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.data() + NONCE_SIZE, nullptr, plain.data(), plain.size(),
            reinterpret_cast<const unsigned char*>(ad.data()), ad.size(),
            nullptr, out.data(), key->data()) != 0)
        return nullopt;
    return out;
}


//returns nullopt if the file was changed, belongs to another user/id, or was never encrypted
static optional<vector<unsigned char>> decrypt_bytes(const vector<unsigned char>& stored,
                                                     uint64_t owner_id, int file_id) {
    if (stored.size() < NONCE_SIZE + TAG_SIZE) return nullopt;
    const FileKey* key = get_key();
    if (!key) return nullopt;

    vector<unsigned char> out(stored.size() - NONCE_SIZE - TAG_SIZE);
    const string ad = file_label(owner_id, file_id);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.data(), nullptr, nullptr,
            stored.data() + NONCE_SIZE, stored.size() - NONCE_SIZE,
            reinterpret_cast<const unsigned char*>(ad.data()), ad.size(),
            stored.data(), key->data()) != 0)
        return nullopt;
    return out;
}


