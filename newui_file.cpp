#include <wx/wx.h>
#include <wx/file.h>
#include <wx/filename.h>
#include <wx/simplebook.h>
#include <wx/secretstore.h>
#include <sqlite3.h>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <utility>
#include <optional>
#include <vector>
#include <cassert>
#include "files_api.cpp"   // the file API: FileInfo, store_file, load_file, list_files, delete_file, bytes_used
                      // it is included here, so do NOT also add api1.cpp to the build command
#include <cstdio>

sqlite3* initdb(); //creates table in data.sqlite

namespace key {
using AccountId = std::uint64_t;
constexpr size_t FileLimit = 25 * 1024 * 1024;
constexpr size_t TotalLimit = 100 * 1024 * 1024;

// wxString <-> UTF-8 std::string, for talking to the file repository
//Since the repo apis use string and wxstring is used here, these functions are how we convert between the two
inline std::string U8(const wxString& s) { return std::string(s.utf8_str().data()); }
inline wxString FromU8(const std::string& s) { return wxString::FromUTF8(s.data(), s.size()); }

wxString NormalizeUsername(wxString name) {
    return name.Trim(true).Trim(false).Lower();
}
wxString UsernameError(const wxString& name) {
    if (name.empty() || name.length() > 32)
        return "Use a username between 1 and 32 characters.";
    for (auto c : name)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return "Use letters, numbers, underscores, or hyphens in your username.";
    return {};
}
wxString PasswordError(const wxString& password) {
    bool capital = false, special = false;
    const wxString punctuation = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    for (auto c : password) {
        capital = capital || (c >= 'A' && c <= 'Z');
        special = special || punctuation.Find(c) != wxNOT_FOUND;
    }
    if (password.length() < 8 || !capital || !special)
        return "Try again: use at least 8 characters, one capital letter (A-Z),\n"
               "and one special character, such as !, @, #, or $.";
    return {};
}
struct StoredFile {
    wxString name;
    std::vector<unsigned char> bytes;
};

struct Account {
    AccountId id;
    wxString username;
    // Temporary memory-only secret. This is NOT a database password hash.
    //changed to standard string
    std::string password;
    bool fingerprintRequested;
};
class AccountStore {
    std::map<AccountId, Account> accounts;
    AccountId nextId = 1;
public:
    bool HasUsername(const wxString& username) const {
        for (const auto& entry : accounts)
            if (entry.second.username == NormalizeUsername(username)) return true;
        return false;
    }
    bool Create(wxString username, const wxString& password, bool fingerprint) {
        username = NormalizeUsername(username);
        if (!UsernameError(username).empty() || !PasswordError(password).empty() || HasUsername(username))
            return false;
        const auto id = nextId++;
        //TODO: refine this later
        //accounts.emplace(id, Account{id, username, wxSecretValue(password), fingerprint});
        accounts.emplace(id, Account{id, username, U8(password), fingerprint});
        return true;
    }
    std::optional<AccountId> Authenticate(const wxString& username, const wxString& password) const {
        //const wxSecretValue candidate(password);
        //EDIT
        const std::string candidate = U8(password);
        for (const auto& entry : accounts)
            if (entry.second.username == NormalizeUsername(username) && entry.second.password == candidate)
                return entry.first;
        return std::nullopt;
    }
    Account& Get(AccountId id) { return accounts.at(id); }
};

class CreateAccountDialog : public wxDialog {
    AccountStore& store;
    wxSimplebook* pages;
    wxTextCtrl *username, *password, *confirmation;
    wxCheckBox* fingerprint;
    wxString chosenUsername;
public:
    wxString CreatedUsername() const { return chosenUsername; }
    CreateAccountDialog(wxWindow* parent, AccountStore& repository)
        : wxDialog(parent, wxID_ANY, "Create your K.E.Y. account", wxDefaultPosition, wxSize(520, 440), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER), store(repository) {
        auto* outer = new wxBoxSizer(wxVERTICAL);
        pages = new wxSimplebook(this);
        auto* first = new wxPanel(pages);
        auto* s = new wxBoxSizer(wxVERTICAL);
        s->Add(new wxStaticText(first, wxID_ANY, "Step 1 — Choose a username"), 0, wxALL, 16);
        s->Add(new wxStaticText(first, wxID_ANY, "1–32 letters, numbers, underscores, or hyphens.\nUsernames are not case-sensitive."), 0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
        username = new wxTextCtrl(first, wxID_ANY);
        s->Add(username, 0, wxEXPAND | wxLEFT | wxRIGHT, 16);
        auto* next = new wxButton(first, wxID_ANY, "Next");
        s->Add(next, 0, wxALL | wxALIGN_RIGHT, 16);
        first->SetSizer(s);
        pages->AddPage(first, "Username");
        auto* second = new wxPanel(pages);
        auto* t = new wxBoxSizer(wxVERTICAL);
        t->Add(new wxStaticText(second, wxID_ANY, "Step 2 — Create your password"), 0, wxALL, 16);
        t->Add(new wxStaticText(second, wxID_ANY, "At least 8 characters, one capital letter (A-Z),\nand one special character (for example ! @ # $)."), 0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
        t->Add(new wxStaticText(second, wxID_ANY, "Password"), 0, wxLEFT, 16);
        password = new wxTextCtrl(second, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD);
        t->Add(password, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);
        t->Add(new wxStaticText(second, wxID_ANY, "Confirm password"), 0, wxLEFT, 16);
        confirmation = new wxTextCtrl(second, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD);
        t->Add(confirmation, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);
        fingerprint = new wxCheckBox(second, wxID_ANY, "I want to set up a fingerprint later");
        t->Add(fingerprint, 0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
        auto* buttons = new wxBoxSizer(wxHORIZONTAL);
        auto* back = new wxButton(second, wxID_ANY, "Back");
        auto* create = new wxButton(second, wxID_ANY, "Create account");
        buttons->Add(back); buttons->AddStretchSpacer(); buttons->Add(create);
        t->Add(buttons, 0, wxEXPAND | wxALL, 16);
        second->SetSizer(t); pages->AddPage(second, "Password");
        outer->Add(pages, 1, wxEXPAND);
        outer->Add(CreateButtonSizer(wxCANCEL), 0, wxALIGN_RIGHT | wxALL, 12);
        SetSizerAndFit(outer); CentreOnParent();
        next->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            chosenUsername = NormalizeUsername(username->GetValue());
            auto error = UsernameError(chosenUsername);
            if (error.empty() && store.HasUsername(chosenUsername)) error = "That username is already taken. Choose another.";
            if (!error.empty()) { wxMessageBox(error, "Check username", wxOK | wxICON_WARNING, this); return; }
            pages->SetSelection(1); password->SetFocus();
        });
        back->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { pages->SetSelection(0); });
        create->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            auto error = PasswordError(password->GetValue());
            if (error.empty() && password->GetValue() != confirmation->GetValue()) error = "Passwords do not match. Try again.";
            if (!error.empty()) {
                wxMessageBox(error, "Check password", wxOK | wxICON_WARNING, this);
                password->Clear(); confirmation->Clear(); password->SetFocus(); return;
            }
            if (!store.Create(chosenUsername, password->GetValue(), fingerprint->GetValue())) {
                wxMessageBox("Unable to create account. Check your username.", "Create account", wxOK | wxICON_WARNING, this); return;
            }
            password->Clear(); confirmation->Clear(); EndModal(wxID_OK);
        });
    }
};

class MainFrame : public wxFrame {
    AccountStore store;
    std::optional<AccountId> currentAccount;
    wxSimplebook* pages;
    wxTextCtrl *username, *password;
    wxButton *homeLogin, *homeCreate;
    wxStaticText *welcome, *fingerprintStatus;
    wxListBox* files;
    sqlite3* filesDb;   // opened by initdb(), closed by MyApp

    //TODO double check line below
    std::vector<FileInfo> shown;   // listbox row -> file id (a row index is not an id)
    Account* Active() { return currentAccount ? &store.Get(*currentAccount) : nullptr; }
    //Refreshes the files the user will see
    void RefreshFiles() {
        files->Clear();
        if (auto* account = Active()){
            shown = list_files(filesDb, account->id);
            for (const auto& file : shown)
                files->Append(FromU8(file.name) + wxString::Format("  (%llu bytes)", static_cast<unsigned long long>(file.size)));
        }
    }
    void ImportFiles() {
        auto* account = Active(); if (!account) return;
        wxFileDialog picker(this, "Store files or pictures", "", "", "All files (*.*)|*.*", wxFD_OPEN | wxFD_FILE_MUST_EXIST | wxFD_MULTIPLE);
        if (picker.ShowModal() != wxID_OK) return;
        wxArrayString paths; picker.GetPaths(paths);
        for (const auto& path : paths) {
            wxFile input(path, wxFile::read);
            const auto length = input.IsOpened() ? input.Length() : wxInvalidOffset;
            if (length < 0 || length > static_cast<wxFileOffset>(FileLimit) ||
                bytes_used(filesDb, account->id) + static_cast<size_t>(length) > TotalLimit) {
                wxMessageBox("Could not import " + wxFileName(path).GetFullName() + "\nLimit: 25 MB per file and 100 MB total per account in this prototype.", "Import failed", wxOK | wxICON_WARNING, this); continue;
            }
             StoredFile file{wxFileName(path).GetFullName(), std::vector<unsigned char>(static_cast<size_t>(length))};
            if (length && input.Read(file.bytes.data(), file.bytes.size()) != static_cast<ssize_t>(file.bytes.size())) {
                wxMessageBox("Could not read the entire file.", "Import failed", wxOK | wxICON_ERROR, this); continue;
            }
            // Files belong to the authenticated account, never a username typed into a path.
            // Duplicate filenames are separate entries and do not overwrite each other.
            if (!store_file(filesDb, account->id, U8(file.name), "application/octet-stream", file.bytes)) {
                wxMessageBox("Could not store " + file.name, "Import failed", wxOK | wxICON_ERROR, this); continue;
            }
            //store_file handles pushing the file into the database in the if statement
            //TODO: update application/octet-stream to a wx guesstype function to get actual file types
        }
        RefreshFiles();
    }
    void ExportFile() {
        auto* account = Active(); const auto index = files->GetSelection();
        if (!account || index == wxNOT_FOUND || static_cast<size_t>(index) >= shown.size()) return;
        const auto& info = shown.at(static_cast<size_t>(index));
        const auto bytes = load_file(filesDb, account->id, info.id);
        if (!bytes) {
            wxMessageBox("Could not load that file.", "Export failed", wxOK | wxICON_ERROR, this);
            return;
        }
        wxFileDialog picker(this, "Save a copy", "", FromU8(info.name), "All files (*.*)|*.*", wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
        if (picker.ShowModal() != wxID_OK) return;
        wxFile output(picker.GetPath(), wxFile::write);
        if (!output.IsOpened() || (!bytes->empty() && output.Write(bytes->data(), bytes->size()) != bytes->size()) || !output.Close())
            wxMessageBox("Could not save the complete file.", "Export failed", wxOK | wxICON_ERROR, this);
    }
public:
    MainFrame(sqlite3* database) : wxFrame(nullptr, wxID_ANY, "K.E.Y. — Keyless Entry for You", wxDefaultPosition, wxSize(740, 560)), filesDb(database) {
        SetMinSize(wxSize(640, 500));
        const wxColour blue(35, 105, 185);
        SetBackgroundColour(blue);
        auto* root = new wxBoxSizer(wxVERTICAL);
        auto* notice = new wxStaticText(this, wxID_ANY, "Prototype: accounts and files reset when you close the app. Files are not encrypted yet.");
        notice->SetForegroundColour(*wxWHITE);
        root->Add(notice, 0, wxALL, 12);
        pages = new wxSimplebook(this);

        auto* home = new wxPanel(pages); home->SetBackgroundColour(blue);
        auto* h = new wxBoxSizer(wxVERTICAL);
        auto* title = new wxStaticText(home, wxID_ANY,
            "Welcome to K.E.Y.\nYour secure and safe storing system.",
            wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        title->SetForegroundColour(*wxWHITE);
        title->SetFont(title->GetFont().Scaled(1.7).Bold());
        h->AddStretchSpacer(1);
        h->Add(title, 0, wxALIGN_CENTER | wxLEFT | wxRIGHT | wxBOTTOM, 18);
        auto* picturePlaceholder = new wxStaticText(home, wxID_ANY, "Picture goes here",
            wxDefaultPosition, wxSize(300, 150), wxALIGN_CENTER);
        picturePlaceholder->SetBackgroundColour(wxColour(220, 235, 250));
        picturePlaceholder->SetForegroundColour(wxColour(35, 65, 100));
        h->Add(picturePlaceholder, 0, wxALIGN_CENTER | wxALL, 12);
        auto* prompt = new wxStaticText(home, wxID_ANY, "I want to...",
            wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        prompt->SetForegroundColour(*wxWHITE);
        h->Add(prompt, 0, wxALIGN_CENTER | wxALL, 12);
        homeCreate = new wxButton(home, wxID_ANY, "Create account");
        homeLogin = new wxButton(home, wxID_ANY, "Log in");
        h->Add(homeCreate, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        h->Add(homeLogin, 0, wxALIGN_CENTER);
        h->AddStretchSpacer(1);
        home->SetSizer(h); pages->AddPage(home, "Home");

        auto* login = new wxPanel(pages); login->SetBackgroundColour(blue);
        auto* l = new wxBoxSizer(wxVERTICAL);
        auto* loginTitle = new wxStaticText(login, wxID_ANY, "Log in", wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        loginTitle->SetForegroundColour(*wxWHITE);
        loginTitle->SetFont(loginTitle->GetFont().Scaled(1.5).Bold());
        l->AddStretchSpacer(1);
        l->Add(loginTitle, 0, wxALIGN_CENTER | wxBOTTOM, 20);
        auto* usernameLabel = new wxStaticText(login, wxID_ANY, "Username");
        usernameLabel->SetForegroundColour(*wxWHITE);
        l->Add(usernameLabel, 0, wxLEFT, 24);
        username = new wxTextCtrl(login, wxID_ANY); l->Add(username, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 24);
        auto* passwordLabel = new wxStaticText(login, wxID_ANY, "Password");
        passwordLabel->SetForegroundColour(*wxWHITE);
        l->Add(passwordLabel, 0, wxLEFT, 24);
        password = new wxTextCtrl(login, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD | wxTE_PROCESS_ENTER);
        l->Add(password, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 24);
        auto* signIn = new wxButton(login, wxID_ANY, "Log in");
        auto* signUp = new wxButton(login, wxID_ANY, "Create account");
        auto* backHome = new wxButton(login, wxID_ANY, "Back");
        l->Add(signIn, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        l->Add(signUp, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        l->Add(backHome, 0, wxALIGN_CENTER);
        l->AddStretchSpacer(1);
        login->SetSizer(l); pages->AddPage(login, "Login");
        auto* dashboard = new wxPanel(pages); auto* d = new wxBoxSizer(wxVERTICAL);
        welcome = new wxStaticText(dashboard, wxID_ANY, "Your files");
        welcome->SetFont(welcome->GetFont().Scaled(1.4).Bold()); d->Add(welcome, 0, wxALL, 16);
        fingerprintStatus = new wxStaticText(dashboard, wxID_ANY, ""); d->Add(fingerprintStatus, 0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
        files = new wxListBox(dashboard, wxID_ANY); d->Add(files, 1, wxEXPAND | wxLEFT | wxRIGHT, 16);
        auto* actions = new wxBoxSizer(wxHORIZONTAL);
        auto* add = new wxButton(dashboard, wxID_ANY, "Store files / pictures");
        auto* save = new wxButton(dashboard, wxID_ANY, "Save selected copy");
        auto* logout = new wxButton(dashboard, wxID_ANY, "Log out");
        actions->Add(add, 0, wxRIGHT, 8); actions->Add(save); actions->AddStretchSpacer(); actions->Add(logout);
        d->Add(actions, 0, wxEXPAND | wxALL, 16); dashboard->SetSizer(d); pages->AddPage(dashboard, "Files");
        root->Add(pages, 1, wxEXPAND); SetSizer(root); Centre();
        pages->SetSelection(0);
        auto authenticate = [this](wxCommandEvent&) {
            //TODO: remove temp debug
            std::fprintf(stderr, "login try: '%s' known=%d\n", U8(NormalizeUsername(username->GetValue())).c_str(), store.HasUsername(username->GetValue()) ? 1 : 0);   // TEMPORARY debug
            currentAccount = store.Authenticate(username->GetValue(), password->GetValue()); password->Clear();
            if (!currentAccount) { wxMessageBox("Incorrect username or password. Try again.", "Login failed", wxOK | wxICON_WARNING, this); password->SetFocus(); return; }
            auto& account = store.Get(*currentAccount);
            welcome->SetLabel("Signed in as " + account.username + " — Your files");
            fingerprintStatus->SetLabel(account.fingerprintRequested ? "Fingerprint setup requested — enrollment is not implemented yet." : "Fingerprint setup not requested.");
            RefreshFiles(); pages->SetSelection(2); Layout();
        };
        signIn->Bind(wxEVT_BUTTON, authenticate); password->Bind(wxEVT_TEXT_ENTER, authenticate);
        homeLogin->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { pages->SetSelection(1); username->SetFocus(); });
        homeCreate->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            CreateAccountDialog dialog(this, store);
            if (dialog.ShowModal() == wxID_OK) {
                username->SetValue(dialog.CreatedUsername());
                pages->SetSelection(1);
                password->SetFocus();
                wxMessageBox("Account created. Log in with your username and password.", "Account created", wxOK | wxICON_INFORMATION, this);
            }
        });
        backHome->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { password->Clear(); pages->SetSelection(0); });
        signUp->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            password->Clear(); CreateAccountDialog dialog(this, store);
            if (dialog.ShowModal() == wxID_OK) {
                username->SetValue(dialog.CreatedUsername());
                wxMessageBox("Account created. Log in with your username and password.", "Account created", wxOK | wxICON_INFORMATION, this);
                password->SetFocus();
            }
        });
        add->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { ImportFiles(); });
        save->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { ExportFile(); });
        logout->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            currentAccount.reset(); files->Clear(); shown.clear(); welcome->SetLabel("Your files"); fingerprintStatus->SetLabel("");
            username->Clear(); password->Clear(); pages->SetSelection(0); username->SetFocus();
        });
        Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent& event) {
            //TODO: we may need to address the comment below mainly the concern of account having the same ids
            //"Closing clears every prototype account.\nStored files stay on disk, and accounts created next time get the same ids, so they will see those files.\nClose anyway?"
            if (event.CanVeto() && wxMessageBox("Closing clears every prototype account and imported file.\nHave you saved any copies you need?", "Close K.E.Y.?", wxYES_NO | wxNO_DEFAULT | wxICON_WARNING, this) != wxYES) { event.Veto(); return; }
            event.Skip();
        });
    }
};
} // namespace key

#ifndef KEY_SELF_TEST
class MyApp : public wxApp {
    //nullptr ensures pointer does not point to a past garbage value
    sqlite3* filesDb = nullptr;
public:
    bool OnInit() override {
        filesDb = initdb();
        if (!filesDb) { wxMessageBox("Could not open the file database.", "K.E.Y.", wxOK | wxICON_ERROR); return false; }
        (new key::MainFrame(filesDb))->Show();
        return true;
    }
    int OnExit() override { sqlite3_close(filesDb); return wxApp::OnExit(); }
};
wxIMPLEMENT_APP(MyApp);
#else

static void TestFileApi() {
    namespace fs = std::filesystem;
    const auto work = fs::temp_directory_path() / "key_files_test";
    fs::remove_all(work);
    fs::create_directories(work);
    fs::current_path(work);   // initdb() uses relative paths: data.sqlite and data/
    int firstAlice = 0;
    const std::uint64_t alice = 1, bob = 2, carol = 3, dave = 4;
    sqlite3* db = initdb();
    assert(db);

    // store + list + load round trip
    const std::vector<unsigned char> png = {1, 2, 3, 4};
    auto a1 = store_file(db, alice, "photo.png", "image/png", png);
    auto a2 = store_file(db, alice, "photo.png", "image/png", {9});   // same name, separate entry
    assert(a1 && a2 && *a1 != *a2);
    firstAlice = *a1;
    auto list = list_files(db, alice);
    assert(list.size() == 2 && list[0].id == *a1 && list[0].size == 4 && list[1].size == 1);
    assert(list[0].name == "photo.png" && list[0].type == "image/png");
    auto got = load_file(db, alice, *a1);
    assert(got && *got == png);
    assert(bytes_used(db, alice) == 5);

    // the file_path column was filled in and points at the bytes
    {
        sqlite3_stmt* q = nullptr;
        const std::string sql = "SELECT file_path FROM files WHERE file_id = " + std::to_string(*a1) + ";";
        assert(sqlite3_prepare_v2(db, sql.c_str(), -1, &q, nullptr) == SQLITE_OK);
        assert(sqlite3_step(q) == SQLITE_ROW);
        const std::string stored = reinterpret_cast<const char*>(sqlite3_column_text(q, 0));
        sqlite3_finalize(q);
        assert(stored == (fs::path("data") / std::to_string(*a1)).string());
        assert(fs::exists(stored));
    }

    // an empty file is a real file, not "not found"
    auto empty = store_file(db, alice, "empty.txt", "text/plain", {});
    assert(empty);
    auto loadedEmpty = load_file(db, alice, *empty);
    assert(loadedEmpty && loadedEmpty->empty());

    // other users can't see, load or delete alice's files
    assert(list_files(db, bob).empty());
    assert(!load_file(db, bob, *a1));
    assert(!delete_file(db, bob, *a1));
    assert(load_file(db, alice, *a1));
    assert(bytes_used(db, bob) == 0);

    // names that look like paths are just text
    auto evil = store_file(db, bob, "../../etc/passwd", "text/plain", {7});
    assert(evil && list_files(db, bob)[0].name == "../../etc/passwd");
    assert(fs::exists(fs::path("data") / std::to_string(*evil)));

    // a row whose file vanished from disk reports "not found", not an empty file
    fs::remove(fs::path("data") / std::to_string(*evil));
    assert(!load_file(db, bob, *evil));
    assert(delete_file(db, bob, *evil));

    // works inside a caller's transaction too
    sqlite3_exec(db, "BEGIN;", nullptr, nullptr, nullptr);
    assert(store_file(db, carol, "n.txt", "text/plain", {5}));
    sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
    assert(list_files(db, carol).size() == 1);

    // owner ids are 64-bit: a big id works and isn't confused with its 32-bit truncation
    const std::uint64_t big = 5000000001ULL;
    assert(store_file(db, big, "big.txt", "text/plain", {1, 2}));
    assert(list_files(db, big).size() == 1 && bytes_used(db, big) == 2);
    assert(list_files(db, big - 4294967296ULL).empty());

    // a row with no owner (owner_id is nullable in the schema) is invisible to everyone
    sqlite3_exec(db, "INSERT INTO files (file_name, file_type, file_path) VALUES ('orphan', 'x', 'data/none');", nullptr, nullptr, nullptr);
    const int orphanId = static_cast<int>(sqlite3_last_insert_rowid(db));
    for (auto who : {alice, bob, carol, dave, big})
        for (const auto& f : list_files(db, who)) assert(f.name != "orphan");
    assert(!load_file(db, alice, orphanId) && !delete_file(db, alice, orphanId));

    // the size comes from the file_size column
    assert(list_files(db, alice)[0].size == 4);

    // delete removes the row and the file
    assert(delete_file(db, alice, *a1));
    assert(!load_file(db, alice, *a1));
    assert(!fs::exists(fs::path("data") / std::to_string(*a1)));
    assert(!delete_file(db, alice, *a1));   // already gone
    assert(bytes_used(db, alice) == 1);
    sqlite3_close(db);

    // data survives closing and reopening
    db = initdb();
    assert(db);
    assert(list_files(db, alice).size() == 2);   // a2 + empty
    assert(list_files(db, alice)[0].id != firstAlice);

    // a failed write leaves no row behind (block the data folder with a plain file)
    fs::remove_all("data");
    { std::ofstream block("data"); block << "x"; }
    assert(!store_file(db, dave, "x.txt", "text/plain", {1}));
    assert(list_files(db, dave).empty());
    fs::remove("data");

    sqlite3_close(db);
    fs::current_path(fs::temp_directory_path());
    fs::remove_all(work);
}

int main() {
    using namespace key;
    assert(!PasswordError("Abcdef!").empty());
    assert(!PasswordError("abcdefgh!").empty());
    assert(!PasswordError("Abcdefgh").empty());
    assert(!PasswordError("Abcdefg ").empty());
    assert(PasswordError("Abcdefg!").empty());
    AccountStore store;
    assert(store.Create(" Alice ", "Abcdefg!", true));
    assert(!store.Create("ALICE", "Abcdefg!", false));
    assert(!store.Create("../bob", "Abcdefg!", false));
    assert(!store.Create("bob", "weak", false));
    assert(store.Create("bob", "Different!", false));
    assert(!store.Authenticate("alice", "incorrect"));
    assert(!store.Authenticate("missing", "Abcdefg!"));
    auto alice = store.Authenticate("ALICE", "Abcdefg!");
    auto bob = store.Authenticate("bob", "Different!");
    assert(alice && bob && alice != bob);
    assert(store.Get(*alice).fingerprintRequested && !store.Get(*bob).fingerprintRequested);
    TestFileApi();   // uses initdb() and the file API; runs in a temp folder
    return 0;
}
#endif
