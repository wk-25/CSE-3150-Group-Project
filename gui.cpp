#include <wx/wx.h>
#include <wx/file.h>
#include <wx/filename.h>
#include <wx/simplebook.h>
#include <wx/mstream.h>
#include <wx/statbmp.h>
#include <wx/image.h>
#include <wx/stdpaths.h>
// Build with SQLCipher (not system SQLite), libsodium and wxWidgets.
#include "login.h"
#include "storage.h"
#include "read.h"
#include <thread>
#include <functional>
#include <cstdlib>
#include <memory>
#include <sqlite3.h>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <utility>
#include <vector>
#include <cassert>
#include "files_api.cpp"   // the file API: FileInfo, store_file, load_file, list_files, delete_file, bytes_used
                      // it is included here, so do NOT also add files_api.cpp to the build command
#include <cstdio>



sqlite3* initdb(); //creates table in data.sqlite

namespace safe {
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
    switch (CheckPassword(U8(password))) {
        case LogInResult::Success:
            return {};
        case LogInResult::PassTooShort:
            return "Use at least 8 characters.";
        case LogInResult::PassCapLetterMiss:
            return "Include at least one capital letter.";
        case LogInResult::PassSpecialCharMiss:
            return "Include at least one special character, such as ! or @.";
        default:
            return "Could not validate the password.";
    }
}
void ApplyTheme(wxWindow* win, const wxColour& bg, const wxColour& fg) {
    for (wxWindow* child : win->GetChildren()) {
        if (wxDynamicCast(child, wxPanel) || wxDynamicCast(child, wxSimplebook))
            child->SetBackgroundColour(bg);
        else if (wxDynamicCast(child, wxStaticText))
            child->SetForegroundColour(fg);
        ApplyTheme(child, bg, fg);
    }
}
struct StoredFile {
    wxString name;
    std::vector<unsigned char> bytes;
};

struct Account {
    AccountId id;
    wxString username;
};

class CreateAccountDialog : public wxDialog {
    wxSimplebook* pages;
    wxTextCtrl *username, *password, *confirmation;
    wxString chosenUsername;
    int createdUserId = 0;
public:
    wxString CreatedUsername() const { 
        return chosenUsername; 
    }
    int CreatedUserId() const {
        return createdUserId;
    }
    CreateAccountDialog(wxWindow* parent)
        : wxDialog(parent, wxID_ANY, "Create your S.A.F.E. account", wxDefaultPosition, wxSize(520, 440), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER) {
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
        t->Add(new wxStaticText(second, wxID_ANY, "After you click Create account, scan your fingerprint on the reader."),
        0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
        auto* buttons = new wxBoxSizer(wxHORIZONTAL);
        auto* back = new wxButton(second, wxID_ANY, "Back");
        auto* create = new wxButton(second, wxID_ANY, "Create account");
        buttons->Add(back); buttons->AddStretchSpacer(); buttons->Add(create);
        t->Add(buttons, 0, wxEXPAND | wxALL, 16);
        second->SetSizer(t); pages->AddPage(second, "Password");
        outer->Add(pages, 1, wxEXPAND);
        outer->Add(CreateButtonSizer(wxCANCEL), 0, wxALIGN_RIGHT | wxALL, 12);
        SetBackgroundColour(wxColour(230, 242, 255));
        ApplyTheme(this, wxColour(230, 242, 255), wxColour(30, 58, 95));
        SetSizerAndFit(outer); CentreOnParent();        
        next->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            chosenUsername = NormalizeUsername(username->GetValue());
            auto error = UsernameError(chosenUsername);
            if (error.empty()){ 
                int id = 0, fails = 0;
                std::string hash;
                auto lookup = findUser(U8(chosenUsername), id, hash, fails);
                if (lookup == LogInResult::Success){
                    error = "That username is already taken. Choose another.";
                }
                else if (lookup != LogInResult::LogUserNotFound){
                    error = "Could not check the username. Try again.";
                }
            }
            if (!error.empty()){
                wxMessageBox(error, "Check username", wxOK | wxICON_WARNING, this);
                return;
            }
            pages->SetSelection(1); password->SetFocus();
        });
        back->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { 
            pages->SetSelection(0); 
        });
        create->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            auto error = PasswordError(password->GetValue());
            if (error.empty() && password->GetValue() != confirmation->GetValue()) {
                error = "Passwords do not match. Try again.";
            }
            if (!error.empty()) {
                wxMessageBox(error, "Check password", wxOK | wxICON_WARNING, this);
                password->Clear(); confirmation->Clear(); password->SetFocus(); return;
            }
            const std::string name = U8(chosenUsername);
            int userId = 0;
            int failures = 0;
            std::string existingHash;
            auto lookup = findUser(name, userId, existingHash, failures);
            if (lookup != LogInResult::LogUserNotFound) {
                wxMessageBox(lookup == LogInResult::Success ? "That username is already taken." :
                             "Unable to check username availability.", "Create account", wxOK | wxICON_WARNING, this);
                pages->SetSelection(0);
                username->SetFocus();
                return;
            }
            if (CreateNewAccount (name, U8(password->GetValue()), userId) != LogInResult::Success){
                wxMessageBox("Unable to create account. Try again.", "Create account", wxOK | wxICON_WARNING, this);
                return;
            }
            createdUserId = userId;
            password->Clear(); confirmation->Clear(); EndModal(wxID_OK);
        });
    }
};

class MainFrame : public wxFrame {
    std::optional<Account> currentAccount;
    wxSimplebook* pages;
    wxTextCtrl *username, *password;
    wxButton *homeLogin, *homeCreate;
    wxStaticText *welcome;
    wxListBox* files;
    sqlite3* filesDb;   // opened by initdb(), closed by MyApp
    FingerReader reader;
                             //Talks to the board over USB (only used on the worker thread)
    bool fingerBusy = false; //true while a fingerprint call is running (touched on the main thread)
    wxStaticText* fingerStatus; //shows "place finger", "remove finger", errors... on the Login Page

    //TODO double check line below
    std::vector<FileInfo> shown;   // listbox row -> file id (a row index is not an id)
    Account* Active() { return currentAccount ? &*currentAccount : nullptr; }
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
                wxMessageBox("Could not read the entire file.", "Import failed", wxOK | wxICON_ERROR, this); 
                continue;
            }
            // Files belong to the authenticated account, never a username typed into a path.
            // Duplicate filenames are separate entries and do not overwrite each other.
            if (!store_file(filesDb, account->id, U8(file.name), "application/octet-stream", file.bytes)) {
                wxMessageBox("Could not store " + file.name, "Import failed", wxOK | wxICON_ERROR, this); 
                continue;
            }
            //store_file handles pushing the file into the database in the if statement
            //TODO: update application/octet-stream to a wx guesstype function to get actual file types
        }
        RefreshFiles();
    }
    const FileInfo* SelectedFile() const {
        const int row = files->GetSelection();
        if (!currentAccount || row == wxNOT_FOUND || static_cast<size_t>(row) >= shown.size())
            return nullptr;
        return &shown[row];
    }

    void DeleteSelected() {
        const auto* selected = SelectedFile();
        if (!selected) return;
        const auto file = *selected;
        const auto owner = currentAccount->id;
        wxMessageDialog confirm(this, "Delete “" + FromU8(file.name) +
            "” from your account? This cannot be undone.", "Delete file",
            wxYES_NO | wxNO_DEFAULT | wxICON_WARNING);
        confirm.SetYesNoLabels("Delete", "Cancel");
        if (confirm.ShowModal() != wxID_YES){
            return;
        }
        if (!delete_file(filesDb, owner, file.id))
            wxMessageBox("Could not delete this file.", "Delete failed", wxOK | wxICON_ERROR, this);
        RefreshFiles();
    }

    void PreviewSelected() {
        const auto* selected = SelectedFile();
        if (!selected) return;
        const wxString name = FromU8(selected->name);
        const auto bytes = load_file(filesDb, currentAccount->id, selected->id);
        if (!bytes) {
            wxMessageBox("Could not read this stored file.", "Preview", wxOK | wxICON_ERROR, this);
            return;
        }

        wxDialog dialog(this, wxID_ANY, "Preview — " + name);
        auto* layout = new wxBoxSizer(wxVERTICAL);
        wxString message;
        const auto ext = wxFileName(name).GetExt().Lower();
        if (bytes->empty()) {
            message = "This file is empty.";
        } else if (ext == "png" || ext == "jpg" || ext == "jpeg") {
            wxMemoryInputStream input(bytes->data(), bytes->size());
            wxImage img;
            img.SetOption(wxIMAGE_OPTION_MAX_WIDTH, 600);
            img.SetOption(wxIMAGE_OPTION_MAX_HEIGHT, 400);
            if (img.LoadFile(input, ext == "png" ? wxBITMAP_TYPE_PNG : wxBITMAP_TYPE_JPEG)) {
                const double scale = std::min({1.0, 600.0 / img.GetWidth(), 400.0 / img.GetHeight()});
                if (scale < 1) img.Rescale(std::max(1,int(img.GetWidth()*scale)),
                                           std::max(1,int(img.GetHeight()*scale)), wxIMAGE_QUALITY_HIGH);
                layout->Add(new wxStaticBitmap(&dialog, wxID_ANY, wxBitmap(img)), 0, wxALL | wxALIGN_CENTER, 12);
            } else message = "This image could not be displayed.";
        } else if (ext == "txt" || ext == "md" || ext == "csv" || ext == "log" || ext == "json") {
            size_t count = std::min<size_t>(bytes->size(), 65536);
            const bool truncated = count < bytes->size();
            if (truncated) {
                while (count && ((*bytes)[count] & 0xc0) == 0x80) --count;
            }
            auto content = wxString::FromUTF8(reinterpret_cast<const char*>(bytes->data()), count);
            if (content.empty() || std::find(bytes->begin(), bytes->begin()+count, 0) != bytes->begin()+count)
                message = "This file could not be displayed as UTF-8 text.";
            else {
                layout->Add(new wxTextCtrl(&dialog, wxID_ANY, content, wxDefaultPosition,
                    wxSize(560,320), wxTE_MULTILINE | wxTE_READONLY), 1, wxALL | wxEXPAND, 12);
                if (truncated) message = "Showing the first 64 KiB.";
            }
        } else message = "Preview is unavailable for this format. Use Save selected copy to open it elsewhere.";
        if (!message.empty())
            layout->Add(new wxStaticText(&dialog, wxID_ANY, message), 0, wxALL, 12);
        layout->Add(dialog.CreateButtonSizer(wxOK), 0, wxALL | wxALIGN_RIGHT, 12);
        dialog.SetSizerAndFit(layout);
        dialog.CentreOnParent();
        dialog.ShowModal();
    }

    void ExportFile() {
        auto* account = Active(); const auto index = files->GetSelection();
        if (!account || index == wxNOT_FOUND || static_cast<size_t>(index) >= shown.size()){
            return;
        }
        const auto& info = shown.at(static_cast<size_t>(index));
        const auto bytes = load_file(filesDb, account->id, info.id);
        if (!bytes) {
            wxMessageBox("Could not load that file.", "Export failed", wxOK | wxICON_ERROR, this);
            return;
        }
        wxFileDialog picker(this, "Save a copy", "", FromU8(info.name), "All files (*.*)|*.*", wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
        if (picker.ShowModal() != wxID_OK){ 
            return;
        }
        wxFile output(picker.GetPath(), wxFile::write);
        if (!output.IsOpened() || (!bytes->empty() && output.Write(bytes->data(), bytes->size()) != bytes->size()) || !output.Close())
            wxMessageBox("Could not save the complete file.", "Export failed", wxOK | wxICON_ERROR, this);
    }
    void ShowCreateAccount(){
        if (fingerBusy){
            return;
        }
        password->Clear();
        CreateAccountDialog dialog(this);
        if (dialog.ShowModal() != wxID_OK){
            return;
        }
        username->SetValue(dialog.CreatedUsername());
        pages->SetSelection(1);
        password->SetFocus();
        wxMessageBox("Account created. Next, scan your fingerprint on the reader.",
        "Account created", wxOK | wxICON_INFORMATION, this);
        StartFingerEnroll(dialog.CreatedUserId());
        }
        // ======= FINGERPRINT HELPERS ======= 
        void SetFingerStatus(const wxString& text) {
            fingerStatus->SetLabel(text);
            fingerStatus->GetParent()->Layout();
        }
        wxString FingerErrorText(const json& reply) {
            const std::string msg = reply.value("msg", "");
            if (msg == "timeout") {
                return "No finger was detected in time.";
            }
            if (msg == "image sucks") {
                return "The finger could not be read clearly. Please place flat and still";
            }
            if (msg == "prints did not match") {
                return "The two scans did not match. Use the same finger both times.";
            }
            if (msg == "empty slot") {
                return "This account already has a fingerprint saved.";
            }
            if (msg == "invalid id") {
                return "This account number is too high for the sensor.";
            }if (msg == "sensor not found") {
                return "The sensor is not responding. Check its wires.";
            }if (msg == "not_connected" || msg == "disconnected" || msg == "no_reply") {
                return "Fingerprint reader not found. Plug it in and try again.";
            }
            return "Fingerprint error: " + FromU8(msg);
        }
        PromptCallBack ShowPrompt() {
            return [this](const std::string& msg) {
                CallAfter([this, msg]() {
                    SetFingerStatus("Fingerprint: " + FromU8(msg));
                });
            };
        }
        
        void StartFingerJob(std::function<json()> work, std::function<void(const json&)> done){
            fingerBusy = true;
            SetFingerStatus("Connecting to the fingerprint reader...");
            std::thread([this, work, done]() {
                json reply;
                if (!reader.isConnected() && !reader.connect()){
                    reply = json{{"event", "error"}, {"msg", "not_connected"}};
                }
                else {
                    reply = work();
                }
                CallAfter([this, done, reply](){
                    fingerBusy = false;
                    done(reply);
                });
            }).detach();
        }
        void StartFingerEnroll(int userId) {
            StartFingerJob(
                [this, userId]() { return reader.enroll(userId, ShowPrompt()); },
                [this](const json& reply) {
                    if (reply.value("event", "") == "create"){
                        SetFingerStatus("Fingerprint saved.");
                        wxMessageBox("Fingerprint saved. Log in with your password, then scan your finger.", "Fingerprint", wxOK | wxICON_INFORMATION, this);
                }
                else {
                    SetFingerStatus("");
                    wxMessageBox("Fingerprint not saved: " + FingerErrorText(reply) + "\nYou can try again with \"Set up fingerprint\" on the Login page.",
                    "Fingerprint", wxOK | wxICON_WARNING, this);
                }
                password->SetFocus();
            });    
        }

        void StartFingerLogin(int userId, const wxString& name) {
            StartFingerJob([this](){ return reader.check(ShowPrompt()); },
                            [this, userId, name](const json& reply){
                                const std::string event = reply.value("event", "");
                                if (event == "matching print" && reply.value("id", -1) == userId){
                                    SetFingerStatus("");
                                    currentAccount = Account{static_cast<AccountId>(userId), name};
                                    welcome->SetLabel("Signed in as " + name + " - Your files");
                                    RefreshFiles();
                                    pages->SetSelection(2);
                                    Layout();
                                    return;
                                }
                                wxString why;
                                if (event == "matching print") {
                                    why = "That fingerprint belongs to a different account.";
                                }
                                else if (event == "no match") {
                                    why = "Fingerprint not recognized";
                                }
                                else {
                                    why = FingerErrorText(reply);
                                }
                                SetFingerStatus("");
                                wxMessageBox(why, "Login failed", wxOK | wxICON_WARNING, this);
                                password->SetFocus();
                            });
        }

public:
    MainFrame(sqlite3* database) : wxFrame(nullptr, wxID_ANY, "S.A.F.E. - Secure Access File Encryption", wxDefaultPosition, wxSize(740, 560)), filesDb(database) {
        SetMinSize(wxSize(640, 500));
        const wxColour blue(35, 105, 185);
        SetBackgroundColour(wxColour(230, 242, 255));
        auto* root = new wxBoxSizer(wxVERTICAL);
        auto* notice = new wxStaticText(this, wxID_ANY, "Accounts and files are saved locally. Stored files are unencrypted.");
        notice->SetForegroundColour(wxColour(30, 58, 95));
        root->Add(notice, 0, wxALL, 12);
        pages = new wxSimplebook(this);
        

        auto* home = new wxPanel(pages); home->SetBackgroundColour(wxColour(230, 242, 255));
        auto* h = new wxBoxSizer(wxVERTICAL);
        auto* title = new wxStaticText(home, wxID_ANY,
            "Welcome to S.A.F.E.\nYour secure and safe storing system.",
            wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        title->SetForegroundColour(wxColour(30, 58, 95));
        title->SetFont(title->GetFont().Scaled(1.7).Bold());
        h->AddStretchSpacer(1);
        h->Add(title, 0, wxALIGN_CENTER | wxLEFT | wxRIGHT | wxBOTTOM, 18);
        wxFileName logoFile(wxStandardPaths::Get().GetExecutablePath());
        logoFile.SetFullName("SafeLogo.png");
        wxImage logo;
        if (logoFile.FileExists() && logo.LoadFile(logoFile.GetFullPath(), wxBITMAP_TYPE_PNG)) {
            const int logoHeight = 200;
            const int logoWidth = logo.GetWidth() * logoHeight / logo.GetHeight();
            logo.Rescale(logoWidth, logoHeight, wxIMAGE_QUALITY_HIGH);
            h->Add(new wxStaticBitmap(home, wxID_ANY, wxBitmap(logo)), 0, wxALIGN_CENTER | wxALL, 12);
        } else {
            auto* picturePlaceholder = new wxStaticText(home, wxID_ANY, "S.A.F.E.", wxDefaultPosition, wxSize(300, 150), wxALIGN_CENTER);
            picturePlaceholder->SetBackgroundColour(wxColour(220, 235, 250));
            picturePlaceholder->SetForegroundColour(wxColour(35, 65, 100));
            h->Add(picturePlaceholder, 0, wxALIGN_CENTER | wxALL, 12);
        }
        auto* prompt = new wxStaticText(home, wxID_ANY, "I want to...",
            wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        prompt->SetForegroundColour(wxColour(30, 58, 95));
        h->Add(prompt, 0, wxALIGN_CENTER | wxALL, 12);
        homeCreate = new wxButton(home, wxID_ANY, "Create account");
        homeLogin = new wxButton(home, wxID_ANY, "Log in");
        h->Add(homeCreate, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        h->Add(homeLogin, 0, wxALIGN_CENTER);
        h->AddStretchSpacer(1);
        home->SetSizer(h); 
        pages->AddPage(home, "Home");

        auto* login = new wxPanel(pages); 
        login->SetBackgroundColour(wxColour(230, 242, 255));
        auto* l = new wxBoxSizer(wxVERTICAL);
        auto* loginTitle = new wxStaticText(login, wxID_ANY, "Log in", wxDefaultPosition, wxDefaultSize, wxALIGN_CENTER);
        loginTitle->SetForegroundColour(wxColour(30, 58, 95));
        loginTitle->SetFont(loginTitle->GetFont().Scaled(1.5).Bold());
        l->AddStretchSpacer(1);
        l->Add(loginTitle, 0, wxALIGN_CENTER | wxBOTTOM, 20);
        auto* usernameLabel = new wxStaticText(login, wxID_ANY, "Username");
        usernameLabel->SetForegroundColour(wxColour(30, 58, 95));
        l->Add(usernameLabel, 0, wxLEFT, 24);
        username = new wxTextCtrl(login, wxID_ANY); l->Add(username, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 24);
        auto* passwordLabel = new wxStaticText(login, wxID_ANY, "Password");
        passwordLabel->SetForegroundColour(wxColour(30, 58, 95));
        l->Add(passwordLabel, 0, wxLEFT, 24);
        password = new wxTextCtrl(login, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD | wxTE_PROCESS_ENTER);
        l->Add(password, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 24);
        fingerStatus = new wxStaticText(login, wxID_ANY, "");
        fingerStatus->SetForegroundColour(wxColour(30, 58, 95));
        l->Add(fingerStatus, 0, wxLEFT | wxRIGHT | wxBOTTOM, 24);
        auto* signIn = new wxButton(login, wxID_ANY, "Log in");
        auto* signUp = new wxButton(login, wxID_ANY, "Create account");
        auto* setupFinger = new wxButton(login, wxID_ANY, "Set up fingerprint");
        auto* backHome = new wxButton(login, wxID_ANY, "Back");
        l->Add(signIn, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        l->Add(signUp, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        l->Add(setupFinger, 0, wxALIGN_CENTER | wxBOTTOM, 10);
        l->Add(backHome, 0, wxALIGN_CENTER);
        l->AddStretchSpacer(1);
        login->SetSizer(l); pages->AddPage(login, "Login");
        auto* dashboard = new wxPanel(pages); auto* d = new wxBoxSizer(wxVERTICAL);
        dashboard->SetBackgroundColour(wxColour(230, 242, 255));
        welcome = new wxStaticText(dashboard, wxID_ANY, "Your files");
        welcome->SetForegroundColour(wxColour(30, 58, 95));
        welcome->SetFont(welcome->GetFont().Scaled(1.4).Bold()); d->Add(welcome, 0, wxALL, 16);
        files = new wxListBox(dashboard, wxID_ANY); d->Add(files, 1, wxEXPAND | wxLEFT | wxRIGHT, 16);
        auto* selectionActions = new wxBoxSizer(wxHORIZONTAL);
        auto* preview = new wxButton(dashboard, wxID_ANY, "Preview");
        auto* remove = new wxButton(dashboard, wxID_ANY, "Delete file");
        selectionActions->Add(preview, 0, wxRIGHT, 8);
        selectionActions->Add(remove);
        d->Add(selectionActions, 0, wxLEFT | wxTOP, 16);
        for (auto* button : {preview, remove})
            button->Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent& e) { e.Enable(SelectedFile() != nullptr); });
        preview->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { PreviewSelected(); });
        files->Bind(wxEVT_LISTBOX_DCLICK, [this](wxCommandEvent&) { PreviewSelected(); });
        remove->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { DeleteSelected(); });
        auto* actions = new wxBoxSizer(wxHORIZONTAL);
        auto* add = new wxButton(dashboard, wxID_ANY, "Store files / pictures");
        auto* save = new wxButton(dashboard, wxID_ANY, "Save selected copy");
        auto* logout = new wxButton(dashboard, wxID_ANY, "Log out");
        actions->Add(add, 0, wxRIGHT, 8); actions->Add(save); actions->AddStretchSpacer(); actions->Add(logout);
        d->Add(actions, 0, wxEXPAND | wxALL, 16); dashboard->SetSizer(d); pages->AddPage(dashboard, "Files");
        root->Add(pages, 1, wxEXPAND); SetSizer(root); Centre();
        pages->SetSelection(0);
        auto authenticate = [this](wxCommandEvent&) {
            if (fingerBusy) {
                return;
            }
            const auto name = NormalizeUsername(username->GetValue());
            int userId = 0;
            const auto result = CheckLogin(U8(name), U8(password->GetValue()), userId);
            password->Clear();
            if (result != LogInResult::Success) { 
                wxMessageBox(result == LogInResult::LogAccountLocked ? "Account locked after three failed login attempts." : "Could not log in. Check your username and password.", "Login failed", wxOK | wxICON_WARNING, this); password->SetFocus(); 
                return; 
            }
            StartFingerLogin(userId, name);
        };
        signIn->Bind(wxEVT_BUTTON, authenticate); 
        password->Bind(wxEVT_TEXT_ENTER, authenticate);
        setupFinger->Bind(wxEVT_BUTTON, [this](wxCommandEvent&){
            if (fingerBusy) {
                return;
            }
            const auto name = NormalizeUsername(username->GetValue());
            int userId = 0;
            const auto result = CheckLogin(U8(name), U8(password->GetValue()), userId);
            password->Clear();
            if (result != LogInResult::Success) {
                wxMessageBox("Enter your username and password first, then click Set up fingerprint.", "Set up fingerprint", wxOK | wxICON_WARNING, this);
                password->SetFocus();
                return;
            }
            StartFingerEnroll(userId);
        });
        Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent& e) {
            if (fingerBusy && e.CanVeto()) {
                wxMessageBox("Wait for the fingerprint reader to finish (up to 40 seconds).", "S.A.F.E.", wxOK | wxICON_INFORMATION, this);
                e.Veto();
                return;
            }
            e.Skip();
        });
        homeLogin->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { 
            pages->SetSelection(1); username->SetFocus(); 
        });
        homeCreate->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { 
            ShowCreateAccount();
        });
        backHome->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            password->Clear();
            pages->SetSelection(0);
        });
        signUp->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            ShowCreateAccount();
        });
        add->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { 
            ImportFiles(); 
        });
        save->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { 
            ExportFile(); 
        });
        logout->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
            currentAccount.reset(); files->Clear(); shown.clear(); welcome->SetLabel("Your files");
            username->Clear(); password->Clear(); pages->SetSelection(0); username->SetFocus();
        });
    }
};
} // namespace safe

class MyApp : public wxApp {
    //nullptr ensures pointer does not point to a past garbage value
    sqlite3* filesDb = nullptr;
public:
    bool OnInit() override {
        #if wxCHECK_VERSION(3, 3, 0)
        SetAppearance(Appearance::Light);   // Dark Mode would make native buttons/text boxes white-on-dark
        #endif
        wxInitAllImageHandlers();

        //KEEPS allura.db, data.sqlite and data/ IN ONE!! FOLDER PER COMPUTER, NO MATTER WHERE THE PROGRAM IS STARTED FROM
        //WINDOWS: %APPDATA%\SAFE
        //MAC: ~/Library/ApplicationSupport/SAFE
        SetAppName("SAFE");
        const wxString dataFolder = wxStandardPaths::Get().GetUserDataDir();
        if (!wxFileName::Mkdir(dataFolder, wxS_DIR_DEFAULT, wxPATH_MKDIR_FULL) && !wxDirExists(dataFolder)){
            wxMessageBox("Could not create the data folder:\n" + dataFolder, "S.A.F.E.", wxOK | wxICON_ERROR);
            return false;
        }
        wxSetWorkingDirectory(dataFolder);  //OpenDB, initdb and files_api ALL USE THIS FOLDER NOW
        const auto result = OpenDB("allura.db");  //THE ENCRYPTED LOGIN DATABASE

        if (result != LogInResult::Success){ 
            wxMessageBox(result == LogInResult::SysKeyNotSet ? "Set DATABASE_KEY before starting S.A.F.E." :
            "Could not open the encrypted credential database. Check the database key and file access.",
            "S.A.F.E.", wxOK | wxICON_ERROR);
            return false;
        }
        //WILLS FILE DATABASE (data.sqlite + data/folder)
        filesDb = initdb();
        if (!filesDb){
            CloseDB(); //CLOSES allura.db SINCE WE ARE QUITTING
            wxMessageBox("Could not open the file database", "S.A.F.E.", wxOK | wxICON_ERROR);
            return false;
        }
        //WHEN EVERYTHING IS OPENED SO SHOW IT ON MAIN WINDOW
        (new safe::MainFrame(filesDb))->Show();
        return true;
    }
    //WHEN THE APP CLOSES YOU CLOSE BOTH DATABASES
    int OnExit() override {
        sqlite3_close(filesDb); //THIS IS data.sqlite
        CloseDB(); //CLOSES allura.db
        return wxApp::OnExit();
    }
};
wxIMPLEMENT_APP(MyApp);
