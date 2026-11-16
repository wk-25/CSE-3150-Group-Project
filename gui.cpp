#include <wx/wx.h>

class MyApp : public wxApp {
public:
    bool OnInit() override {
        wxTextEntryDialog dialog(
            nullptr,
            "Enter your username:",
            "Username"
        );

        if (dialog.ShowModal() == wxID_OK) {
            wxString username = dialog.GetValue();

            wxMessageBox("Hello, " + username + "!", "Welcome");
        }

        return false; // Exit after the dialogs close
    }
};

wxIMPLEMENT_APP(MyApp);