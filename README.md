# CSE-3150-Group-Project
#
#   To compile auth.cpp:
#
#   brew install pkg-config (for homebrew aka macs, only has to be done once)
#
#   clang++ -std=c++17 auth.cpp -o test $(pkg-config --cflags --libs libsodium)
#   ./test

#   FILES AND WHO THEY BELONG TO AND BRIEFLY WHAT THEY DO:
#
#   
#   .gitignore - everyone. this is a file that ignores certain commits, its a local file
#
#   allura.db - this is allura's database for password username storage
#
#   auth.cpp - this is allura's file for password and account authentication (helper files for log in)
#
#   CMakeLists.txt - allura's for building env dw abt this one
#
#   credentials.sqlite - WHAT IS THIS PLS SPEAK UP ON WHO USES THIS
#
#   data.sqlite - WHAT IS THIS PLS SPEAK UP ON WHO USES THIS
## Hi! datalsqlite is to
#
#   data.sqlite.before-reset - WHAT IS THIS PLS SPEAK UP ON WHO USES THIS ## SHOW YOURSELF!!!!! ##
#
#   files_api.cpp - Will I believe?
#
#   gui.cpp - nate's file of ui
#
#   initdb.cpp - Will i think?
#
#   key_gui - executable file unimportant
#
#   key_gui_updated - executable file unimportant
#
#   login.h - Allura's headerfile for auth.cpp
#
#   Notes.md - everyone. update with updates and notes.
#
#   pin_storage.cpp - Allura's. THIS IS THE ONLY FILE THAT CAN TALK TO ALLURA.DB PLS USE MY HELPER FUNCTIONS TO INTERACT WITH THE DB.
#
#   problems.md - everyone. update with any problems we may be facing or see for debug purposes.
#
#   README.md - everyone. update with updates and notes. think of as like instructions pamphlet for repo.
#
#   storage.h - Allura's header file for pin_storage.cpp and database.
#
#   test.cpp - Allura's ignore this it was to open my db a while ago its unimportant
#
#   username_app - WHAT IS THIS PLS SPEAK UP ON WHO USES THIS