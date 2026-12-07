# CSE-3150-Group-Project


###https://uconn-my.sharepoint.com/:p:/r/personal/nicholas_lea_uconn_edu/_layouts/15/Doc.aspx?sourcedoc=%7B31BE68D9-4FD0-4295-A288-69C91C624F27%7D&file=3150%20Group%20Project.pptx&fromShare=true&action=edit&mobileredirect=true

# To compile auth.cpp:
#
#   brew install pkg-config (for homebrew aka macs, only has to be done once)
#
#   clang++ -std=c++17 auth.cpp -o test $(pkg-config --cflags --libs libsodium)
#   ./test
#c++ -std=c++17 newtestgui.cpp $(wx-config --cxxflags --libs) -o key_gui
#./key_gui   

##For g++ compiler
##g++ gui.cpp $(wx-config --cxxflags --libs) -o key_gui

##To compile and run EVERYTHINGGG
###
c++ -std=c+++17 -DSQLITE_HAS_CODEC $  (pkg-config --cflags sqlcipher libsodium) $(wx-config --cxxflags) mewui_file.cpp auth.cpp initdb.cpp $(pkg-config --libs sqlcipher libsodium) $(wx-config --libs) -o key_gui
export DATABASE_KEY=nathan
./key_gui
