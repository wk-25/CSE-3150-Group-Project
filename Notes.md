
##  This is for all the extra information soemone needs to know
##  Also include any and all new updates to the code here


### Database key: nathan
### THIS IS FOR allura.db

## Nick:
## - IN gui.cpp OnInit():
##  - opens PNG and JPG files
##  - The app makes or reuses a folder called KEY
##    (PREVENTS THE ALLURA.DB COPIES)
##  - EVERY DB WAS BEING CREATED WHEREVER THE APP WAS STARTED
##  - OPENS LOGIN DB
##  - SETS THE DATABASE_KEY VARIABLE ON YOUR COMPUTER, IF MISSING OR KEY IS WRONG OR FILE CANT BE OPENED, THE APP STOPS
##  - OPENS WILLS FILE DATABASE, KEEPS TRACK OF EACH USERS UPLOADED FILES
##    IF IT FAILS, CLOSES allura.db, SHOWS AN ERROR AND THEN STOPS
##  - ON SUCCESS: CREATES MAIN WINDOW AND SHOWS IT


## MUST NEED TO KNOW FOR EVERYONE ##
## Set DATABASE_KEY before running the app, or it won't start
## DATA IS NOT IN THE REPO ANYMORE, ITS IN THAT "KEY" FOLDER
## DONT COMMIT .db OR .sqlite files THEY ARE BLOCKED WITH GITIGNORE