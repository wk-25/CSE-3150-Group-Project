CREATE TABLE IF NOT EXISTS passwords(userid integer PRIMARY KEY, users text NOT NULL, 
                                        hashed_pass text NOT NULL, failed_attempts integer NOT NULL DEFAULT 0);
INSERT INTO passwords (users, hashed_pass) VALUES ('allura', '$argon2id$v=19$m=65536,t=2,p=1$GR470s3hh8NnPMEyOYjG7g$oCPtfDlWHU7zZ+aL5aEj+t/T8gwNJNPxFIXiqkIf62U');

SELECT hashed_pass FROM passwords WHERE users = ?;

--TS IS FOR TESTING DONT WORRY BOUT IT LOLS