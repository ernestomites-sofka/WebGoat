-- Passwords used to be stored as plain text without the id of their encoding. Mark them, so existing
-- accounts can still log in; every password saved from now on is a bcrypt hash.
UPDATE CONTAINER.web_goat_user SET password = '{noop}' || password WHERE password IS NOT NULL;
