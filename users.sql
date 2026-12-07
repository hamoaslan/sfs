CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    login_pw_hash VARCHAR(64) NOT NULL,
    encryption_pw_hash VARCHAR(64) NOT NULL,
    salt VARCHAR(64) NOT NULL,
    public_key VARCHAR(255) NOT NULL,
    encrypted_private_key VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS notar (
    id INTEGER NOT NULL PRIMARY KEY CHECK (id = 9999),
    public_key VARCHAR(255) NOT NULL,
    creation_time TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS user_public_key_storage (
    id_entry_owner INTEGER NOT NULL,
    id_key_owner INTEGER NOT NULL,
    encrypted_hashed_key VARCHAR(255) NOT NULL,
    PRIMARY KEY(id_entry_owner, id_key_owner),
    FOREIGN KEY(id_entry_owner) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY(id_key_owner) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    id_owner INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    FOREIGN KEY(id_owner) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS files_keys (
    id_file INTEGER NOT NULL,
    id_key_owner INTEGER NOT NULL,
    encrypted_file_name VARCHAR(255) NOT NULL,
    encrypted_file_key VARCHAR(255) NOT NULL, 
    PRIMARY KEY (id_file, id_key_owner),
    FOREIGN KEY (id_file) REFERENCES files (id) ON DELETE CASCADE,
    FOREIGN KEY(id_key_owner) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_owners_table_integrity_check (
    id_file_owner INTEGER NOT NULL,
    id_file INTEGER NOT NULL,
    encrypted_hash_table_entry VARCHAR(255) NOT NULL,
    PRIMARY KEY(id_file_owner, id_file),
    FOREIGN KEY(id_file_owner) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY(id_file) REFERENCES files (id) ON DELETE CASCADE
);
