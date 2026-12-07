import sqlite3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

import queries
import global_const
import generate_keys
import login
from asymetric_decrypt import asym_decrypt, decrypt_private_key
from asymetric_encrypt import asym_encrypt
from hash import hash_files_table_entry
# from file import encrypt_filename

DB_PATH = "../test_environment/users.db"  # Passe den Pfad zur Datenbank an, falls nötig


def username_exists(username: str) -> bool:
    """Prüft, ob ein Benutzername bereits in der Datenbank existiert."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
    exists = (
        cursor.fetchone() is not None
    )  # Gibt True zurück, wenn ein Ergebnis existiert, sonst False

    conn.close()
    return exists

def get_user_public_key(user_id: int):
    """
    Holt den Public Key des aktuell angemeldeten Besitzers.

    :param user_id: ID des Benutzers, dessen Public Key abgerufen werden soll.
    :return: Der geladene Public Key.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT public_key FROM users WHERE id = ?", (user_id,))
    public_key = cursor.fetchone()
    conn.close()

    if public_key:
        loaded_public_key = serialization.load_pem_public_key(
            public_key[0],  # Es ist ein Tuple, also holen wir den ersten Wert
            backend=default_backend(),
        )
        return loaded_public_key
    else:
        print("Public Key nicht gefunden.")
        return None

def get_user_private_key(user_id: int):
    """
    Holt den Private Key des aktuell angemeldeten Besitzers.

    :param user_id: ID des Benutzers, dessen Private Key abgerufen werden soll.
    :return: Der verschlüsselte Private Key
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT encrypted_private_key FROM users WHERE id = ?", (user_id,))

    result = cursor.fetchone()

    encrypted_private_key = result[0]
    
    return encrypted_private_key

def get_user_salt(user_id: int):
    """
    Holt den Salt des aktuell angemeldeten Besitzers

    :param user_id: ID des Benutzers, dessen Salt abgerufen werden soll. 
    :return: Der Salt des Bentutzers
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT salt FROM users WHERE id = ?", (user_id,))

    result = cursor.fetchone()

    salt = result[0]

    return salt


def get_user_id(username: str) -> int:
    """
    Holt die Benutzer-ID eines bestimmten Benutzers anhand des Benutzernames.
    Gibt -1 zurück, falls der Benutzer nicht gefunden wurde.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
    result = cursor.fetchone()
    conn.close()

    if result:
        return result[0]
    else:
        print("Benutzer nicht gefunden")
        return -1


def get_user_saved_public_keys_hash(user_id: int):
    """
    Holt die Verschlüsselten Hash-Werte aus der Tabelle user_public_key_storage, 
    wo die user_id den id_entry_owner entspricht
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT id_entry_owner, id_key_owner, encrypted_hashed_key FROM user_public_key_storage WHERE id_entry_owner = ?", (user_id, ))
    result = cursor.fetchall()

    conn.close()
    return result

    
def user_is_file_owner(user_id: int, file_id: int, user_sk: RSAPrivateKey) -> bool:

    # query hashed table entry from db
    encrypted_hashed_table_entry = queries.db_fetch(
        global_const.DB_FILE_NAME,
        "file_owners_table_integrity_check",
        "encrypted_hash_table_entry",
        "id_file_owner = ? AND id_file = ?",
        (user_id, file_id)
    )
    encrypted_hashed_table_entry = str(encrypted_hashed_table_entry[0][0])
    if encrypted_hashed_table_entry == None:
        print("Ein Datenbankeintrag für diese Datei existiert nicht, oder ist beschädigt")
        return False

    # query entry from files table
    fetch_data = queries.db_fetch(
        global_const.DB_FILE_NAME,
        'files',
        ["id", "id_owner", "file_path"],
        "id = ?",
        (file_id,)
    )

    if fetch_data:
        row = fetch_data[0]  # Das erste Tuple aus der Liste
        file_id = row[0]
        id_owner = row[1]
        file_path = row[2]
    else:
        print("Ein Datenbankeintrag für diese Datei existiert nicht, oder ist beschädigt")
        return False

    # concatenate id, id_owner and file_path and hash them
    constructed_hash = hash_files_table_entry(file_id, id_owner, file_path)

    decryted_hash = asym_decrypt(encrypted_hashed_table_entry, user_sk)

    if constructed_hash == decryted_hash:
        return True
    else:
        return False



