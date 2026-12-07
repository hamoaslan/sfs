import os
import sqlite3
import getpass

from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPrivateKey

import login
import global_const
import generate_keys
import encrypt
from decrypt import decrypt_payload_in_place
from editor import start_editor 

from hash import hash_string, hash_files_table_entry
from asymetric_decrypt import decrypt_private_key, asym_decrypt
from asymetric_encrypt import asym_encrypt
from queries import db_fetch, db_insert
from user import get_user_salt, get_user_public_key, get_user_private_key, get_user_id, user_is_file_owner


def get_file_path() -> str:
    attempts = 0 
    max_attempts = 3

    while (attempts <= max_attempts):
        print("Absoluten Pfad der Datei angeben: ")
        path_file = input().strip()

        path_object = Path(path_file)
        if path_object.is_file():
            return path_file
        else:
            attempts += 1
    # return None after three failed tries
    return None


def add_file() -> bool:
    # check if public key of logged in user was tampered
    if not generate_keys.public_key_is_untampered:
        print("Error: Ihr Public Key wurde manipuliert. Die Datei kann nicht zum System hinzugefügt werden.")
        return False

    # Read in path of the file that should be encryted, check if given path valid
    path_file = get_file_path()    
    if path_file == None:
        print("Es konnte kein gültiger Pfad angegeben werden.")    
        return False


    # extract filename from path
    filename = Path(path_file).name

    # hash filename
    hashed_filename = hash_string(filename)
    
    # 1. query db for entry in secured public keys
    user_pk = get_user_public_key(login.user_id)

    # encrypt clear filename with public key of owner
    if not isinstance(user_pk, RSAPublicKey):
        raise TypeError("Ihr Public Key konnte nicht korrekt eingelesen werden.")

    encrypted_filename = asym_encrypt(filename, user_pk) 

    # generate the path of the file in the secured directory
    path_file_sec = global_const.REL_PATH_SEC_FOLDER + hashed_filename
    # write entry for file into the "files" table
    db_insert(
        global_const.DB_FILE_NAME,
        'files',
        ['id_owner', 'file_path'],
        (login.user_id, path_file_sec)
    ) 

    file_id = get_file_id(path_file_sec)

    # Generate a symmetric key for encrypting the file
    sym_key = generate_keys.generate_symetrical_key()
    # Encrypt file with symmetric key
    encrypt.first_encrypt_file(path_file, sym_key, filename)

    # Store file in the secure directory with the hashed name as new filename
    os.rename(path_file, path_file_sec)

    # Encrypt symmetric key with owners public key 
    encrypted_file_key = asym_encrypt(sym_key, user_pk)

    # Write db entry for owner in "users_keys"
    db_insert(
        global_const.DB_FILE_NAME,
        'files_keys',
        ['id_file', 'id_key_owner', 'encrypted_file_name', 'encrypted_file_key'],
        (file_id, login.user_id, encrypted_filename, encrypted_file_key) 
    )

    # Write db entry for onwer in "files_owners_talbe_integrity_check"
    hashed_table_entry = hash_files_table_entry(file_id, login.user_id, path_file_sec)
    owner_create_of_ownership_proof(file_id, asym_encrypt(hashed_table_entry, user_pk))
    
    return True


def show_user_files() -> bool:
    """Anzeigen aller files des jeweiligen users"""
    user = login.user_id

    file_names = db_fetch(
        global_const.DB_FILE_NAME,
        'files_keys',
        'encrypted_file_name',
        where_clause="id_key_owner = ?",
        params=(user,)
    )
    if file_names == []:
        print("---Keine Dateien vorhanden!---")
        return True
    else:
        # get users private key and salt
        user_sk_encrypted = get_user_private_key(login.user_id)
        salt_encoded = get_user_salt(login.user_id)

        # get users encryption password
        password = login.get_user_encryption_secret()

        if password == None:
            print(global_const.ABORT_WRONG_ENC_SECRET)
            return False
        user_sk = decrypt_private_key(user_sk_encrypted, password, salt_encoded)

        for file in file_names:
            filename_decrypted = asym_decrypt(file[0], user_sk) 
            print(filename_decrypted)
    
    return True

def select_file():
    print("Geben Sie den Dateiname ein.")
    user = login.user_id
    filename = input("> ").strip().lower()

    hashed_filename = hash_string(filename)
    filename = ""

    file_id = get_file_id_by_hashed_filename(hashed_filename)
    path_file_sec = global_const.REL_PATH_SEC_FOLDER + hashed_filename

    if file_id == -1:
        print("---Datei existiert nicht!---")
        return False
    else:
        file_key = db_fetch(
            global_const.DB_FILE_NAME,
            'files_keys',
            'encrypted_file_key',
            where_clause="id_file = ?",
            params=(file_id,)
        )[0][0]

        user_sk_encrypted = get_user_private_key(login.user_id)
        salt_encoded = get_user_salt(login.user_id)

        password = login.get_user_encryption_secret()

        if password == None:
            print(global_const.ABORT_WRONG_ENC_SECRET)
            return False
        user_sk = decrypt_private_key(user_sk_encrypted, password, salt_encoded)

        decrypted_sym_key = asym_decrypt(file_key, user_sk)
        
        decrypted_file = decrypt_payload_in_place(path_file_sec, decrypted_sym_key)

        result = start_editor(decrypted_file)
        
        if result:
            encrypt.encrypt_payload_in_place(path_file_sec, result, decrypted_sym_key)

    
    return True


def owner_create_of_ownership_proof(id_file: int, encrypted_hash_table_entry: bytes):
    id_file_owner = login.user_id

    db_insert(
        global_const.DB_FILE_NAME,
        "file_owners_table_integrity_check",
        ["id_file_owner", "id_file", "encrypted_hash_table_entry"],
        (id_file_owner, id_file, encrypted_hash_table_entry) 
    )


def get_file_id(path_file: str):
    conn = sqlite3.connect(global_const.DB_FILE_NAME)
    cursor = conn.cursor()
        
    cursor.execute("SELECT id FROM files WHERE file_path = ?", (path_file,))

    result = cursor.fetchone()  

    if result is not None:
        id_file = result[0]
        if isinstance(id_file, tuple):
            id_file = id_file[0]
    else:
        id_file = None

    return id_file


def encrypt_filename(filename: str, id_user: int) -> str:
    user_pk = get_user_public_key(id_user)
    # make sure pk is of correct format
    if not isinstance(user_pk, RSAPublicKey):
        raise TypeError("Key has wrong format")

    encrypted_filename = asym_encrypt(filename, user_pk)
    return encrypted_filename


def grant_permission_for_file() -> bool:
    # ask which file he wants to grant permission for
    filename = input("Filename: ")
    hashed_filename = hash_string(filename)
    
    file_id = get_file_id_by_hashed_filename(hashed_filename)

    # ask user which user he wants to grant permission to
    username = input("Username: ")

    user_id = get_user_id(username)
    # get logged in users public key, check before if tampered
    logged_in_user_pk = get_user_public_key(login.user_id)

    if not isinstance(logged_in_user_pk, RSAPublicKey):
        raise TypeError("Key has wrong format")
    # logged_in_user_pk = generate_keys.cast_pem_into_public_key(logged_in_user_pk)
    
    # get logged in users secret key
    enc_secret = login.get_user_encryption_secret()
    if enc_secret == None:
        print(global_const.ABORT_WRONG_ENC_SECRET)
        return False

    logged_in_user_sk = decrypt_private_key(get_user_private_key(login.user_id), enc_secret, get_user_salt(login.user_id))
    # TODO: overwrite loggend users encryption secret

    if not isinstance(logged_in_user_sk, RSAPrivateKey):
        raise TypeError("Key has wrong format")

    # check if user is the owner of the file    
    if not user_is_file_owner(login.user_id, file_id, logged_in_user_sk):
        print("Nur Besitzer der Datei dürfen Berechtigungen vergeben!")
        return False

    # get users public key, check before if tampered
    user_pk = get_user_public_key(user_id)
    if not isinstance(user_pk, RSAPublicKey):
        raise TypeError("Key has wrong format")

    fetch_data = db_fetch(
        global_const.DB_FILE_NAME,
        'files_keys',
        ['encrypted_file_name', 'encrypted_file_key'],
        'id_file = ? AND id_key_owner = ?',
        (file_id, login.user_id)
    )

    fetch_data = fetch_data[0]

    if fetch_data == None:
        print("Für Sie wurden keine Dateischlüssel in der Datenbank gefunden")
        return

    decrypted_filename = fetch_data[0]
    encrypted_file_key = fetch_data[1] 

    if decrypted_filename == None or encrypted_file_key == None:
        print("Für Sie wurden keine Dateischlüssel in der Datenbank gefunden")
        return

    # decrypt sym key of file
    sym_key = asym_decrypt(encrypted_file_key, logged_in_user_sk)

    # encrypt sym key with public key of user
    encrypted_key = asym_encrypt(sym_key, user_pk)

    decrypted_filename = asym_decrypt(decrypted_filename, logged_in_user_sk)
    # TODO: overwrite logged in users secret key

    # encrypt filename for user
    encrypted_filename = asym_encrypt(decrypted_filename, user_pk)

    # create entry in db table 'files_keys'
    db_insert(
        global_const.DB_FILE_NAME,
        'files_keys',
        ['id_file', 'id_key_owner', 'encrypted_file_name', 'encrypted_file_key'],
        (file_id, user_id, encrypted_filename, encrypted_key)
    ) 
    
    return True

def get_file_id_by_hashed_filename(hashed_filename: str) -> int:
    file_path = global_const.REL_PATH_SEC_FOLDER + hashed_filename
    conn = sqlite3.connect(global_const.DB_FILE_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM files WHERE file_path = ?", (file_path, ))
    result = cursor.fetchone()
    conn.close()

    if result:
        return result[0]
    else:
        print("Sie besitzen keine Datei mit diesem Namen")
        return -1
