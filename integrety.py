#!/usr/bin/python3

from notar import get_notar_public_key, get_saved_notar_hash, is_notar_present
from getpass import getpass
from asymetric_decrypt import decrypt_private_key, decrypt_with_private_key
from user import get_user_private_key, get_user_salt, get_user_saved_public_keys_hash, get_user_public_key
from hash import hash_public_key
from  generate_keys import overwrite_secret 

def integrety_check(user_id: int):
    # 0. Soll ein integrety check durchgeführt werden
    print("Für Ihre Sicherheit wird ein Integritätscheck durchgeführt.\n Bei diesem wird überprüft ob die Public Keys in der Datenbank verändert wurden. Bitte geben Sie dafür ein Password ein. ")
    password = getpass("Password:")

    # Entschlüsseln des Private Keys
    encrypted_private_key = get_user_private_key(user_id)
    encrypted_salt = get_user_salt(user_id)
    decrypted_private_key = decrypt_private_key(encrypted_private_key, password, encrypted_salt)
    

    # 1. Habe ich einen Notar
        # 1a. Wenn ja, dann wird der Public Key des Notars überprüft
    if is_notar_present():
        check_notar_public_key(user_id, decrypted_private_key)


    # 2. Eigenen Public Key überprüfen
        # 2a. Für jeden Eintrag in der Public key entry wird 
    check_user_public_keys(user_id, decrypted_private_key)
    decrypted_private_key = overwrite_secret() 
    # 3. Dateien überprüfen


def check_notar_public_key(user_id: int, decrypted_private_key):
    """
    Überprüft, ob der Notar Public Key nicht verändert wurde.

    :param user_id: Die ID des aktuell angemeldeten Benutzers.
    :param decrypted_private_key: Der Private Key des aktuellen Benutzers, mit dem der gespeicherte Notar Hash entschlüsselt wird.
    """
    # Schritt 1: Holen des gespeicherten Hashes des Notar Public Keys für den angegebenen Benutzer
    saved_notar_hash = get_saved_notar_hash(user_id)
    
    # Schritt 2: Entschlüsseln des gespeicherten Hashes mit dem privaten Schlüssel des Benutzers
    decrypted_hash_value = decrypt_with_private_key(decrypted_private_key, saved_notar_hash)
    
    # Schritt 3: Holen des aktuellen Notar Public Keys
    notar_key = get_notar_public_key()

    # Schritt 4: Berechnen des Hashes des aktuellen Notar Public Keys
    calculated_hash_value = hash_public_key(notar_key)
    
    # Schritt 5: Vergleichen der entschlüsselten Hashes und des berechneten Hashes
    if decrypted_hash_value == calculated_hash_value:
        print("Die Notar Public Keys stimmen überein. Der Schlüssel wurde nicht verändert.")
    else:
        alarm(9999)  # Alarm auslösen, wenn die Hashes nicht übereinstimmen


def check_user_public_keys(user_id, decrypted_private_key):
    # Schritt 1: Holen der gespeicherten Hashes der Public Keys für den angegebenen Benutzer
    saved_public_key_hashes = get_user_saved_public_keys_hash(user_id)

    for id_entry_owner, id_key_owner, encrypted_hashed_key in saved_public_key_hashes:
        if id_key_owner == 9999:
            continue

        # Schritt 2: Entschlüsseln des gespeicherten Hashes der User Public Keys mit dem privaten Schlüssel des Benutzers
        decrypted_hash_value = decrypt_with_private_key(decrypted_private_key, encrypted_hashed_key)

        # Schritt 3: Holen des aktuellen Public Keys des Benutzers
        user_public_key = get_user_public_key(id_key_owner)

        # Schritt 4: Berechnen des Hashes des aktuellen Public Keys des id_key_owners
        calculated_hash_value = hash_public_key(user_public_key)

        # Schritt 5: Vergleichen der entschlüsselten Hashes und des berechneten Hashes
        if decrypted_hash_value == calculated_hash_value:
            print(f"Public Key für den Benutzer mit der id: {id_key_owner} wurde nicht verändert")
        else:
            print(f"Achtung: Der Public Key des Benutzers {id_key_owner} stimmt nicht überein!")
            alarm(id_key_owner)
    
    decrypt_private_key = overwrite_secret()




def alarm(user_id: int):
    if user_id == 9999:
        print("Achtung: Der Public Key des Notars wurde verändert. Das Hinzufügen von neuen Dokumenten ist nicht mehr möglich.")
        exit(-1)

    if user_id:
        print(f"Der Benutzer mit der ID: {user_id} kann nicht mehr vertraut werden. Teilen Sie mit ihm Dateien auf eigenes Risiko.")
