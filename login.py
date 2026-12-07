#!/usr/bin/python3

import global_const
import getpass
import sqlite3
from hash import hash_password_with_salt
from asymetric_encrypt import encrypt_with_own_public_key
from user import get_user_id, get_user_public_key, username_exists  
from notar import is_notar_present
from integrety import integrety_check 
from generate_keys import overwrite_secret
from queries import db_fetch

DB_PATH = "../test_environment/users.db"  # Passe den Pfad zur Datenbank an, falls nötig
user_id = None



def login_user() -> bool:
    """
    Beinhaltet die Login-Logik für die Anwendung.
    """
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    
    if not username_exists(username):
        print("Dieser Benutzername existiert nicht. Bitte erneut versuchen.")
        return False

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Abrufen von Hash und Salt für den Benutzer
    cursor.execute("SELECT login_pw_hash, salt FROM users WHERE username = ?", (username,))
    result = cursor.fetchone()  # Verwende `fetchone` für eine einzelne Zeile

    conn.close()  # Verbindung schließen

    if result is None:
        print("Benutzername oder Passwort ist falsch.")
        return False

    stored_hashed_password, salt = result

    # Berechne den Hash des eingegebenen Passworts mit dem Salt
    hashed_password = hash_password_with_salt(password, salt)

    if hashed_password == stored_hashed_password:
        print("Login erfolgreich!")
        global user_id
        user_id = get_user_id(username)
        user_public_key = get_user_public_key(user_id)
        save_public_keys(user_id, user_public_key)
        integrety_check(user_id)
        password = overwrite_secret()
        return True
    else:
        print("Das Passwort oder der Benutzername sind falsch.")
        password = overwrite_secret()
        return False


def save_public_keys(user_id: int, user_public_key):
    """
    Speichert die Public Keys aller anderen Benutzer in der Tabelle user_public_key_storage,
    ohne doppelte Einträge für denselben Benutzer hinzuzufügen. Verschlüsselt die Public Keys der anderen
    Benutzer mit dem Public Key des aktuell angemeldeten Benutzers.

    Wenn die globale Variable `notar_exists` True ist, wird zusätzlich der Public Key des Notars gespeichert.

    :param user_id: Die ID des Benutzers, für den die Public Keys der anderen Benutzer gespeichert werden sollen.
    :param user_public_key: Der Public Key des aktuell angemeldeten Benutzers (zur Verschlüsselung der anderen Public Keys).
    """
    global notar_exists

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        # Schritt 1: Alle Benutzer und Public Keys außer dem eigenen Benutzer abrufen
        cursor.execute(
            """
            SELECT id, public_key FROM users
            """,
        )
        users = cursor.fetchall()

        # Schritt 2: Einfügen der Public Keys in `user_public_key_storage`, falls noch nicht vorhanden
        for other_user_id, public_key in users:
            # Verschlüsselung des öffentlichen Schlüssels des anderen Benutzers
            encrypted_public_key = encrypt_with_own_public_key(
                user_public_key, public_key
            )

            # Überprüfen, ob die Kombination id_entry_owner und id_key_owner bereits existiert
            cursor.execute(
                """
                SELECT 1 FROM user_public_key_storage
                WHERE id_entry_owner = ? AND id_key_owner = ?
                """,
                (user_id, other_user_id),
            )

            # Falls kein Eintrag vorhanden ist, füge den neuen Public Key ein
            if cursor.fetchone() is None:
                cursor.execute(
                    """
                    INSERT INTO user_public_key_storage (id_entry_owner, id_key_owner, encrypted_hashed_key)
                    VALUES (?, ?, ?)
                    """,
                    (user_id, other_user_id, encrypted_public_key),
                )
                print(
                    f"Public Key für Benutzer-ID {other_user_id} verschlüsselt und eingefügt."
                )
            else:
                print(
                    f"Public Key für Benutzer-ID {other_user_id} bereits vorhanden, wird übersprungen."
                )

        # Schritt 3: Public Key des Notars hinzufügen, wenn notar_exists True ist
        if is_notar_present():
            cursor.execute(
                """
                SELECT id, public_key FROM notar LIMIT 1
                """
            )
            notar_data = cursor.fetchone()
            if notar_data:
                notar_id, notar_public_key = notar_data
                print(notar_id)
                encrypted_notar_key = encrypt_with_own_public_key(
                    user_public_key, notar_public_key
                )

                # Überprüfen, ob der Notar bereits in der Tabelle ist
                cursor.execute(
                    """
                    SELECT 1 FROM user_public_key_storage
                    WHERE id_entry_owner = ? AND id_key_owner = ?
                    """,
                    (user_id, notar_id),
                )

                if cursor.fetchone() is None:
                    cursor.execute(
                        """
                        INSERT INTO user_public_key_storage (id_entry_owner, id_key_owner, encrypted_hashed_key)
                        VALUES (?, ?, ?)
                        """,
                        (user_id, notar_id, encrypted_notar_key),
                    )
                    print(
                        f"Public Key des Notars (ID {notar_id}) verschlüsselt und eingefügt."
                    )
                else:
                    print("Public Key des Notars bereits vorhanden, wird übersprungen.")

        # Änderungen speichern
        conn.commit()
        print("Alle neuen Public Keys wurden erfolgreich eingefügt.")

    except sqlite3.Error as e:
        print(f"Ein Fehler ist aufgetreten: {e}")

    finally:
        # Verbindung schließen
        cursor.close()
        conn.close()


def get_user_encryption_secret() -> str:
    """Needed, do not remove! Kind regards, Niclas"""

    fetch_data = db_fetch(
        global_const.DB_FILE_NAME,
        'users',
        ['encryption_pw_hash', 'salt'],
        'id = ?',
        (user_id,)
    )    

    encryption_pw_hash = fetch_data[0][0]
    salt = fetch_data[0][1]

    i = 0
    print("Bitte geben Sie Ihr Verschlüsselungspasswort ein")
    while(i < 3):
        entered_pw = getpass.getpass("Verschlüsselungspasswort: ").strip()
        entered_pw_hashed = hash_password_with_salt(entered_pw, salt)        

        if entered_pw_hashed == encryption_pw_hash:
            return entered_pw
        else:
            i += 1 
            print("Das Passwort ist falsch.")
    return None


