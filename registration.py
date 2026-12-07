#!/usr/bin/python3

from getpass import getpass
from generate_keys import generate_rsa_keys, overwrite_secret
from asymetric_encrypt import encrypt_private_key
import sqlite3
from cryptography.hazmat.primitives import serialization
from user import username_exists
from hash import hash_password_with_salt
from time import sleep

DB_PATH = "../test_environment/users.db"  # Passe den Pfad zur Datenbank an, falls nötig


def register_user() -> bool:
    """Registriert einen neuen Benutzer und überschreibt sensible Daten nach der Verwendung."""
    while True:
        username = input("Benutzername: ").strip()
        
        # Überprüfen, ob der Benutzername gültig ist
        if check_username(username):
            pass
        else:
            print("Ungültiger Benutzername. Bitte versuchen Sie es erneut.")
            continue

        # Passwort für die Anmeldung eingeben und auf Stärke prüfen
        while True:
            registration_password = getpass("Anmeldepasswort: ").strip()
            if not check_password_strength(registration_password):
                print("Das Passwort ist nicht stark genug. Bitte versuchen Sie ein anderes.")
                continue

            # Passwort bestätigen
            registration_password_confirm = getpass("Anmeldepasswort wiederholen: ").strip()
            if registration_password != registration_password_confirm:
                print("Die Passwörter stimmen nicht überein. Bitte erneut eingeben.")
            else:
                print("Anmeldepasswort akzeptiert.")
                break  # Verlasse die Anmelde-Passwort-Schleife

        # Passwort für die Verschlüsselung eingeben und auf Stärke prüfen
        while True:
            password_for_secret = getpass("Passwort für die Verschlüsselung: ").strip()
            if not check_password_strength(password_for_secret):
                print("Das Passwort ist nicht stark genug. Bitte versuchen Sie ein anderes.")
                continue

            # Passwort für Verschlüsselung bestätigen
            password_for_secret_confirm = getpass("Passwort für die Verschlüsselung wiederholen: ").strip()
            if password_for_secret != password_for_secret_confirm:
                print("Die Passwörter für die Verschlüsselung stimmen nicht überein. Bitte erneut eingeben.")
            else:
                print("Passwort für Verschlüsselung akzeptiert.")
                break  # Verlasse die Passwort-Schleife für Verschlüsselung

        try:
            # Generiere RSA-Schlüssel
            private_key, public_key = generate_rsa_keys()
            
            # Verschlüssle den privaten Schlüssel
            encrypted_private_key, salt = encrypt_private_key(private_key, password_for_secret)

            # Public Key im PEM-Format exportieren
            public_key_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # Benutzerdaten in der Datenbank speichern
            save_user_information_to_db(
                username,
                registration_password,
                password_for_secret,
                public_key_pem,
                salt,
                encrypted_private_key,
            )

            print("Benutzer erfolgreich registriert!")
            sleep(1)
        finally:
            # Überschreibe sensible Daten nach der Verarbeitung
            registration_password = overwrite_secret()
            registration_password_confirm = overwrite_secret()
            password_for_secret = overwrite_secret()
            password_for_secret_confirm = overwrite_secret()
            private_key_data = overwrite_secret()
            private_key = overwrite_secret()
            encryption_pw = overwrite_secret()
            


            print("Sensible Daten wurden überschrieben.")

        return True


def check_username(username: str) -> bool:
        # Überprüfen, ob der Benutzername bereits existiert
        if not username_exists(username):
            pass
        else:
            print("Der Benutzername ist bereits vergeben. Bitte wählen Sie einen anderen.")
            return False
            
        # Übherprüfen ob der Benutzername nur aus Buchstaben und Zahlen besteht
        if not username.isalnum():
            print("Der Benutzername darf nur Buchstaben und Zahlen enthalten")
            return False

        return True


def save_user_information_to_db(
    username: str,
    password: str,
    encryption_pw: str,
    public_key: bytes,
    salt: str,
    encrypted_private_key: str,
):
    """Speichert alle Informationen für die User Tabelle in die Datenbank"""
    hashed_password = hash_password_with_salt(password, salt)
    hashed_encryption_pw = hash_password_with_salt(encryption_pw, salt)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (username, login_pw_hash, encryption_pw_hash, salt, public_key, encrypted_private_key) VALUES (?, ?, ?, ?, ?, ?)",
        (username, hashed_password, hashed_encryption_pw, salt, public_key, encrypted_private_key),
    )
    password = overwrite_secret()
    conn.commit()
    conn.close()



def check_password_strength(password: str) -> bool:
    """Prüft, ob das Passwort den Stärkeanforderungen entspricht (mindestens 8 Zeichen)."""
    if len(password) < 8:
        print("Das Passwort muss mindestens 8 Zeichen lang sein.")
        return False

    # Zusätzliche Kriterien: Großbuchstaben und Ziffern
    has_upper = any(char.isupper() for char in password)
    has_digit = any(char.isdigit() for char in password)
    if not has_upper:
        print("Das Passwort muss mindestens einen Großbuchstaben enthalten.")
    if not has_digit:
        print("Das Passwort muss mindestens eine Zahl enthalten.")

    password = overwrite_secret()
    return len(password) >= 8 and has_upper and has_digit

