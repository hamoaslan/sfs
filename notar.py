#!/usr/bin/python3

"""
Diese Datei enthält alle Funktionen bezüglich des Notars. 
"""

import sqlite3
import time
import sys

DB_PATH = "../test_environment/users.db"  # Passe den Pfad zur Datenbank an, falls nötig

def check_user_count_in_db():
    from main import start_menu  # Lokaler Import, um zirkulären Import zu vermeiden
    import sqlite3
    from cryptography.hazmat.primitives import serialization

    DB_PATH = "../test_environment/users.db"  # Passe den Pfad an
    hardcoded_id = 9999

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        # Überprüfen, ob es bereits Einträge in der users Tabelle gibt.
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]

        if user_count == 0 and not is_notar_present():
            response = input("Es gibt noch keine Benutzer. Möchten Sie einen Notar anlegen? (ja/nein): ").strip().lower()
            if response == "ja":
                # Überprüfen, ob die Tabelle 'notar' existiert, und ggf. erstellen
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS notar (
                        id INTEGER PRIMARY KEY, 
                        public_key TEXT NOT NULL,
                        creation_time TIMESTAMP NOT NULL 
                    )
                    """
                )

                public_key_path = input(
                    "Bitte geben Sie den vollständigen Pfad zur Public-Key-Datei (PEM-Format) an: "
                ).strip()

                try:
                    # Public Key aus der Datei lesen
                    with open(public_key_path, "rb") as key_file:
                        public_key = serialization.load_pem_public_key(key_file.read())
                        public_key_pem = public_key.public_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        )

                    cursor.execute(
                        'INSERT INTO notar (id, public_key, creation_time) VALUES (?, ?, ?)',
                        (hardcoded_id, public_key_pem.decode(), time.time())
                    )
                    conn.commit()
                    print(f"Notar mit ID {hardcoded_id} wurde erfolgreich angelegt.")
                    start_menu()
                except FileNotFoundError:
                    print("Fehler: Die angegebene Datei wurde nicht gefunden. Bitte überprüfen Sie den Pfad.")
                except Exception as e:
                    print(f"Fehler beim Verarbeiten des Public Keys: {e}")
            else:
                print("Notar wird nicht angelegt. Weiter mit dem Startmenü...")
                start_menu()

        else:
            check_time()
            print("Benutzer existieren bereits. Weiter mit dem Startmenü...")
            start_menu()

    except sqlite3.Error as db_error:
        print(f"Datenbankfehler: {db_error}")
    finally:
        if conn:
            conn.close()



def check_time():
    """
    Überprüft, ob zwischen dem Anlegen des Notars und dem Anlegen des Nutzers eine bestimmte Zeit vergangen ist.
    """
    # Verbindung zur SQLite-Datenbank herstellen
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        # 1. Überprüfen, wie viele Benutzer in der Tabelle vorhanden sind
        cursor.execute("SELECT COUNT(*) FROM users;")
        user_count = cursor.fetchone()[0]

        if user_count >= 1:
            print("Benutzer existiert bereits. Check wird nicht ausgeführt.")
            return

        # 2. Erstellungszeit des Notars abrufen
        cursor.execute("SELECT creation_time FROM notar WHERE id = 9999;")
        notar_time = cursor.fetchone()

        if not notar_time:
            print("Notar nicht gefunden!")
            return

        notar_time = notar_time[0]  # Zeit aus dem Datensatz extrahieren

        # Falls `notar_time` ein Unix-Timestamp ist (float), direkt verwenden
        if isinstance(notar_time, (float, int)):
            notar_timestamp = notar_time
        elif isinstance(notar_time, str):
            # Falls es ein lesbares Datum ist, konvertieren
            notar_timestamp = time.mktime(time.strptime(notar_time, "%Y-%m-%d %H:%M:%S"))
        else:
            print("Ungültiges Zeitformat im Datensatz.")
            return

        # Aktuelle Zeit abrufen
        current_time = time.time()  # Unix-Timestamp in Sekunden

        # Zeitunterschied berechnen
        time_diff = current_time - notar_timestamp

        # 2a. Alarm auslösen, wenn Zeit überschritten wurde
        MAX_ALLOWED_TIME = 3600  # Beispiel: 1 Stunde (3600 Sekunden)
        if time_diff > MAX_ALLOWED_TIME:
            print("Zeit überschritten! Alarm wird ausgelöst.")
            
            # Notar löschen
            cursor.execute("DELETE FROM notar WHERE id = 9999;")
            conn.commit()
            
            print("Notar gelöscht. Programm wird geschlossen.")
            sys.exit()

        # 3. Normaler Betrieb
        print("Zeitlimit nicht überschritten. Normaler Betrieb wird fortgesetzt.")

    except sqlite3.Error as e:
        print(f"Datenbankfehler: {e}")
    finally:
        conn.close()


def is_notar_present() -> bool:
    """
    Überprüft, ob eine Person mit der ID 9999 in der Tabelle `notar` vorhanden ist.

    :param db_path: Pfad zur SQLite-Datenbankdatei.
    :return: True, wenn ein Eintrag mit ID 9999 in der Tabelle `notar` vorhanden ist, sonst False.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        # SQL-Abfrage, um zu überprüfen, ob ein Eintrag mit id = 9999 existiert
        cursor.execute(
            """
            SELECT 1 FROM notar WHERE id = 9999 LIMIT 1;
            """
        )
        result = cursor.fetchone()
        return result is not None  # True, wenn ein Ergebnis gefunden wurde

    except sqlite3.Error as e:
        print(f"Fehler bei der Datenbankabfrage: {e}")
        return False

    finally:
        # Verbindung schließen
        cursor.close()
        conn.close()



def get_notar_public_key():
    """
    Holt den Public Key aus der Notar Tabelle

    :return: Public Key des Notars
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try: 
        cursor.execute(
        """
        SELECT public_key FROM notar
        """
    )
        result = cursor.fetchone()
        public_key = result[0]

        return public_key
    
    except sqlite3.Error as e:
        print(f"Fehler bei der Datenbankabfrage: ")

    finally:
        cursor.close()
        conn.close()


def get_saved_notar_hash(user_id: int):
    """
    Returns the encrypted hash value of the notar key
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        cursor.execute(
        """
        SELECT encrypted_hashed_key FROM user_public_key_storage WHERE id_key_owner = ? AND id_entry_owner = ?""", (9999, user_id))

        result = cursor.fetchone()

        saved_notar_hash = result[0]

        return saved_notar_hash

    except Exception as e:
        print(f"An error occured {e}")
