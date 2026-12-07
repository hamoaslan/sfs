#!/usr/bin/python3

import os
import grp
import threading
from login import login_user
from registration import register_user
from notar import check_user_count_in_db
import file

is_logged_out = False  # Benutzer-Status: Eingeloggt oder ausgeloggt
group_name = "secure_app"
logout_timer = None
TIMEOUT = 500  # Zeit in Sekunden bis zum automatischen Logout (z. B. 5 Minuten)

def reset_timer():
    """Setzt den Logout-Timer zurück."""
    global logout_timer
    if logout_timer:
        logout_timer.cancel()
    logout_timer = threading.Timer(TIMEOUT, auto_logout)
    logout_timer.start()


def auto_logout():
    """Automatisch den Benutzer ausloggen, wenn der Timer abläuft."""
    global is_logged_out
    is_logged_out = True  # Benutzer wird ausgeloggt
    clear_screen()
    print("\nInaktivitätszeit überschritten. Sie wurden automatisch ausgeloggt.")



def change_os_group():
    try:
        gid = grp.getgrnam(group_name).gr_gid
        os.setgid(gid)
    except PermissionError:
        print("Error: No permission for running the application in the necessary group")

def clear_screen() -> None:
    """Cleared Terminal"""
    os.system('cls' if os.name == 'nt' else 'clear')

def show_help_menu() -> None:
    """Zeigt das Hilfsmenü mit verschiedenen Operationen"""
    print("Willkommen zu unserem SRN-Project\n")
    print("Options:")
    print("  register  - Registriere einen neuen Benutzer")
    print("  login     - Log in mit einem bestehenden Benutzer")
    print("  exit      - System verlassen")
    print("  help      - Zeigt den Hilfebildschirm")

def start_menu():
    """Start Menu gibt Benutzern die Möglichkeit, sich einzuloggen"""
    while True:
        clear_screen()
        show_help_menu()

        choice = input("> ").strip().lower()

        if not choice:
            continue

        if choice == 'register':
            clear_screen()
            register_user()
            continue
        if choice == 'login':
            clear_screen()
            result = login_user()
            if result:
                file_menu()  # Direkt ins Datei-Menü wechseln
                continue

        if choice == 'help':
            clear_screen()
            show_help_menu()
            continue

        if choice == 'exit':
            exit()

        else:
            print("Ungültige Eingabe, bitte wählen Sie eine der verfügbaren Optionen.")



def show_file_menu():
    """Hilfsmenü für Operationen im Datei-Menü"""
    print("Willkommen zu Ihrer Dokumentenablage")
    print("Hier liegen Ihre Dateien. ")
    print("Options:")
    print("  show files         - Alle Dateien anzeigen")
    print("  select             - Eine Datei auswählen")
    print("  add file           - Eine Datei zum System hinzufügen")
    print("  grant permission   - Einem anderen Nutzer Zugriff auf eine Datei gewähren")
    print("  logout             - Ausloggen")
    print("  exit               - Das System verlassen")
    print("  help               - Zeigt den Hilfebildschirm")

def file_menu():
    """Datei-Menü -> Dateien einsehen"""
    global is_logged_out
    reset_timer()  # Timer starten, da der Benutzer hier eingeloggt ist

    clear_screen()
    show_file_menu()

    while True:
        if is_logged_out:
            # Wenn der Benutzer ausgeloggt ist, ins Startmenü wechseln
            is_logged_out = False  # Status zurücksetzen
            start_menu()
            return


        reset_timer()  # Timer bei jeder Benutzerinteraktion zurücksetzen

        choice = input("> ").strip().lower()

        if not choice:
            continue

        if choice == "show files":
            clear_screen()
            if not file.show_user_files():
                print("Ihre Dateien können nicht angezeigt werden. Versuchen Sie es ggf. nochmal.")

        elif choice == "select":
            clear_screen()
            file.select_file()

        elif choice == "add file":
            clear_screen()
            if file.add_file():
                print("Die Datei wurde verschlüsselt und erfolgreich im System gespeichert.")
            else:
                print("Vorgang abgebrochen. Die Datei wurde nicht im System gespeichert.")

        elif choice == "logout":
            clear_screen()
            if logout_timer:
                logout_timer.cancel()  # Timer stoppen, da der Benutzer sich manuell abmeldet
            start_menu()
            return

        elif choice == "exit":
            clear_screen()
            if logout_timer:
                logout_timer.cancel()  # Timer stoppen, da der Benutzer das Programm beendet
            exit()

        elif choice == "help":
            show_file_menu()

        elif choice == "grant permission":
            clear_screen()
            file.grant_permission_for_file()

        else:
            print("Ungültige Eingabe, bitte wählen Sie eine der verfügbaren Optionen.")



if __name__ == '__main__':
    check_user_count_in_db()
    change_os_group()
    start_menu()
