#!/bin/bash

# Variablen für die Dateinamen
PRIVATE_KEY_FILE="private_key.pem"
PUBLIC_KEY_FILE="public_key.pem"

# Funktion zur Erzeugung des Schlüsselpaares
generate_keys() {
    echo "Erzeuge ein neues Schlüsselpaar..."
    
    # Privaten Schlüssel erzeugen
    openssl genpkey -algorithm RSA -out "$PRIVATE_KEY_FILE" -pkeyopt rsa_keygen_bits:2048
    if [ $? -ne 0 ]; then
        echo "Fehler beim Erstellen des privaten Schlüssels."
        exit 1
    fi
    echo "Privater Schlüssel gespeichert in: $PRIVATE_KEY_FILE"

    # Öffentlichen Schlüssel aus dem privaten Schlüssel extrahieren
    openssl rsa -pubout -in "$PRIVATE_KEY_FILE" -out "$PUBLIC_KEY_FILE"
    if [ $? -ne 0 ]; then
        echo "Fehler beim Extrahieren des öffentlichen Schlüssels."
        exit 1
    fi
    echo "Öffentlicher Schlüssel gespeichert in: $PUBLIC_KEY_FILE"
}

# Prüfen, ob die Dateien bereits existieren
if [ -f "$PRIVATE_KEY_FILE" ] || [ -f "$PUBLIC_KEY_FILE" ]; then
    echo "Warnung: Dateien $PRIVATE_KEY_FILE oder $PUBLIC_KEY_FILE existieren bereits."
    read -p "Möchten Sie diese überschreiben? (ja/nein): " choice
    if [[ "$choice" != "ja" ]]; then
        echo "Abbruch."
        exit 0
    fi
    # Bestehende Dateien löschen
    rm -f "$PRIVATE_KEY_FILE" "$PUBLIC_KEY_FILE"
fi

# Schlüssel generieren
generate_keys
echo "Schlüsselpaar erfolgreich erstellt!"
