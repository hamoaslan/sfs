#!/usr/bin/python3

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric  import padding
from cryptography.hazmat.backends import default_backend
# from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
import base64

def decrypt_private_key(encrypted_private_key_encoded, password: str, salt_encoded: str):
    """Entschlüsselt den Private Key mit einem Passwort und Salt."""
    # Salt aus der Base64-kodierten Form zurückholen
    salt = base64.b64decode(salt_encoded)

    # Passwort in Bytes umwandeln
    password_bytes = password.encode('utf-8')

    # Schlüsselableitung mit PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    encryption_key = kdf.derive(password_bytes)

    # Den verschlüsselten Private Key dekodieren
    encrypted_private_key = base64.b64decode(encrypted_private_key_encoded)

    # Private Key entschlüsseln
    private_key = serialization.load_pem_private_key(
        encrypted_private_key,
        password=encryption_key,
        backend=default_backend()
    )
    from generate_keys import overwrite_secret
    password = overwrite_secret()
    password_bytes = overwrite_secret()
    return private_key


def decrypt_with_private_key(user_private_key, encrypted_public_key):
    """
    Entschlüsselt einen verschlüsselten Public Key mit dem eigenen Private Key.

    :param user_private_key: Der Private Key des aktuell angemeldeten Benutzers (zum Entschlüsseln).
    :param encrypted_public_key: Der verschlüsselte Public Key des anderen Benutzers.
    :return: Der entschlüsselte Public Key (im Klartext).
    """
    decrypted_public_key = user_private_key.decrypt(
        encrypted_public_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return decrypted_public_key


# asym decryption function
def asym_decrypt(ciphertext: str, private_key) -> str:
    """
    Entschlüsselt eine asymmetrisch verschlüsselte Nachricht mit einem privaten RSA-Schlüssel.

    :param ciphertext: Die verschlüsselte Nachricht als String (UTF-8-kodiert).
    :param private_key: Der private RSA-Schlüssel, der zur Entschlüsselung verwendet wird.
    :return: Die entschlüsselte Nachricht als String.
    
    Hinweis:
    - Der verschlüsselte Text muss zuvor mit dem öffentlichen Schlüssel des privaten Schlüssels verschlüsselt worden sein.
    - Nutzt OAEP-Padding mit SHA-256 für die Entschlüsselung.
    - Falls die Entschlüsselung fehlschlägt, wird eine Ausnahme ausgelöst.
    """

    import base64
    
    # base64 decode ciperhtext
    ciphertext = base64.b64decode(ciphertext)

    # cast ciphertext string into bytes
    # ciphertext = ciphertext.encode('utf-8')

    # decrypt ciphertext
    decrypted_message = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # cast decrypted message bytes to string
    return decrypted_message.decode('utf-8')

