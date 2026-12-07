#!/usr/bin/python3

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric  import padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey



import os
import base64






def encrypt_private_key(private_key, password: str):
    """Verschlüsselt den Private Key mit einem Passwort."""
    # Passwort in Bytes umwandeln
    password_bytes = password.encode('utf-8')

    # Salt generieren
    salt = os.urandom(16)  # 16-Byte-Salt für die Schlüsselableitung

    # Schlüsselableitung mit PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    encryption_key = kdf.derive(password_bytes)

    # Private Key mit dem abgeleiteten Schlüssel verschlüsseln
    encrypted_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(encryption_key)
    )

    # Salt in Base64 kodieren
    salt_encoded = base64.b64encode(salt).decode("utf-8")
    encrypted_private_key_encoded = base64.b64encode(encrypted_private_key).decode("utf-8")
    from generate_keys import overwrite_secret
    private_key = overwrite_secret()
    password_bytes = overwrite_secret()
    password = overwrite_secret()
    return encrypted_private_key_encoded, salt_encoded


def encrypt_with_own_public_key(user_public_key, public_key_to_encrypt):
    """
    Verschlüsselt den Public Key eines anderen Benutzers mit dem eigenen Public Key.

    :param user_public_key: Der Public Key des aktuell angemeldeten Benutzers (zum Verschlüsseln).
    :param public_key_to_encrypt: Der Public Key des anderen Benutzers, der verschlüsselt werden soll.
    :return: Der verschlüsselte Public Key.
    """
    # Sicherstellen, dass der Public Key des anderen Benutzers im Bytes-Format vorliegt
    if isinstance(public_key_to_encrypt, str):
        public_key_to_encrypt = public_key_to_encrypt.encode("utf-8")

    # Optional: Du kannst einen Hash des Public Keys verschlüsseln, um die Größe zu reduzieren
    # Hashen des Public Keys, um die Nachricht auf eine kleinere, sichere Größe zu reduzieren
    hashed_public_key = hashes.Hash(hashes.SHA256())
    hashed_public_key.update(public_key_to_encrypt)
    public_key_to_encrypt = hashed_public_key.finalize()

    # Verschlüsseln mit dem eigenen Public Key
    encrypted_public_key = user_public_key.encrypt(
        public_key_to_encrypt,  # Den Hash des Public Keys des anderen Benutzers verschlüsseln
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return encrypted_public_key



# asym encryption function
def asym_encrypt(message: str, public_key: RSAPublicKey) -> str:
    # cast message str to bytes
    message = message.encode('utf-8')
    
    # encrypt message
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    # cast bytes ciphertext into string
    return base64.b64encode(ciphertext).decode('utf-8')
