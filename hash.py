import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.backends import default_backend
import json
import login

# Funktion die einen String bekommt und den Hash dieses Strings ausgibt
def hash_string(string_to_hash):
    hash_object = hashlib.sha256(string_to_hash.encode())
    hash_hex = hash_object.hexdigest()
    return hash_hex


def hash_password_with_salt(password: str, salt: str):
    """
    Hashed ein Password mit dem gegebenen Salt unter der Verwendung von SHA-256

    :param password: Das Passwort welches gehasht werden soll
    :param salt: Der Salt der mit dem Password kombiniert werden soll. 
    :return: Der SHA-256 Hash wird zurückgegeben
    """
    combined = salt + password

    hash_object = hashlib.sha256(combined.encode())
    hash_hex = hash_object.hexdigest()
    return hash_hex
    


def hash_public_key(public_key):
    """
    Hasht den angegebenen Public Key.

    :param public_key: Der Public Key als String, Bytes oder PublicKey-Objekt.
    :return: Der SHA-256-Hash des Public Keys.
    """
    # Wenn der Public Key ein String ist, konvertiere ihn in Bytes
    if isinstance(public_key, str):
        public_key = public_key.encode("utf-8")
    
    # Wenn der Public Key ein Bytes-Objekt ist, lade ihn als PublicKey-Objekt
    if isinstance(public_key, bytes):
        public_key = load_pem_public_key(public_key, backend=default_backend())

    # Exportiere den Public Key in Byte-Format (PEM oder DER)
    if isinstance(public_key, rsa.RSAPublicKey):  # Prüfen, ob es sich um ein PublicKey-Objekt handelt
        public_key_bytes = public_key.public_bytes(
            encoding=Encoding.PEM,  # Oder Encoding.DER, falls du DER bevorzugst
            format=PublicFormat.SubjectPublicKeyInfo
        )
    else:
        raise TypeError("Ungültiger Public Key. Er muss ein String, Bytes oder PublicKey-Objekt sein.")
    
    # Hashen des Public Keys mit SHA-256
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key_bytes)
    return digest.finalize()


def hash_files_table_entry(id_file: int, id_user: int, file_path: str) -> str:
        # Create a string in json format with all variables
        db_entry = json.dumps({
            "id": id_file,
            "id_owner": id_user,
            "file_path": file_path 
        })

        # hash json string
        return hash_string(db_entry)
