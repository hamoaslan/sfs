#!/usr/bin/python3

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric import padding
import json


from asymetric_encrypt import asym_encrypt
import login
import generate_keys
import queries
import global_const




def first_encrypt_file(file_path: str, sym_key, clear_file_name: str):
    # check if notar is active
    notar = login.is_notar_present() 
    
    # read content of file
    with open(file_path, 'rb') as f:
        data = f.read()

    # encrypt payload
    encrypted_data = sym_encrypt_payload(data, sym_key)
    length_payload = len(encrypted_data)
    length_metadata = 0

    if notar:
        # gather metadata
        metadata = json.dumps({
            "owner": login.user_id,
            "filename": clear_file_name,
            "symmetric_file_key": sym_key
        })

        # fetch notar private key
        pk_notar = queries.db_fetch(
            global_const.DB_FILE_NAME,
            "notar",
            "public_key",
            "id = ?",
            (9999,)
        )

        pk_notar = pk_notar[0][0]
        pk_notar = generate_keys.cast_pem_into_public_key(pk_notar)

        if not isinstance(pk_notar, RSAPublicKey):
            raise TypeError("Der Schlüssel des Notars ist möglicherweise beschädigt")

        # encrypt metadata 
        encrypted_metadata = asym_encrypt(metadata, pk_notar) 
        encrypted_metadata = encrypted_metadata.encode('utf-8')
        length_metadata = len(encrypted_metadata)

    # create header
    header = json.dumps({
        "payload": length_payload,
        "metadata": length_metadata
    })

    # cast strings to bytes
    header = header.encode('utf-8')

    # concatenate payload and metadata
    with open (file_path, "wb") as f:
        f.write(header)
        f.write(b"\n\n")
        f.write(encrypted_data)
        if notar:
            f.write(encrypted_metadata)


def encrypt_payload_in_place(file_path: str, new_data: str, sym_key):
    notar = login.is_notar_present() 

    with open(file_path, 'rb') as f:

        header_bytes = b""
        while not header_bytes.endswith(b"\n\n"):
            header_bytes += f.read(1)
        header = json.loads(header_bytes.decode("utf-8"))
        header_size = len(header_bytes)

        payload_length = header["payload"]
        metadata_length = header["metadata"]

        f.seek(payload_length)
        encrypted_metadata = f.read(metadata_length)
    
    
    encrypted_data = sym_encrypt_payload(new_data.encode("utf-8"),sym_key)
    new_payload_length = len(encrypted_data)


    header = json.dumps({
        "payload": new_payload_length,
        "metadata": metadata_length
    })

    # cast strings to bytes
    header = header.encode('utf-8')

    # concatenate payload and metadata
    with open (file_path, "wb") as f:
        f.write(header)
        f.write(b"\n\n")
        f.write(encrypted_data)
        if notar:
            f.write(encrypted_metadata)


        
    

def sym_encrypt_payload(data, key) -> bytes:
    # cast data to bytes
    data = bytes(data)
    cipher = Fernet(key.encode("utf-8"))
    encrypted_data = cipher.encrypt(data)
    return encrypted_data
