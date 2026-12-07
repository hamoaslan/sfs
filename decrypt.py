#!/usr/bin/python3

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric  import padding
from cryptography.fernet import Fernet

import json




def decrypt_payload_in_place(path_file, sym_key):
    cipher = Fernet(sym_key.encode("utf-8"))

    # read encrypted file
    with open (path_file, "rb") as f:
        # get header size 
        header_bytes = b""
        while not header_bytes.endswith(b"\n\n"):
            header_bytes += f.read(1)
        header = json.loads(header_bytes.decode("utf-8"))
        header_size = len(header_bytes)

        payload_length = header["payload"]
        metadata_length = header["metadata"]

        # read encrypted payload
        encrypted_payload = f.read(payload_length)

    # decrypt payload
    decrypted_payload = cipher.decrypt(encrypted_payload)

    return decrypted_payload.decode("utf-8")

    # # overwrite ciphertext with decrypted payload
    # with open(path_file, "r+b") as f:
    #     # jump to first byte of payload
    #     f.seek(header_size)
    #     # write decrypted payload
    #     f.write(decrypted_payload)

