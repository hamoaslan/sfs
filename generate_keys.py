#!/usr/bin/python3

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPrivateKey
from cryptography.fernet import Fernet

import queries
import global_const
import login
import encrypt
from hash import hash_string
import json
import string
import secrets


DB_PATH = "../test_environment/users.db"  # Anpassung des Datenbankpfads


def generate_rsa_keys():
    """Generiert ein RSA-Schlüsselpaar und gibt den Private und Public Key zurück."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()

    return private_key, public_key

def generate_symetrical_key():
    key = Fernet.generate_key()
    return key.decode("utf-8")


def cast_pem_into_public_key(pem_public_key) -> RSAPublicKey:
    public_key = serialization.load_pem_public_key(pem_public_key.encode())
    return public_key


def cast_pem_into_private_key(pem_private_key) -> RSAPrivateKey:
    private_key = serialization.load_pem_private_key(pem_private_key.encode())
    return private_key


def is_valid_rsa_key(key) -> bool:
    if isinstance(key, RSAPublicKey):
        return True
    elif isinstance(key, RSAPrivateKey):
        return True
    else:
        return False

def public_key_is_untampered(id_of_user_to_check: int) -> bool:
    """
    Checks if the private key for a user specified by id was tampered in the DB

    :param id_od_user_to_check: The id of the user, for which the logged in user wants to check the private key for tampering
    :return: boolean, true if private key was not tampered, false otherwise
    """
    # db query for public key in table users
    public_key = queries.db_fetch(
        global_const.DB_FILE_NAME,
        'users',
        'public_key', 
        "id = ?", 
        (id_of_user_to_check,)
    )
    # db query for encrypted hash of privte key in table user_public_key_storage    
    stored_hashed_private_key = queries.db_fetch(
        global_const.DB_FILE_NAME,
        'user_public_key_storage',
        "id_entry_owner = ? AND id_key_owner = ?",
        (login.user_id, id_of_user_to_check)
    )

    # hash the public_key from table 'users'
    hashed_key_for_comparison = hashes.Hash(hashes.SHA256())
    hashed_key_for_comparison.update(public_key)
    hashed_key_for_comparison = hashed_key_for_comparison.finalize()

    # compare the two hashed, return true if they are equal, false otherwise    
    if hashed_key_for_comparison == stored_hashed_private_key:
        return True
    else:
        return False


def overwrite_secret(length: int = 16) -> str:
    """
    Generiert einen sicheren, zufälligen String. 

    :param length: Die Länge des zu generirenden Strings (default 16 Zeichen)
    :return: Ein sicherer, zufälliger String
    """
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(characters) for _ in range(length))

    
