from pathlib import Path
from typing import List
import json
from asymetric_decrypt import asym_decrypt
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

def get_notar_sk() -> RSAPrivateKey:

    # ask user for pem file
    private_key_path = input(
        "Bitte geben Sie den vollständigen Pfad zur Private-Key-Datei (PEM-Format) an: "
        ).strip()

    try:
    # Public Key aus der Datei lesen
        with open(private_key_path, "rb") as key_file:
            private_key = serialization.load_pem_private_key(key_file.read(), None)

            if not isinstance(private_key, RSAPrivateKey):
                raise TypeError("Private Key konnte nicht korrekt eingelesen werden.")


    except Exception as e:
        print(f"Fehler beim Verarbeiten des Private Keys: {e}")
        
    return private_key


def get_directory_path() -> str:

    while True:
        directory_path = input("Bitte geben Sie den absoluten Pfad zum Verzeichnis mit den verschlüsselten Dateien ein: ").strip()
        dir_path = Path(directory_path)

        if dir_path.is_absolute() and dir_path.is_dir():
            return str(dir_path.as_posix() + "/") if not str(dir_path).endswith("/") else str(dir_path.as_posix())
        else:
            print(f"'{directory_path}' ist kein gültiger Ordnerpfad. Bitte versuchen Sie es erneut.")


def create_directory_for_encrypted_files() -> str:

    while True:
        directory_path = input("Pfad eingeben, unter dem die entschlüssleten Dateien gespeichert werden sollen: ").strip()
        dir_path = Path(directory_path).resolve()  # Resolves to an absolute path

        try:
            if dir_path.exists() and dir_path.is_dir():
                print(f"Der Ordner '{dir_path}' existiert bereits.")
            else:
                dir_path.mkdir(parents=True, exist_ok=True)  # Create the directory
                print(f"Der Ordner '{dir_path}' wurde erstellt.")
            # make sure path has trailing '/'
            return str(dir_path.as_posix() + "/") if not str(dir_path).endswith("/") else str(dir_path.as_posix())
        except Exception as e:
            print(f"Fehler beim Erstellen des Ordners: {e}. Bitte versuchen Sie es erneut.")

def list_files_in_directory(directory_path: str) -> List[str]:

    try:
        dir_path = Path(directory_path)
        
        if not dir_path.is_dir():
            raise ValueError(f"'{directory_path}' ist kein gültiges Verzeichnis.")
        
        # List all files in the directory
        files = [file.name for file in dir_path.iterdir() if file.is_file()]
        return files
    except Exception as e:
        print(f"Fehler beim Einlesen des Verzeichnisses: {e}")
        return []


def write_decrypted_file(path_file: str, id_owner: int, decrypted_payload: bytes):
    filename = Path(path_file).name

    try:
        with open(path_file, 'wb') as file:  # Open file in binary write mode
            # Write the header
            header = f"Erstellt durch Nutzer (ID): {id_owner}\n\n"
            file.write(header.encode('utf-8'))  # Convert the header string to bytes and write
            
            # Write the payload
            file.write(decrypted_payload)
            
        print(f"Datei '{filename}' wurde erfolgreich erstellt.")
    except Exception as e:
        print(f"Fehler beim Erstellen der Datei: {e}")


def notar_decrypt_all() -> bool: 

    # 1. get private key of notar 
    notar_sk = get_notar_sk()

    if notar_sk == None:
        print("Abbruch: Der Private Key konnte nicht eingelesen werden, oder ist fehlerhaft")
        return False
    # 2. get directory with encrypted files and list all files
    directory_path_enc_files = get_directory_path()
    files_list = list_files_in_directory(directory_path_enc_files)

    # 3. create a new directory for decrypted files (if not already existing)
    directory_path_dec_files = create_directory_for_encrypted_files()
    # 4. for every file in directory
    for filename in files_list:
        path_file = directory_path_enc_files + filename

        # 1. get header, payload and metadata    with open (path_file, "rb") as f:
        with open (path_file, "rb",) as f:
            # get header size 
            header_bytes = b""
            while True:
                byte = f.read(1)
                if not byte:
                    raise ValueError("Dateiende erreicht, bevor Header vollständig eingelesen.")
                header_bytes += byte
                if b"}" in header_bytes:
                    break
            header = json.loads(header_bytes.decode("utf-8"))
            header_size = len(header_bytes)

            # 2. save lenghts of payload and metadata 
            payload_length = header["payload"]
            metadata_length = header["metadata"]

            # 3. read in payload
            encrypted_payload = f.read(payload_length)

            # 4. read in metadata 
            encrypted_metadata = f.read(metadata_length).decode('utf-8')

        # 5. decrypt metadata
        decrypted_metadata = asym_decrypt(encrypted_metadata, notar_sk) 
        # 6. save sym_key, owner and name
        parsed_metadata = json.loads(decrypted_metadata)

        id_owner = int(parsed_metadata["owner"])
        sym_key = parsed_metadata["symmetric_file_key"]
        clear_filename = parsed_metadata["filename"]

        # 7. decrypt payload
        cipher = Fernet(sym_key.encode("utf-8"))
        
        decrypted_payload = cipher.decrypt(encrypted_payload)

        # 8. write decrypted file (own function)
        write_decrypted_file(directory_path_dec_files + clear_filename, id_owner, decrypted_payload)

    return True


# run the notar script
notar_decrypt_all()
