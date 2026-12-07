#!/usr/bin/python3

import os
import stat
import shutil
import subprocess
from pathlib import Path
import sqlite3

# Relative path for test environment
path_rel = "../test_environment/"

# Function to create a Linux user group
def create_group(group_name):
    try:
        # Check if group already exists
        check_group = subprocess.run(['getent', 'group', group_name], capture_output=True, text=True)
        if check_group.returncode == 0:
            print(f"Group '{group_name}' already exists.")
            return

        # Create group
        subprocess.run(['sudo', 'groupadd', group_name], check=True)
        print(f"Group '{group_name}' created successfully.")
    except subprocess.CalledProcessError as e:
        print(f"Error while creating group '{group_name}': {e}")
    except Exception as ex:
        print(f"An unexpected error occurred: {ex}")

# Function to create a secure folder with group permissions
def create_secure_folder(folder_name, group_name):
    try:
        # Create directory
        os.makedirs(path_rel + folder_name, exist_ok=True)
        print(f"Directory '{folder_name}' created")

        # Change group ownership
        shutil.chown(path_rel + folder_name, group=group_name)
        print(f"Changed group of folder '{folder_name}' to '{group_name}'")

        # Set permissions
        os.chmod(path_rel + folder_name, stat.S_IRWXU | stat.S_IRWXG)
        print(f"Permissions for directory '{folder_name}' changed: Only group '{group_name}' has access")
    except PermissionError:
        print(f"Error: No permissions to change directory permissions.")
    except FileNotFoundError:
        print(f"Error: Group '{group_name}' does not exist.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

# Main function to set up the test environment
def setup_test_environment():
    # Create group and secure folder
    group_name = "secure_app"
    folder_name = "secure_folder"
    create_group(group_name)
    create_secure_folder(folder_name, group_name)

    # Filenames and paths
    filename_db = "users.db"
    dir_name_test_environment = "test_environment"
    rel_path_test_environment = "../" + dir_name_test_environment
    rel_path_db = rel_path_test_environment + "/" + filename_db

    # Step 1: Create a directory for the test environment
    path_test_environment = Path(rel_path_test_environment)
    path_test_environment.mkdir(parents=True, exist_ok=True)
    print("Directory 'test_environment' created or already existed")

    # Step 2: Remove the old database, if it exists
    path_db = Path(rel_path_db)
    if path_db.exists():
        path_db.unlink()
        print("The old database file was removed")
    else:
        print("No database file to remove")

    # Step 3: Create a new database instance
    path_sql_file = "users.sql"

    conn_db = sqlite3.connect(rel_path_db)
    cursor = conn_db.cursor()

    try:
        with open(path_sql_file, 'r') as file:
            sql_script = file.read()
        cursor.executescript(sql_script)
        print(f"The database '{filename_db}' was created successfully")
    except FileNotFoundError:
        print(f"SQL file '{path_sql_file}' not found. Database creation aborted.")
    except sqlite3.Error as e:
        print(f"Error when creating database: '{e}'")
    finally:
        conn_db.close()

    # Step 4: Set database permissions to match secure_folder
    try:
        shutil.chown(rel_path_db, user="sfsuser", group=group_name)
        os.chmod(rel_path_db, stat.S_IRWXU | stat.S_IRWXG)
        print(f"Permissions for database '{filename_db}' updated to match 'secure_folder'.")
    except PermissionError as e:
        print(f"Error: Could not change permissions for '{filename_db}': {e}")
    except Exception as e:
        print(f"An unexpected error occurred while setting permissions for '{filename_db}': {e}")

# Entry point of the script
if __name__ == "__main__":
    setup_test_environment()

