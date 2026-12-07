import sqlite3

def db_fetch(database, table_name, columns, where_clause=None, params=None):
    try:
        connection = sqlite3.connect(database)
        cursor = connection.cursor()
        
        if isinstance(columns, list):
            columns_str = ", ".join(columns)
        elif isinstance(columns, str):
            columns_str = columns
    
        query = f"SELECT {columns_str} FROM {table_name}"
        
        if where_clause:
            query += f" WHERE {where_clause}"
        
        cursor.execute(query, params or ())
        
        return cursor.fetchall()
    except sqlite3.Error as e:
        print(f"Ein Fehler ist aufgetreten: {e}")
        return []
    finally:
        if connection:
            connection.close

def user_exists(database, table_name, username, password):
    result = db_fetch(
        database,
        table_name,
        ["username", "password"],
        where_clause="username = ? AND password = ?",
        params=(username,password)
    )
    return len(result) > 0

    import sqlite3

def db_insert(database, table_name, columns, values):
    """
    Inserts data into a table.

    :param database: Path to the SQLite database file.
    :param table_name: Name of the table to insert data into.
    :param columns: A list of columns to be populated.
    :param values: A tuple or a list of tuples with the values to insert.
    :return: The number of rows inserted or -1 in case of an error.
    """
    try:
        # Establish connection to the database
        connection = sqlite3.connect(database)
        cursor = connection.cursor()

        # Generate the SQL query
        columns_str = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        query = f"INSERT INTO {table_name} ({columns_str}) VALUES ({placeholders})"

        # Insert single record or multiple records
        if isinstance(values[0], (list, tuple)):
            cursor.executemany(query, values)
        else:
            cursor.execute(query, values)

        # Commit the changes and return the number of rows
        connection.commit()
        return cursor.rowcount
    except sqlite3.Error as e:
        print(f"An error occurred: {e}")
        return -1
    finally:
        if connection:
            connection.close()
