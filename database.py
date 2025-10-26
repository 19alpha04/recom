import sqlite3
import bcrypt

def init_db():
    conn = sqlite3.connect('patients.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS patients (
        full_name TEXT,
        address TEXT,
        phone_number TEXT,
        age INTEGER,
        aadhar TEXT UNIQUE,
        gender TEXT,
        username TEXT UNIQUE,
        password TEXT
    )''')
    conn.commit()
    conn.close()

def register_user(full_name, address, phone_number, age, aadhar, gender, username, password):
    conn = sqlite3.connect('patients.db')
    c = conn.cursor()
    try:
        # Hash password
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
        c.execute('''INSERT INTO patients (full_name, address, phone_number, age, aadhar, gender, username, password)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (full_name, address, phone_number, age, aadhar, gender, username, hashed))
        conn.commit()
        return True, "Registration successful!"
    except sqlite3.IntegrityError as e:
        if "username" in str(e):
            return False, "Username already exists"
        elif "aadhar" in str(e):
            return False, "Aadhar Card Number already registered"
        return False, "Registration failed"
    finally:
        conn.close()

def authenticate_user(username, password):
    conn = sqlite3.connect('patients.db')
    c = conn.cursor()
    c.execute("SELECT password FROM patients WHERE username = ?", (username,))
    result = c.fetchone()
    conn.close()
    if result:
        stored_hash = result[0]
        return bcrypt.checkpw(password.encode('utf-8'), stored_hash)
    return False