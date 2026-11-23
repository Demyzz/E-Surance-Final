import sqlite3 #connects and run SQL
import threading #allows for multiple threads to run at once
import uuid #generates unique IDs for each user
from datetime import datetime, timezone #gets the current date and time

class DuplicateError(Exception):
    # Raised when trying to add a user that already exists in the database.
    pass



NUMBERED_TABLES= {
    "policies": ("policy_no", "POL"),
    "payments": ("reference", "PAY"),
    "claims": ("claim_no", "CLM"),
    } #Python configuration dictionary for the database

        # Users table \/
SCHEMA = """
    CREATE TABLE IF NOT EXISTS users (
        id  INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL, --random characters added to the password before hashing
        full_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('customer', 'agent', 'administrator')),
        created_at TEXT NOT NULL --records the exact date and time when a user's account was created 

    );
    
    ---table to store insurance policies
    CREATE TABLE IF NOT EXISTS policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        policy_no TEXT UNIQUE NOT NULL,
        customer_id INTEGER NOT NULL REFERENCES users(id),
        agent_id INTEGER NOT NULL REFERENCES users(id),
        policy_type TEXT NOT NULL CHECK(policy_type IN('LIFE', 'HEALTH', 'MOTOR', 'PROPERTY')),
        coverage REAL NOT NULL CHECK (coverage >= 0), -- make sure the numbers are not negative
        premium REAL NOT NULL CHECK (premium >= 0), --same thing here
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (status IN ('ACTIVE', 'EXPIRED', 'CANCELLED'))
        );
        
    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT UNIQUE NOT NULL,
        policy_id INTEGER NOT NULL REFERENCES policies(id),
        amount REAL NOT NULL CHECK (amount >= 0),
        paid_by INTEGER NOT NULL REFERENCES users(id),
        paid_at TEXT NOT NULL
        );
    
    CREATE TABLE IF NOT EXISTS claims (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        claim_no TEXT UNIQUE NOT NULL,
        policy_id INTEGER NOT NULL REFERENCES policies(id),
        description TEXT NOT NULL,
        amount REAL NOT NULL CHECK (amount >= 0),
        status TEXT NOT NULL DEFAULT 'PENDING'
            CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
        filed_at TEXT NOT NULL,
        decision_at TEXT,
        decided_by INTEGER REFERENCES users(id),
        remarks TEXT
    );

    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        claim_id INTEGER NOT NULL REFERENCES claims(id),
        filename TEXT NOT NULL,
        size INTEGER NOT NULL CHECK (size >= 0),
        sha256_hash TEXT NOT NULL,  --stores the hash of the document for integrity verification
        sent_by INTEGER NOT NULL REFERENCES users(id),
        sent_to TEXT,
        sent_at TEXT NOT NULL
    );

    --- Indexes for faster lookups
    CREATE INDEX IF NOT EXISTS idx_policies_customers ON policies(customer_id);
    CREATE INDEX IF NOT EXISTS idx_policies_agents ON policies(agent_id);
    CREATE INDEX IF NOT EXISTS idx_payments_policy ON payments(policy_id);
    CREATE INDEX IF NOT EXISTS idx_claims_policy ON claims(policy_id);
    CREATE INDEX IF NOT EXISTS idx_documents_claim ON documents(claim_id);
    """

def now_iso():
    #Current UTC time UTC as text
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class Database:
    def __init__(self, path="esurance.db"):
        self._conn = sqlite3.connect(path, check_same_thread=False) #creates database file if it doesn't exist and connects to it
        self._conn.row_factory = sqlite3.Row #allows for accessing columns by name
        self._conn.execute("PRAGMA foreign_keys = ON") #enables foreign key constraints
        
        self._lock = threading.Lock() #ensures that only one thread can access the database at a time
        with self._lock, self._conn:
            self._conn.executescript(SCHEMA) #executes the schema to create tables if they don't exist

    def close(self):
        with self._lock:
            self._conn.close() #closes the database connection

    def _one(self, sql, params = ()):  
        with self._lock:
            row = self._conn.execute(sql, params).fetchone() #executes the SQL query and fetches one row
        return dict(row) if row else None #returns the row as a dictionary or None if no row was found

    def _all(self, sql, params = ()):
        with self._lock:
            rows =self._conn.execute(sql, params).fetchall() #executes the SQL query and fetches all rows
            return[dict(row) for row in rows] #returns the rows as a list of dictionaries

    def _insert_numbered(self, table, values):
        #insert a row and give it a readable number, in one transaction
        #number comes the row id so two threads cant be the same and we never have to search for the next number.
        number_column, prefix = NUMBERED_TABLES[table] #KeyError if table is wrong
        columns = [number_column] + list(values)
        marks = ", ".join("?" * len(columns)) 
            
        #the number is not known so we use a placeholder for it \/
        params = ["TMP-" + uuid.uuid4().hex] + list(values.values()) #temporary number to satisfy the UNIQUE constraint
        year = datetime.now(timezone.utc).year
        with self._lock, self._conn: #lock then commit or roll back error
            cur = self._conn.execute(
                f"INSERT INTO {table} ({', '.join (columns)}) VALUES ({marks})", params,
                )
            row_id = cur.lastrowid 
            number = f"{prefix}-{year}-{row_id:04d}" 
            self._conn.execute(
                f"UPDATE {table} SET {number_column} = ? WHERE id = ?", (number, row_id),
            )
            return row_id, number

#users \/
    def create_user(self, username, password_hash, salt, full_name, role):
        #add a user and return the new user's id
        try:
                with self._lock, self._conn:
                    cur = self._conn.execute(
                        "INSERT INTO users (username, password_hash, salt, full_name, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (username, password_hash, salt, full_name, role, now_iso()),
                    )
                return cur.lastrowid
        except sqlite3.IntegrityError as e:
                if "UNIQUE" in str(e):
                    raise DuplicateError(f"User '{username}' already exists")
                raise #check or foreign key constraint failure

    def get_user_by_username(self, username):
        #get a user by username
        return self._one("SELECT * FROM users WHERE username = ?", (username,))

    def get_user_by_id(self, user_id):
        #get a user by id
        return self._one("SELECT * FROM users WHERE id = ?", (user_id,))

    def list_users(self, role=None):
        #All users or only the users with one role
        columns = "id, username, full_name, role, created_at" #defining this so password hash isnt part of it
        if role is None:
            return self._all(f"SELECT {columns} FROM users ORDER BY id")
        return self._all(
            f"SELECT {columns} FROM users WHERE role = ? ORDER BY id", (role,)
        )
           