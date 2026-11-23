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
        agent_id INTEGER REFERENCES users(id), --can be empty: a policy made by an administrator has no agent
        policy_type TEXT NOT NULL CHECK(policy_type IN('LIFE', 'HEALTH', 'MOTOR', 'PROPERTY')),
        coverage REAL NOT NULL CHECK (coverage > 0), -- must be more than zero
        premium REAL NOT NULL CHECK (premium > 0), --same thing here
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (status IN ('ACTIVE', 'EXPIRED', 'CANCELLED'))
        );
        
    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reference TEXT UNIQUE NOT NULL,
        policy_id INTEGER NOT NULL REFERENCES policies(id),
        amount REAL NOT NULL CHECK (amount > 0),
        paid_by INTEGER NOT NULL REFERENCES users(id),
        paid_at TEXT NOT NULL
        );
    
    CREATE TABLE IF NOT EXISTS claims (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        claim_no TEXT UNIQUE NOT NULL,
        policy_id INTEGER NOT NULL REFERENCES policies(id),
        description TEXT NOT NULL,
        amount REAL NOT NULL CHECK (amount > 0),
        status TEXT NOT NULL DEFAULT 'PENDING'
            CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
        filed_at TEXT NOT NULL,
        decided_at TEXT,
        decided_by INTEGER REFERENCES users(id),
        remarks TEXT
    );

    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        claim_id INTEGER NOT NULL REFERENCES claims(id),
        filename TEXT NOT NULL,
        size INTEGER NOT NULL CHECK (size >= 0),
        sha256 TEXT NOT NULL,  --stores the hash of the document for integrity verification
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

    #insurance methods
    @staticmethod
    def _scope(role, user_id):
        #A condition on the policies table, and its parameters.
        if role == "administrator":
            return "1 = 1", ()
        if role == "customer":
            return "p.customer_id = ?", (user_id,)
        if role == "agent":
            return "p.agent_id = ?", (user_id,)
        raise ValueError(f"unknown role: {role}")


    #Policies
    _POLICY_SELECT = (
        "SELECT p.id, p.policy_no, p.policy_type, p.coverage, p.premium,"
        " p.start_date, p.end_date, p.status,"
        " cu.username AS customer, ag.username AS agent"
        " FROM policies p"
        " JOIN users cu ON cu.id = p.customer_id"
        " LEFT JOIN users ag ON ag.id = p.agent_id"
    )

    def create_policy(self, customer_id, agent_id, policy_type, coverage,
                      premium, start_date, end_date):
        #Add a policy (status ACTIVE) and return its number.
        _, number = self._insert_numbered("policies", dict(
            customer_id=customer_id, agent_id=agent_id, policy_type=policy_type,
            coverage=coverage, premium=premium,
            start_date=start_date, end_date=end_date))
        return number

    def get_policy(self, policy_no, role, user_id):
        #One policy, only if it is in this user's scope. Otherwise None.
        where, params = self._scope(role, user_id)
        return self._one(
            f"{self._POLICY_SELECT} WHERE p.policy_no = ? AND {where}",
            (policy_no, *params))

    def list_policies(self, role, user_id):
        where, params = self._scope(role, user_id)
        return self._all(f"{self._POLICY_SELECT} WHERE {where} ORDER BY p.id", params)

    #Payments
    def create_payment(self, policy_id, amount, paid_by):
        """Add a payment. Returns (reference, paid_at)."""
        paid_at = now_iso()
        _, reference = self._insert_numbered("payments", dict(
            policy_id=policy_id, amount=amount, paid_by=paid_by, paid_at=paid_at))
        return reference, paid_at

    def list_payments(self, role, user_id):
        where, params = self._scope(role, user_id)
        return self._all(
            "SELECT pay.id, pay.reference, p.policy_no, pay.amount, pay.paid_at,"
            " u.username AS paid_by"
            " FROM payments pay"
            " JOIN policies p ON p.id = pay.policy_id"
            " JOIN users u ON u.id = pay.paid_by"
            f" WHERE {where} ORDER BY pay.id", params)

    #Claims
    _CLAIM_SELECT = (
        "SELECT c.id, c.claim_no, p.policy_no, c.description, c.amount, c.status,"
        " c.filed_at, c.decided_at, dec.username AS decided_by, c.remarks"
        " FROM claims c"
        " JOIN policies p ON p.id = c.policy_id"
        " LEFT JOIN users dec ON dec.id = c.decided_by"
    )

    def create_claim(self, policy_id, description, amount):
        """Add a claim (status PENDING) and return its number."""
        _, number = self._insert_numbered("claims", dict(
            policy_id=policy_id, description=description, amount=amount,
            filed_at=now_iso()))
        return number

    def get_claim(self, claim_no, role, user_id):
        """One claim, only if its policy is in this user's scope."""
        where, params = self._scope(role, user_id)
        return self._one(
            f"{self._CLAIM_SELECT} WHERE c.claim_no = ? AND {where}",
            (claim_no, *params))

    def list_claims(self, role, user_id, status=None):
        where, params = self._scope(role, user_id)
        sql = f"{self._CLAIM_SELECT} WHERE {where}"
        if status is not None:
            sql += " AND c.status = ?"
            params = (*params, status)
        return self._all(sql + " ORDER BY c.id", params)

    def decide_claim(self, claim_no, status, decided_by, remarks):
       #Record the final approval or rejection for a claim.
       #Only updates claims that are still 'PENDING', ensuring that if two admins click at the
       #exact same time, only the first decision counts. Returns True if this call won.
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE claims SET status = ?, decided_at = ?, decided_by = ?,"
                " remarks = ? WHERE claim_no = ? AND status = 'PENDING'",
                (status, now_iso(), decided_by, remarks, claim_no))
            return cur.rowcount == 1

#Documents Note: The server only keeps the proof not the file

    _DOCUMENT_SELECT = (
        "SELECT d.id, c.claim_no, d.filename, d.size, d.sha256,"
        " u.username AS sent_by, d.sent_to, d.sent_at"
        " FROM documents d"
        " JOIN claims c ON c.id = d.claim_id"
        " JOIN users u ON u.id = d.sent_by"
    )

    def create_document(self, claim_id, filename, size, sha256, sent_by, sent_to):
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO documents (claim_id, filename, size, sha256, sent_by,"
                " sent_to, sent_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (claim_id, filename, size, sha256, sent_by, sent_to, now_iso()))
            document_id = cur.lastrowid
        return self._one(f"{self._DOCUMENT_SELECT} WHERE d.id = ?", (document_id,))

    def list_documents(self, claim_id):
        return self._all(
            f"{self._DOCUMENT_SELECT} WHERE d.claim_id = ? ORDER BY d.id",
            (claim_id,))

#Summary report for the admin
    def summary(self):
        """Counts and totals for the whole system."""
        with self._lock:  # one lock for all queries, so the numbers agree
            run = lambda sql: self._conn.execute(sql).fetchall()
            users = run("SELECT role, COUNT(*) FROM users GROUP BY role")
            policies = run(
                "SELECT status, COUNT(*), SUM(coverage), SUM(premium)"
                " FROM policies GROUP BY status")
            payments = run("SELECT COUNT(*), COALESCE(SUM(amount), 0) FROM payments")[0]
            claims = run("SELECT status, COUNT(*), SUM(amount) FROM claims GROUP BY status")
            documents = run("SELECT COUNT(*) FROM documents")[0]

        result = {
            "users": {r: 0 for r in ("customer", "agent", "administrator")},
            "policies": {"by_status": {s: 0 for s in ("ACTIVE", "EXPIRED", "CANCELLED")},
                         "total": 0, "total_coverage": 0.0, "total_premium": 0.0},
            "payments": {"count": payments[0], "total": payments[1]},
            "claims": {"by_status": {s: {"count": 0, "amount": 0.0}
                                     for s in ("PENDING", "APPROVED", "REJECTED")},
                       "total": 0},
            "documents": {"count": documents[0]},
        }
        for role, n in users:
            result["users"][role] = n
        for status, n, coverage, premium in policies:
            result["policies"]["by_status"][status] = n
            result["policies"]["total"] += n
            result["policies"]["total_coverage"] += coverage
            result["policies"]["total_premium"] += premium
        for status, n, amount in claims:
            result["claims"]["by_status"][status] = {"count": n, "amount": amount}
            result["claims"]["total"] += n
        return result