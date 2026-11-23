#handles holding the dispatcher, the route table, the peer directory, and the account actions
import calendar
import hashlib
import hmac
import logging
import math
import os
import re
import threading
from datetime import date, datetime, timezone

from server.database import DuplicateError

log = logging.getLogger("esurance.handlers")

PBKDF2_ROUNDS = 100_000
SALT_BYTES = 16
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,20}$")  # alphanumeric and underscores, 3-20 chars
MIN_PASSWORD_LENGTH = 6

ROLES = {"customer", "agent", "administrator"}  # valid user roles
ALL = ROLES #all logged in roles

POLICY_TYPES = ("LIFE", "HEALTH", "MOTOR", "PROPERTY")
MAX_TERM_MONTHS = 600 #50 years
CLAIM_STATUSES = ("PENDING", "APPROVED", "REJECTED")
CLAIM_DECISIONS = ("APPROVED", "REJECTED")
MAX_FILE_SIZE = 50 * 1024 * 1024 #50 mb limit
SHA256_RE = re.compile(r"[0-9a-f]{64}") #pattern checker used to verify whether a piece of text looks like a valid SHA-256 digital fingerprint.

class RequestError(Exception):
    #Raised when a request is invalid or cannot be processed
    pass

#passwords
def hash_password(password, salt):
    #Hashes a password with a given salt using PBKDF2-HMAC-SHA256
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS).hex()

#sessions and peer directory
class Session:
    #one object for each client. remembering who logged in

    def __init__(self, client_host):
        self.client_host = client_host #ip address the client connected from
        self.user = None  #None until LOGIN is successful

class PeerDirectory:
    #keeps track of all connected clients

    def __init__(self):
        self.lock = threading.Lock() #ensures thread safety when accessing the directory
        self.peers ={}  # maps client_host to Session

    def add(self, username, host, port, role, owner):
        with self.lock: #code block is thread safe
            self.peers[username] = { #this dictionary holds the session information for each connected client
                "host": host,
                "port": port,
                "role": role,
                "owner": owner, 
            } 

    def remove(self, username, owner):
        # Remove the peer only if it still belongs to this session so a closing old connection doesn't kick a newer login.
        with self.lock:
            entry = self.peers.get(username)
            if entry is not None and entry["owner"] is owner:
                del self.peers[username]

    def list(self):
        with self.lock:
            return [
                {"username": name, "host": e["host"], "port": e["port"], 
                 "role": e["role"]}

                 for name, e in self.peers.items()
            ]

# Small helpers for reading and requesting fields

def _public(user):
    #a user row without the password hash and the salt
    return {k: user[k] for k in ("id", "username", "full_name", "role", "created_at")}

def _text(data, key, max_length=100):
    #required non empty text field
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RequestError(f"{key} is required")
    if len(value) > max_length:
        raise RequestError(f"{key} is too long")
    return value

def _optional_text(data, key, max_length):
    #A text field that can be missing, returns none if it is
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise RequestError(f"{key} must be text")
    value = value.strip()
    if len(value) > max_length:
        raise RequestError(f"{key} is too long")
    return value or None

def _amount(data, key): #money formatted as xx.xx
    value = data.get(key)
    if (isinstance(value, bool) or not isinstance(value, (int, float))
       or not math.isfinite(value)):
        raise RequestError(f"{key} must be a Number")
    value = round(float(value), 2)
    if value <= 0:
        raise RequestError(f"{key} must be more than zero")
    return value

def _whole_number(data, key, low, high): #filters numbers and rejects non numbers
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RequestError(f"{key} must be a whole number from {low} to {high}")
    return value

def _today():
    return datetime.now(timezone.utc).date()

def _add_months(start, months):
    year, month0 = divmod(start.month - 1 + months, 12) #rolls extra months over into additional years
    year += start.year
    month = month0 + 1
    day = min(start.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


#The service
#This code initializes a Service with a database,
#a peer directory, and a permission-controlled routing table mapping command names to functions.
class Service:
    def __init__(self, db, directory=None):
        self.db = db
        self.directory = directory or PeerDirectory()
        #matches each command to the code that runs it and who is allowed to use it
        #none meaning no log in needed
        self._routes = {
            "PING": (self.ping, None),
            "REGISTER": (self.register, None),
            "LOGIN": (self.login, None),
            "LOGOUT": (self.logout, ALL),
            "CREATE_USER": (self.create_user, ("administrator",)),
            "LIST_USERS": (self.list_users, ("administrator", "agent")),
            "LIST_PEERS": (self.list_peers, ALL),
            "CREATE_POLICY": (self.create_policy, ("administrator", "agent")),
            "LIST_POLICIES": (self.list_policies, ALL),
            "PAY_PREMIUM": (self.pay_premium, ALL),
            "LIST_PAYMENTS": (self.list_payments, ALL),
            "FILE_CLAIM": (self.file_claim, ("customer",)),
            "LIST_CLAIMS": (self.list_claims, ALL),
            "DECIDE_CLAIM": (self.decide_claim, ("administrator",)),
            "RECORD_DOCUMENT": (self.record_document, ALL),
            "LIST_DOCUMENTS": (self.list_documents, ALL),
            "SUMMARY": (self.summary, ("administrator",)),
        }

#dispatcher
#ps: "ok" is just a custom handler to check for true or false
    def handle(self, session, request):
        #run one request, returns the reply dict
        action= request.get("action")
        route= self._routes.get(action) if isinstance(action, str) else None

        #code asks if there is a function for this action
        if route is None:
            return {"ok": False, "error": "unknown action"}
        func, roles = route

        # Checks if the user is logged in and has the right permission level.
        if roles is not None:
            if session.user is None:
                return {"ok": False, "error": "Please log in first"}
            if session.user["role"] not in roles:
                return {"ok": False, "error": "Your role cannot use this action"}

        data = request.get("data", {})
        if not isinstance(data,dict):
            return {"ok": False, "error": "Must be a JSON object"}

        #Run the function
        try:
            return {"ok": True, "data": func(session, data)}
        except RequestError as e:
            return {"ok": False, "error": str(e)}
        except Exception:
            #if code breaks down send log files for developers and give clients a generic
            #error message. While keeping the server running for everybody else.
            log.exception("error in handler for action %s", action) #%s tells which action has a problem
            return {"ok": False, "error": "Internal Server Error"}

    #logs the user out when they lose connection
    def on_disconnect(self, session):
        if session.user is not None:
            self.directory.remove(session.user["username"], session)
            session.user = None

    #DEMO ACCOUNTS 
    def ensure_default_accounts(self):
        defaults = [
            ("DemoAdmin", "Test123", "System Administrator", "administrator"),
            ("DemoAgent1", "Test123", "Agent One", "agent"),
        ]
        for username, password, full_name, role in defaults:
            if self.db.get_user_by_username(username) is None:
                self._make_account(username, password, full_name, role)

#creates accounts
    def _make_account(self, username, password, full_name, role):
        if not USERNAME_RE.fullmatch(username):
            raise RequestError(
                "username must be 3 to 20 letters, digits, or underscore")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise RequestError(
                f"Password must be {MIN_PASSWORD_LENGTH} characters or more")
        salt = os.urandom(SALT_BYTES) #again for security purposes added characters to password to have a more random scrambling for similar password
        try:
            user_id = self.db.create_user(
                username, hash_password(password, salt), salt.hex(), full_name, role)
        except DuplicateError:
            raise RequestError("username already exists")
        return _public(self.db.get_user_by_id(user_id))
            
#Actions
#checks if server is online and responding
    def ping(self, session, data):
        return "pong"
#hehe ping pong. get it?

#register an account
    def register(self, session, data):
    #intentionally ignores role so they'll be assigned as a customer
        user = self._make_account(
        _text(data, "username"), _text(data, "password"),
        _text(data, "full_name"), "customer")
        return {"user": user}

#login an account
    def login(self, session, data):
        username = _text(data, "username")
        password = _text(data, "password")
        port =data.get("p2p_port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RequestError("p2p_port must be a number from 1 to 65535")
    #/\ if True or False, Not a whole number or outside the range of 1 - 65535 port number is invalid

        user = self.db.get_user_by_username(username)
        if user is None: #even if username doesnt exist it gives a delay so hackers can't guess
            #if the username is real by timing the server response
            hash_password(password, b"\x00" * SALT_BYTES) #dummy block for a fake password to do the delay
            stored = "" #empty because user doesnt actually exist
            computed = ""
        else:
            stored = user["password_hash"]
            computed = hash_password(password, bytes.fromhex(user["salt"]))
            #hashes the password typed to be later compared with the hashed password for logging in
        if user is None or not hmac.compare_digest(computed, stored):
            raise RequestError("Invalid username or Password")
            #formatted this way so hackers can't keep guessing

        #if this connection logs into someone else, terminates the old account from being online
        if session.user is not None:
            self.directory.remove(session.user["username"], session)
        session.user = user
        self.directory.add(user["username"], session.client_host, port,
                           user["role"], owner=session)
        return {"user":_public(user)}
    #logout
    def logout(self, session, data):
        self.directory.remove(session.user["username"], session)
        session.user = None
        return "logged out"

        #this one is the administrator creating an account with a custom role
    def create_user(self, session, data):
            role = data.get("role")
            if not isinstance(role, str) or role not in ROLES:
                raise RequestError("role must be customer, agent and administrator")
            user = self._make_account(
                _text(data, "username"), _text(data, "password"), _text(data, "full_name"), role)
                #note: role doesnt have _text cause if role is not none and role not in ROLES already checks that
            return {"user": user}

        #lists users
    def list_users(self, session, data):
            role = data.get("role")
            if role is not None and (not isinstance(role, str) or role not in ROLES):
                raise RequestError("Invalid Role")
            if session.user["role"] == "agent":
                role = "customer" #agent sees customers only
            return {"users": [_public(u) for u in self.db.list_users(role)]}

    def list_peers(self, session, data):
        return{"peers": self.directory.list()}
        
#insursnce actions

    def _scope(self, session):
        return session.user["role"], session.user ["id"]

    def _policy_in_scope(self, session, data):
        policy_no = _text(data, "policy_no")
        policy = self.db.get_policy(policy_no, *self._scope(session))
        if policy is None:
            raise RequestError("policy not found")
        return policy

    def _claim_in_scope(self, session, claim_no):
        claim = self.db.get_claim(claim_no, *self._scope(session))
        if claim is None:
            raise RequestError("claim not found")
        return claim

    def create_policy(self, session, data):
        # Check the input first, then look in the database.
        username = _text(data, "customer")
        policy_type = _text(data, "policy_type").upper()
        if policy_type not in POLICY_TYPES:
            raise RequestError("policy_type must be LIFE, HEALTH, MOTOR, or PROPERTY")
        coverage = _amount(data, "coverage")
        premium = _amount(data, "premium")
        if premium >= coverage:
            raise RequestError("premium must be less than coverage")
        term = _whole_number(data, "term_months", 1, MAX_TERM_MONTHS)

        customer = self.db.get_user_by_username(username)
        if customer is None or customer["role"] != "customer":
            raise RequestError("customer not found")

        start = _today()
        number = self.db.create_policy(
            customer["id"],
            session.user["id"] if session.user["role"] == "agent" else None,
            policy_type, coverage, premium,
            start.isoformat(), _add_months(start, term).isoformat())
        policy = self.db.get_policy(number, "administrator", session.user["id"])
        return {"policy": policy}

    def list_policies(self, session, data):
        return {"policies": self.db.list_policies(*self._scope(session))}

    def pay_premium(self, session, data):
        policy_no = _text(data, "policy_no")
        amount = _amount(data, "amount")
        policy = self.db.get_policy(policy_no, *self._scope(session))
        if policy is None:
            raise RequestError("policy not found")
        if policy["status"] != "ACTIVE":
            raise RequestError("policy is not active")
        reference, paid_at = self.db.create_payment(
            policy["id"], amount, session.user["id"])
        # This reply has the shape of the example in design Section 3.2.
        return {"reference": reference, "policy_no": policy_no,
                "amount": amount, "paid_at": paid_at}

    def list_payments(self, session, data):
        return {"payments": self.db.list_payments(*self._scope(session))}

    def file_claim(self, session, data):
        policy_no = _text(data, "policy_no")
        description = _text(data, "description", max_length=1000)
        amount = _amount(data, "amount")
        policy = self.db.get_policy(policy_no, *self._scope(session))
        if policy is None:
            raise RequestError("policy not found")
        if policy["status"] != "ACTIVE":
            raise RequestError("policy is not active")
        if policy["end_date"] < _today().isoformat():  # ISO dates sort as text
            raise RequestError("policy has expired")
        if amount > policy["coverage"]:
            raise RequestError("claim amount is more than the coverage")
        number = self.db.create_claim(policy["id"], description.strip(), amount)
        return {"claim": self.db.get_claim(number, *self._scope(session))}

    def list_claims(self, session, data):
        status = data.get("status")
        if status is not None:
            if not isinstance(status, str) or status.upper() not in CLAIM_STATUSES:
                raise RequestError("status must be PENDING, APPROVED, or REJECTED")
            status = status.upper()
        return {"claims": self.db.list_claims(*self._scope(session), status=status)}

    def decide_claim(self, session, data):
        claim_no = _text(data, "claim_no")
        decision = _text(data, "decision").upper()
        if decision not in CLAIM_DECISIONS:
            raise RequestError("decision must be APPROVED or REJECTED")
        remarks = _optional_text(data, "remarks", 500)
        self._claim_in_scope(session, claim_no)  # "claim not found" if missing
        if not self.db.decide_claim(claim_no, decision, session.user["id"], remarks):
            raise RequestError("claim already has a decision")
        return {"claim": self._claim_in_scope(session, claim_no)}

    def record_document(self, session, data):
        # The file itself went peer to peer. The server keeps only the proof:
        # name, size, and checksum.
        claim_no = _text(data, "claim_no")
        filename = _text(data, "filename", max_length=255)
        size = _whole_number(data, "size", 0, MAX_FILE_SIZE)
        sha256 = _text(data, "sha256", max_length=64).lower()
        if not SHA256_RE.fullmatch(sha256):
            raise RequestError("sha256 must be 64 hexadecimal characters")
        sent_to = _optional_text(data, "sent_to", 50)
        claim = self._claim_in_scope(session, claim_no)
        document = self.db.create_document(
            claim["id"], filename.strip(), size, sha256, session.user["id"], sent_to)
        return {"document": document}

    def list_documents(self, session, data):
        claim = self._claim_in_scope(session, _text(data, "claim_no"))
        return {"documents": self.db.list_documents(claim["id"])}

    def summary(self, session, data):
        return self.db.summary()



