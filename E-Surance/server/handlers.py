#handles holding the dispatcher, the route table, the peer directory, and the account actions

import hashlib
import hmac
import logging
import os
import re
import threading

from server.database import DuplicateError

log = logging.getLogger("esurance.handlers")

PBKDF2_ROUNDS = 100_000
SALT_BYTES = 16
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,20}$")  # alphanumeric and underscores, 3-20 chars
MIN_PASSWORD_LENGTH = 6

ROLES = {"customer", "agent", "administrator"}  # valid user roles
ALL = ROLES #all logged in roles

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
            "LIST_PEERS": (self.list_peers, ALL)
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
            if role not in ROLES:
                raise RequestError("role must be customer, agent and administrator")
            user = self._make_account(
                _text(data, "username"), _text(data, "password"), _text(data, "full_name"), role)
                #note: role doesnt have _text cause if role is not none and role not in ROLES already checks that
            return {"user": user}

        #lists users
    def list_users(self, session, data):
            role = data.get("role")
            if role is not None and role not in ROLES:
                raise RequestError("Invalid Role")
            if session.user["role"] == "agent":
                role = "customer" #agent sees customers only
            return {"users": [_public(u) for u in self.db.list_users(role)]}

    def list_peers(self, session, data):
        return{"peers": self.directory.list()}
        
        


