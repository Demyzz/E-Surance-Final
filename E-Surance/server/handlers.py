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

ROLES = {"customer", "agent", "administrator"}  # valid user roles
ALL = ROLES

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
            entry = self._peers.get(username)
            if entry is not None and entry("owner") is owner:
                del self.peers[username]

    def list(self):
        with self.lock:
            return [
                {"username": name, "host": e["host"], "port": e["port"], 
                 "role": e["role"]}

                 for name, e in self._peers.items()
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