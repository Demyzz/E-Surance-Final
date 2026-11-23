import socket
import threading

from common.protocol import ProtocolError, recv_message, send_message #imports helper functions and error messages from protocol.py

DEFAULT_PORT = 5000
CONNECT_TIMEOUT = 5 #second to wait while connecting to server
REPLY_TIMEOUT = 30 #seconds to wait for the reply so it doesn't wait forever if theres no reply

SAFE_TO_RETRY = {"PING", "LIST_USERS", "LIST_PEERS"} #allows this commands to automatically retry if server fails

class ApiError(Exception):
    pass
    #server refused request

class ConnectionLost(Exception):
    pass
    #The server cannot be reached

class ApiClient:
    def __init__(self, host, port= DEFAULT_PORT):
        self.host = host
        self.port = port
        self.user = None #starts as empty since its not logged in yet
        self._sock = None #Placeholder fo the actual network socket
        self._lock = threading.Lock() #locks one message when sending messages at the same time so their data won't mix
        self._login_info = None #re logging in

        #connection
    def connect(self): #safely opens a network connection to the server while holding the thread lock so nothing else interrupts it.
        with self._lock:
            self._open() 

    def _open(self): #method dials the server to create a fresh socket connection,
         #applies the timeout limits, and converts any network failure into the custom ConnectionLost error.
        self._close()
        try:
            sock = socket.create_connection(
                (self.host, self.port), timeout= CONNECT_TIMEOUT)
        except OSError as e:
            raise ConnectionLost(f"Cannot Reach Server: {e}")
        sock.settimeout(REPLY_TIMEOUT)
        self._sock = sock

    def _close(self): #safely hangs up the current socket connection
        #(ignoring any errors if it's already broken) and resets self._sock back to None.
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def close(self): # logs you out and disconnects from the server, 
        with self._lock:
            self._close()
            self.user = None
            self._login_info = None

    def _exchange(self, action, data):
        #sends a single command to the server and waits for its reply—automatically 
        #connecting if needed, or cleaning up and raising "ConnectionLost"
        #if anything breaks mid-conversation.
        if self._sock is None:
            self._open()
        try:
            send_message(self._sock, {"action": action, "data": data})
            return recv_message(self._sock)
        except (ConnectionError, OSError, ProtocolError) as e:
            self._close()
            raise ConnectionLost(f"Connection to Server Lost: {e}")

    def _unwrap(self, reply): #checks if server reply succeeded returning requested data if true, 
        #error message if not
        if reply.get("ok"):
            return reply.get("data")
        raise ApiError(reply.get("error", "unknown error"))

    def call(self, action, **data): #main engine of the client
        #send request, return reply data or raise error
        with self._lock:
            if self._sock is None:
                #An earlier failure closed the socket. Reconnect and log in
                #again "before" sending, or the server would say "Log in"
                self._relogin()
            try:
                return self._unwrap(self._exchange(action, data))
            except ConnectionLost:
                #The server may have restarted. Reconnect and log in again.
                self._relogin() #relogs in raises ConnectionLost if unreachable
                if action in SAFE_TO_RETRY:
                    return self._unwrap(self._exchange(action, data))
                #Not safe to repeat: we are reconnected, but the caller must check and decide

                raise ConnectionLost(
                    "connection was lost; reconnected, but this action was not repeated. Check before trying again"
                )
    def _relogin(self): 
        self._open()
        if self._login_info is None:
            return
        username, password, p2p_port = self._login_info
        reply = self._exchange ("LOGIN", {"username": username, "password": password, "p2p_port": p2p_port})

        if reply.get("ok"):
            self.user = reply["data"]["user"]
        else: 
            self.user = None
            self._login_info = None
            raise ConnectionLost("Disconnected, Please Log in Again.")

    def ping(self): #checks if it is online and reachable
        return self.call("PING")

    def register(self, username, password, full_name): #register an account
        return self.call("REGISTER", username=username, password=password, full_name=full_name) ["user"]

    def login(self, username, password, p2p_port):#account login
        data = self.call("LOGIN", username=username, password=password, p2p_port=p2p_port)
        self.user = data["user"]
        self._login_info = (username, password, p2p_port)
        return self.user

    def logout(self): #account logout
        try:
            self.call("LOGOUT")
        finally:
            self.user = None
            self._login_info = None

    def create_user(self, username, password, full_name, role):
        return self.call("CREATE_USER", username=username, password=password, 
                         full_name=full_name, role=role) ["user"]

    def list_users(self, role=None):
        data = {} if role is None else {"role": role}
        return self.call("LIST_USERS", **data)["users"]

    def list_peers(self):
        return self.call("LIST_PEERS")["peers"]
