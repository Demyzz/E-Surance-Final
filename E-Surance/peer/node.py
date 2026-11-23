#PeerNode: one process that is a server and a client at the same time
#server part: a listener thread accepts other peers, each incoming request gets a short thread
#client part: hello(), ask_peers(), send_chat() and send_file() open a short connection to another peer
#messages and documents go here directly, the main server is never in the middle

import hashlib #sha256 checksum of the files
import logging #prints what the peer is doing
import os #folders and file names
import re #cleans unsafe file names
import socket #TCP connections
import threading #listener thread and one short thread for each request
import uuid #random part of the temporary .part file name

from common.protocol import ProtocolError, recv_message, send_message

log = logging.getLogger("esurance.peer")

PEER_TIMEOUT = 15 #seconds, so a peer that stops in the middle cant freeze us forever
MAX_FILE_SIZE = 50 * 1024 * 1024 #50 MB, checked before the transfer starts
MAX_CHAT_LENGTH = 2000 #the receiver keeps only the first 2000 characters
CHUNK_SIZE = 64 * 1024 #files move in 64 KB blocks so memory use stays small
ACCEPT_TIMEOUT = 0.5 #same idea as the server, lets stop() end the listener quickly

UNSAFE_CHARACTERS = re.compile(r"[^A-Za-z0-9._-]") #anything that is not a letter, digit, dot, _ or -
SHA256_RE = re.compile(r"^[0-9a-f]{64}$") #64 hex characters


class PeerError(Exception):
    #raised when a peer cant be reached or says no
    pass


#small helpers
def safe_filename(name):
    #removes folder parts and weird characters: "../../evil.txt" becomes "evil.txt"
    name = str(name).replace("\\", "/").split("/")[-1] #keep only the last part of the path
    name = UNSAFE_CHARACTERS.sub("_", name).lstrip(".") #no strange characters and no hidden files
    return name[:100] or "file" #never empty


def file_checksum(path):
    #returns (size, sha256) of a file, reading it in 64 KB blocks
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _valid_port(port):
    #True or False is not a port, and ports go from 1 to 65535
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def _data(reply):
    #turns a peer reply into its data, or raises PeerError with the reason
    if not reply.get("ok"):
        raise PeerError(reply.get("error", "request refused"))
    return reply.get("data")


def _label(peer):
    #nicer text for error messages: a name, or host:port
    return f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) else peer


def _remove(path):
    #deletes a file but doesnt care if it is already gone
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


class PeerNode:
    def __init__(self, name, host="0.0.0.0", port=0, inbox="received", on_chat=None, on_file=None):
        self.name = name #our name, other peers see it in "from"
        self.host = host #0.0.0.0 so peers on other computers can reach us
        self.port = port #0 means any free port, the real one is set in start()
        self.inbox = inbox #folder for received documents
        self.on_chat = on_chat #called as on_chat(sender, text) when a message arrives
        self.on_file = on_file #called as on_file(sender, path, size, sha256) when a document arrives
        self.known_peers = {} #the peer table: name -> (host, port)
        self._lock = threading.Lock() #two incoming messages can add peers at the same time
        self._file_lock = threading.Lock() #two files with the same name cant grab the same free name
        self._listener = None
        self._running = threading.Event()

#start and stop
    def start(self):
        os.makedirs(self.inbox, exist_ok=True) #makes received/ if it isnt there yet
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen()
        sock.settimeout(ACCEPT_TIMEOUT)
        self.port = sock.getsockname()[1] #the real port in case 0 was asked
        self._listener = sock
        self._running.set()
        threading.Thread(target=self._accept_loop, daemon=True).start() #the listener thread (server role)
        log.info("peer %s listening on port %d", self.name, self.port)
        return self

    def stop(self):
        self._running.clear()
        if self._listener is not None:
            try:
                self._listener.shutdown(socket.SHUT_RDWR) #wakes up the listener thread right away
            except OSError:
                pass #some systems dont allow this on a listening socket, the 0.5 s timeout ends it anyway
            self._listener.close()
            self._listener = None

#peer table
    def add_peer(self, name, host, port):
        #adds or updates one peer. returns True if it was new or it moved
        if not isinstance(name, str) or not name or name == self.name or not _valid_port(port):
            return False #never add ourselves or junk
        with self._lock:
            new = self.known_peers.get(name) != (host, port)
            self.known_peers[name] = (host, port)
        return new

    def peers(self):
        #a copy of the peer table, safe to loop over while other threads add peers
        with self._lock:
            return dict(self.known_peers)

    def address(self, peer):
        #peer can be a name from the table or a (host, port) pair
        if isinstance(peer, tuple):
            return peer
        with self._lock:
            if peer not in self.known_peers:
                raise PeerError(f"unknown peer: {peer}")
            return self.known_peers[peer]

    def update_from_directory(self, entries):
        #adds the online users from the server's LIST_PEERS reply
        for e in entries:
            self.add_peer(e["username"], e["host"], e["port"])

#server role: other peers connect to us
    def _accept_loop(self):
        while self._running.is_set():
            try:
                conn, addr = self._listener.accept()
            except socket.timeout:
                continue #nobody new in 0.5 s, check if we should stop
            except (OSError, AttributeError):
                break #stop() closed the listener
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
            #short thread for each request so a big file doesnt block a chat message

    def _handle(self, conn, addr):
        #one incoming request: read it, learn the sender, answer, close
        conn.settimeout(PEER_TIMEOUT)
        try:
            try:
                msg = recv_message(conn)
            except ProtocolError as e:
                self._try_send(conn, {"ok": False, "error": str(e)})
                return
            sender = msg.get("from")
            listen_port = msg.get("listen_port")
            if not isinstance(sender, str) or not sender or not _valid_port(listen_port):
                send_message(conn, {"ok": False, "error": "from and listen_port are required"})
                return
            sender = sender[:50]
            self.add_peer(sender, addr[0], listen_port) #every message teaches us where the sender listens

            handlers = {
                "HELLO": self._on_hello,
                "PEERS": self._on_peers,
                "CHAT": self._on_chat,
                "FILE": self._on_file,
            } #same idea as the route table on the server
            handler = handlers.get(msg.get("type"))
            if handler is None:
                send_message(conn, {"ok": False, "error": "unknown message type"})
                return
            handler(conn, msg, sender)
        except (OSError, ProtocolError) as e:
            log.info("request from %s stopped: %s", addr[0], e) #timeout, or the other peer left
        finally:
            conn.close()

    def _on_hello(self, conn, msg, sender):
        send_message(conn, {"ok": True, "data": {"name": self.name}})

    def _on_peers(self, conn, msg, sender):
        #gives our peer table to the peer that asked (without the asker itself)
        table = {name: [host, port] for name, (host, port) in self.peers().items() if name != sender}
        send_message(conn, {"ok": True, "data": {"name": self.name, "peers": table}})

    def _on_chat(self, conn, msg, sender):
        text = msg.get("text")
        if not isinstance(text, str):
            send_message(conn, {"ok": False, "error": "text is required"})
            return
        self._callback(self.on_chat, sender, text[:MAX_CHAT_LENGTH])
        send_message(conn, {"ok": True, "data": "delivered"})

    def _on_file(self, conn, msg, sender):
        filename = msg.get("filename")
        size = msg.get("size")
        expected = msg.get("sha256")
        #check the header before even one byte of the file comes in
        if not isinstance(filename, str) or not filename:
            send_message(conn, {"ok": False, "error": "filename is required"})
            return
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            send_message(conn, {"ok": False, "error": "size must be a whole number"})
            return
        if size > MAX_FILE_SIZE:
            send_message(conn, {"ok": False, "error": "file is larger than 50 MB"})
            return
        if not isinstance(expected, str) or not SHA256_RE.match(expected):
            send_message(conn, {"ok": False, "error": "sha256 must be 64 hexadecimal characters"})
            return

        name = safe_filename(filename)
        part_path = os.path.join(self.inbox, f".{name}.{uuid.uuid4().hex[:8]}.part") #hidden temporary file
        send_message(conn, {"ok": True, "data": "ready"})

        #the raw bytes come now, no JSON. we know the size so we know where the file ends
        #we write the .part file and calculate the checksum at the same time, in one pass
        digest = hashlib.sha256()
        received = 0
        try:
            with open(part_path, "wb") as f:
                while received < size:
                    chunk = conn.recv(min(CHUNK_SIZE, size - received))
                    if not chunk:
                        raise ProtocolError(f"transfer stopped at {received} of {size} bytes")
                    f.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
        except BaseException:
            _remove(part_path) #half a file is useless, delete it
            raise

        if digest.hexdigest() != expected:
            _remove(part_path) #changed or broken file, never keep it
            log.warning("file %s from %s: checksum does not match, deleted", name, sender)
            send_message(conn, {"ok": False, "error": "checksum does not match, the file was not saved"})
            return

        with self._file_lock:
            final_path = self._free_path(name)
            os.replace(part_path, final_path) #the checksums agree, so the .part becomes the real file
        log.info("file %s from %s saved as %s (%d bytes)", name, sender, final_path, size)
        self._callback(self.on_file, sender, final_path, size, expected)
        send_message(conn, {"ok": True, "data": {
            "saved_as": os.path.basename(final_path), "size": size, "sha256": expected}})

    def _free_path(self, name):
        #a new file never replaces an old one: report.pdf, report_1.pdf, report_2.pdf, ...
        base, ext = os.path.splitext(name)
        path = os.path.join(self.inbox, name)
        number = 1
        while os.path.exists(path):
            path = os.path.join(self.inbox, f"{base}_{number}{ext}")
            number += 1
        return path

    @staticmethod
    def _callback(func, *args):
        #runs on_chat / on_file, but a mistake in them shouldnt break the reply
        if func is None:
            return
        try:
            func(*args)
        except Exception:
            log.exception("error in peer callback")

    @staticmethod
    def _try_send(conn, message):
        #one last reply, doesnt care if the other peer is already gone
        try:
            send_message(conn, message)
        except OSError:
            pass

#client role: we connect to other peers
    def _message(self, kind, **fields):
        #every peer message says who we are and where we listen
        return {"type": kind, "from": self.name, "listen_port": self.port, **fields}

    def _connect(self, peer):
        host, port = self.address(peer)
        try:
            return socket.create_connection((host, port), timeout=PEER_TIMEOUT)
        except OSError as e:
            raise PeerError(f"peer {_label(peer)} is not available ({e})")

    def _exchange(self, peer, message):
        #one request and one reply on a short connection, then close it
        with self._connect(peer) as sock:
            try:
                send_message(sock, message)
                return _data(recv_message(sock))
            except (OSError, ProtocolError) as e:
                raise PeerError(f"no reply from peer {_label(peer)} ({e})")

    def hello(self, host, port):
        #introduce ourselves to host:port and learn its name
        data = self._exchange((host, port), self._message("HELLO"))
        self.add_peer(data["name"], host, port)
        return data["name"]

    def ask_peers(self, peer):
        #ask a peer for its peer table. returns the names we didnt know yet
        data = self._exchange(peer, self._message("PEERS"))
        if isinstance(peer, tuple):
            self.add_peer(data.get("name"), *peer) #also remember the peer we asked
        learned = []
        for name, (host, port) in data.get("peers", {}).items():
            if self.add_peer(name, host, port):
                learned.append(name)
        return learned

    def send_chat(self, peer, text):
        return self._exchange(peer, self._message("CHAT", text=text))

    def send_file(self, peer, path):
        #checksum first, then the header, then the raw bytes, then wait for the answer
        size, sha256 = file_checksum(path)
        if size > MAX_FILE_SIZE:
            raise PeerError("file is larger than 50 MB")
        filename = os.path.basename(path)
        with self._connect(peer) as sock:
            try:
                send_message(sock, self._message("FILE", filename=filename, size=size, sha256=sha256))
                _data(recv_message(sock)) #waits for "ready", or raises if the peer said no
                with open(path, "rb") as f:
                    while True:
                        chunk = f.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        sock.sendall(chunk)
                result = _data(recv_message(sock)) #the saved name, or the checksum error
            except (OSError, ProtocolError) as e:
                raise PeerError(f"transfer to {_label(peer)} failed ({e})")
        return {"filename": filename, "size": size, "sha256": sha256, "saved_as": result["saved_as"]}
