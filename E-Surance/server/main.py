#starts the server: opens port 5000, accepts clients and gives each client its own thread
#this is only the network part, the Service in handlers.py does the real work
#run it from the E-Surance folder with: python -m server.main

import argparse #reads the options typed after the command (port, database file)
import logging #prints what the server is doing in the terminal
import socket #TCP connections
import threading #one thread for each client

from common.protocol import ProtocolError, recv_message, send_message
from server.database import Database
from server.handlers import Service, Session

log = logging.getLogger("esurance.server")

def clear_screen():
    """Clear the terminal screen."""
    os.system("cls" if os.name== "nt" else "clear")

HOST = "0.0.0.0" #listen on every network card so other computers can connect
PORT = 5000 #default port from the design
ACCEPT_TIMEOUT = 0.5 #accept() wakes up every 0.5 seconds so Ctrl+C can stop the server


class Server:
    def __init__(self, host=HOST, port=PORT, db_path="esurance.db"):
        self.host = host
        self.port = port
        self.db = Database(db_path) #opens the SQLite file, makes it if it doesnt exist yet
        self.service = Service(self.db) #route table, role checks and business rules
        self.service.ensure_default_accounts() #makes the demo admin and agent if they are missing

        self._listener = None #the listening socket, made in start()
        self._running = threading.Event() #set while the server is accepting clients
        self._connections = set() #every open client socket, so shutdown can close all of them
        self._connections_lock = threading.Lock() #protects the set above because many threads touch it

#listening socket
    def start(self):
        #opens the listening socket. port 0 asks the OS for any free port (handy for tests)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) #lets us restart right away on the same port
        sock.bind((self.host, self.port))
        sock.listen()
        sock.settimeout(ACCEPT_TIMEOUT)
        self.port = sock.getsockname()[1] #the real port, in case 0 was asked
        self._listener = sock
        self._running.set()
        log.info("listening on %s:%d", self.host, self.port)

    def serve_forever(self):
        #main thread: accepts clients until Ctrl+C or shutdown()
        try:
            while self._running.is_set():
                try:
                    conn, addr = self._listener.accept()
                except socket.timeout:
                    continue #no new client in 0.5 s, loop again (this is where Ctrl+C gets noticed)
                except (OSError, AttributeError):
                    break #the listening socket was closed by shutdown()
                conn.settimeout(None) #client sockets wait as long as needed for the next request
                with self._connections_lock:
                    self._connections.add(conn)
                threading.Thread(target=self._serve_client, args=(conn, addr), daemon=True).start()
                #daemon=True so client threads dont keep python running after the main thread stops
        except KeyboardInterrupt:
            log.info("Ctrl+C pressed, stopping")
        finally:
            self.shutdown()

#one client
    def _serve_client(self, conn, addr):
        #runs in its own thread: read a request, send the reply, repeat until the client leaves
        session = Session(addr[0]) #remembers who is logged in on this connection, addr[0] is the client ip
        log.info("client connected from %s:%d", addr[0], addr[1])
        try:
            while True:
                try:
                    request = recv_message(conn) #waits for one whole message (length header + JSON)
                except ProtocolError as e:
                    #closed connection, message too big, or not JSON. after a bad message we cant
                    #trust the rest of the bytes, so we answer once (if the client is still there) and hang up
                    if str(e) != "Connection is closed":
                        self._try_send(conn, {"ok": False, "error": str(e)})
                    break

                reply = self.service.handle(session, request) #the dispatcher in handlers.py

                try:
                    send_message(conn, reply)
                except ProtocolError as e:
                    send_message(conn, {"ok": False, "error": str(e)}) #the reply itself was over 1 MB
        except OSError:
            pass #connection reset, or closed by shutdown(). nobody to answer
        finally:
            self.service.on_disconnect(session) #takes the user out of the peer directory
            with self._connections_lock:
                self._connections.discard(conn)
            conn.close()
            log.info("client %s:%d left", addr[0], addr[1])

    @staticmethod
    def _try_send(conn, message):
        #sends one last reply but doesnt care if the client is already gone
        try:
            send_message(conn, message)
        except OSError:
            pass

#stopping
    def shutdown(self):
        #closes the listening socket and every client socket
        #each client finds out at its next request instead of waiting for a timeout
        if not self._running.is_set() and self._listener is None:
            return #already stopped
        self._running.clear()
        if self._listener is not None:
            self._listener.close()
            self._listener = None

        with self._connections_lock:
            connections = list(self._connections) #copy so we dont hold the lock while closing
            self._connections.clear()
        for conn in connections:
            try:
                conn.shutdown(socket.SHUT_RDWR) #wakes up the thread that is waiting in recv()
            except OSError:
                pass
            conn.close()

        self.db.close()
        log.info("server stopped")


def main():
    parser = argparse.ArgumentParser(description="E-Surance server")
    parser.add_argument("--host", default=HOST, help="address to listen on (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=PORT, help="TCP port (default 5000)")
    parser.add_argument("--db", default="esurance.db", help="SQLite database file (default esurance.db)")
    args = parser.parse_args()
    
    clear_screen() #Clear previous terminal output when starting the server

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    ) #time, level and message on each log line

    server = Server(args.host, args.port, args.db)
    server.start()
    print(f"E-Surance server on port {server.port}. Press Ctrl+C to stop.")
    server.serve_forever()


if __name__ == "__main__":
    main()
