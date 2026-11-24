#standalone peer for the branch office: no server at all, only peer to peer
#run it from the E-Surance folder:
#   python -m peer.main --name alpha --port 6001
#   python -m peer.main --name beta --port 6002 --connect 192.168.1.10:6001
#with --connect the new peer says HELLO to one known peer, then asks it for its PEERS,
#and that way it learns the other peers without any central server

import argparse #reads --name, --port, --connect, --inbox
import logging
import os
import threading

from peer.node import PeerError, PeerNode

print_lock = threading.Lock() #messages arrive from another thread while we type, so one print at a time


def say(text=""):
    with print_lock:
        print(text, flush=True)

def clear_screen():
    """Clear the terminal screen."""
    os.system("cls" if os.name== "nt" else "clear")

def notify(text):
    #prints something that just arrived from another peer
    say(f"\n  >> {text}")


def parse_address(text):
    #"192.168.1.10:6001" -> ("192.168.1.10", 6001)
    host, _, port = text.strip().rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("use host:port, for example 192.168.1.10:6001")
    return host, int(port)


class PeerMenu:
    def __init__(self, node):
        self.node = node

    def run(self, connect_to=None):
        say(f"Peer {self.node.name} on port {self.node.port}. Received files go to {self.node.inbox}/")
        if connect_to:
            self.connect(connect_to) #join the network through one known peer
        actions = {
            "1": ("Peer table", self.show_peers),
            "2": ("Connect to a peer (host:port)", self.connect),
            "3": ("Ask a peer for its peers", self.ask_peers),
            "4": ("Send a message", self.send_message),
            "5": ("Send a file", self.send_file),
        } #menu number -> (label, function), like the route table on the server
        try:
            while True:
                say(f"\n=== Peer {self.node.name} ===")
                for key, (label, _) in actions.items():
                    say(f"  {key}. {label}")
                say("  0. Exit")
                choice = input("Choose: ").strip()
                if choice == "0":
                    break
                if choice in actions:
                    actions[choice][1]()
                elif choice:
                    say("  Type one of the numbers.")
        except (EOFError, KeyboardInterrupt):
            say() #Ctrl+C or end of input, leave quietly
        finally:
            self.node.stop()
            clear_screen() #Clear Screen
            say("Goodbye.")

    def choose_peer(self):
        #shows the peer table with numbers and lets the user pick one
        peers = sorted(self.node.peers().items())
        if not peers:
            say("  No known peers yet. Connect to one first (option 2).")
            return None
        for number, (name, (host, port)) in enumerate(peers, start=1):
            say(f"  {number}. {name}  ({host}:{port})")
        text = input("Peer (number or name): ").strip()
        if text.isdigit() and 1 <= int(text) <= len(peers):
            return peers[int(text) - 1][0]
        if text in dict(peers):
            return text
        if text:
            say("  Unknown peer.")
        return None

    def show_peers(self):
        peers = sorted(self.node.peers().items())
        if not peers:
            say("  (none yet)")
        for name, (host, port) in peers:
            say(f"  {name:<15} {host}:{port}")

    def connect(self, address=None):
        address = address or input("Peer address (host:port): ")
        try:
            host, port = parse_address(address)
            name = self.node.hello(host, port) #HELLO: learn its name
            learned = self.node.ask_peers(name) #PEERS: learn the peers it already knows
        except (PeerError, ValueError) as e:
            say(f"  Error: {e}")
            return
        extra = f"; learned {', '.join(learned)}" if learned else ""
        say(f"  OK: connected to {name}{extra}")

    def ask_peers(self):
        peer = self.choose_peer()
        if peer is None:
            return
        try:
            learned = self.node.ask_peers(peer)
        except PeerError as e:
            say(f"  Error: {e}")
            return
        say(f"  OK: learned {', '.join(learned)}" if learned else "  No new peers.")

    def send_message(self):
        peer = self.choose_peer()
        if peer is None:
            return
        text = input("Message: ")
        try:
            self.node.send_chat(peer, text)
            say(f"  OK: delivered to {peer}")
        except PeerError as e:
            say(f"  Error: {e}")

    def send_file(self):
        peer = self.choose_peer()
        if peer is None:
            return
        path = input("File path: ").strip().strip('"') #strip quotes in case the path was pasted with them
        if not os.path.isfile(path):
            say("  Error: file not found")
            return
        try:
            sent = self.node.send_file(peer, path)
        except PeerError as e:
            say(f"  Error: {e}")
            return
        say(f"  OK: {sent['filename']} ({sent['size']:,} bytes) saved by {peer} as {sent['saved_as']}")
        say(f"      SHA-256 {sent['sha256']}")


def main():
    parser = argparse.ArgumentParser(description="E-Surance standalone peer")
    parser.add_argument("--name", required=True, help="the name of this peer, for example branch1")
    parser.add_argument("--port", type=int, default=0, help="listen port (default: any free port)")
    parser.add_argument("--connect", help="address host:port of one peer you already know")
    parser.add_argument("--inbox", default="received", help="folder for received files (default received)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s") #only problems, keeps the menu clean

    node = PeerNode(
        args.name, port=args.port, inbox=args.inbox,
        on_chat=lambda sender, text: notify(f"message from {sender}: {text}"),
        on_file=lambda sender, path, size, sha256: notify(
            f"file from {sender} saved as {path} ({size:,} bytes, SHA-256 {sha256})"),
    ).start()

    PeerMenu(node).run(connect_to=args.connect)


if __name__ == "__main__":
    main()
