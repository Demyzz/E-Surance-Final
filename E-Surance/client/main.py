#the client program: a text menu for customers, agents and administrators
#it is a client of the server (client/api.py) and a peer at the same time (peer/node.py)
#records (policies, payments, claims) go through the server
#messages and documents go directly to other peers, the server is never in the middle
#run it from the E-Surance folder:
#   python -m client.main
#   python -m client.main --host 192.168.1.10 --port 5000 --p2p-port 6001 --inbox received_juan

import argparse #reads --host, --port, --p2p-port, --inbox
import getpass #asks for a password without showing it
import logging
import math
import os
import re
import shutil #terminal width, so wide tables can shrink to fit
import sys
import textwrap #wraps long text inside the boxe
import threading
import time
from collections import deque

#when this file is run directly (the Run button in the editor) python only looks inside client/,
#so we add the E-Surance folder, the parent of client/, to the import path. python -m client.main works too
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.api import ApiClient, ApiError, ConnectionLost, DEFAULT_PORT
from peer.node import MAX_CHAT_LENGTH, PeerError, PeerNode

WIDTH = 76 #width of every box
USERNAME_RE = re.compile(r"[a-zA-Z0-9_]{3,20}") #same rule as the server, checked here only to save a trip
MIN_PASSWORD_LENGTH = 6
POLICY_TYPES = ("LIFE", "HEALTH", "MOTOR", "PROPERTY")
ROLES = ("customer", "agent", "administrator")
CLAIM_STATUSES = ("PENDING", "APPROVED", "REJECTED")
MAX_TERM_MONTHS = 600
RIGHT_ALIGNED = {"#", "ID", "Coverage", "Premium", "Amount", "Size"} #table columns that hold numbers

print_lock = threading.Lock() #peer messages arrive from another thread while we type, so one print at a time


class Cancelled(Exception):
    #the user pressed Enter on an empty line to leave a form
    pass


# ---------------------------------------------------------------------------
# drawing helpers: everything is plain ASCII
# ---------------------------------------------------------------------------
def say(text=""):
    with print_lock:
        print(text, flush=True)
        
def clear_screen():
    """Clear the terminal screen."""
    os.system("cls" if os.name== "nt" else "clear")


def notify(text):
    #something just arrived from another peer
    say(f"\n  >> {text}")


def box(lines, title=None, width=WIDTH):
    #draws a box. a line that is None becomes a horizontal rule. long lines are wrapped
    inner = width - 4
    rule = "+" + "-" * (width - 2) + "+"
    out = [rule]

    def add(text):
        indent = len(text) - len(text.lstrip())
        parts = textwrap.wrap(text, inner, subsequent_indent=" " * indent) or [""]
        for part in parts:
            out.append("| " + part.ljust(inner) + " |")

    if title:
        add(title)
        out.append(rule)
    for text in lines:
        if text is None:
            out.append(rule)
        else:
            add(text)
    out.append(rule)
    return "\n".join("  " + line for line in out)


def banner():
    inner = WIDTH - 4
    lines = ["", "E - S U R A N C E", "Electronic Insurance Management System",
             "client-server + peer-to-peer", ""]
    edge = "  +" + "=" * (WIDTH - 2) + "+"
    body = ["  | " + text.center(inner) + " |" for text in lines]
    return "\n".join([edge] + body + [edge])


def table(headers, rows, numbered=False, shrink=None):
    #draws a table. numbered=True adds a "#" column so the user can pick a row by number
    #when the table is wider than the terminal, only the columns named in `shrink` get shorter
    headers = list(headers)
    rows = [[" ".join(str(cell).split()) if cell is not None else "" for cell in row] for row in rows]
    if numbered:
        headers.insert(0, "#")
        rows = [[str(i)] + row for i, row in enumerate(rows, start=1)]
    right = [h in RIGHT_ALIGNED for h in headers]

    widths = [max([len(h)] + [len(row[i]) for row in rows]) for i, h in enumerate(headers)]
    limit = max(60, shutil.get_terminal_size((100, 24)).columns - 3)
    while sum(widths) + 3 * len(widths) + 1 > limit: #too wide: cut the widest of the allowed text columns
        candidates = [i for i, h in enumerate(headers) if h in (shrink or ()) and widths[i] > 8]
        if not candidates:
            break #numbers, dates and ids are never cut, the terminal wraps the line instead
        widths[max(candidates, key=lambda i: widths[i])] -= 1

    def fit(text, w):
        if len(text) > w:
            text = text[:w - 3] + "..." if w > 3 else text[:w]
        return text

    def line(cells):
        parts = [fit(c, w).rjust(w) if r else fit(c, w).ljust(w)
                 for c, w, r in zip(cells, widths, right)]
        return "| " + " | ".join(parts) + " |"

    rule = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    out = [rule, line(headers), rule] + [line(row) for row in rows] + [rule]
    return "\n".join("  " + text for text in out)


def card(title, pairs, extra=()):
    #a box with "label  value" lines, used to show one record
    lines = [f"{label:<14}{value}" for label, value in pairs]
    return box(lines + list(extra), title)


def money(value):
    return f"{value:,.2f}"


def when(timestamp):
    #"2026-11-17T09:30:00+00:00" -> "2026-11-17 09:30"
    return timestamp[:16].replace("T", " ") if timestamp else "-"


def size_text(n):
    if n < 1024:
        return f"{n} B"
    for unit in ("KB", "MB", "GB"):
        n /= 1024
        if n < 1024 or unit == "GB":
            return f"{n:,.1f} {unit}"


def short_hash(digest):
    return f"{digest[:8]}...{digest[-8:]}"


def parse_address(text):
    #"192.168.1.10:6001" -> ("192.168.1.10", 6001)
    host, _, port = text.strip().rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("use host:port, for example 192.168.1.10:6001")
    return host, int(port)


# ---------------------------------------------------------------------------
# input helpers. an empty answer cancels the form, unless there is a default
# ---------------------------------------------------------------------------
def ask(prompt, default=None):
    hint = f" [{default}]" if default else ""
    text = input(f"  {prompt}{hint}: ").strip()
    if text:
        return text
    if default is not None:
        return default
    raise Cancelled()


def ask_secret(prompt):
    #fallback to getpass if stdin is not an interactive terminal (e.g. piped input)
    if not sys.stdin.isatty():
        text = getpass.getpass(f"  {prompt}: ")
        if not text:
            raise Cancelled()
        return text

    with print_lock:
        sys.stdout.write(f"  {prompt}: ")
        sys.stdout.flush()

    chars = []
    if sys.platform == "win32":
        import msvcrt
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                with print_lock:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                break
            elif ch == "\x03": #Ctrl+C
                raise KeyboardInterrupt
            elif ch == "\x1a": #Ctrl+Z (EOF on Windows)
                raise EOFError
            elif ch in ("\x00", "\xe0"): #special keys (arrows, F-keys): consume the next code
                msvcrt.getwch()
            elif ch == "\x08": #Backspace
                if chars:
                    chars.pop()
                    with print_lock:
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
            else:
                chars.append(ch)
                with print_lock:
                    sys.stdout.write("*")
                    sys.stdout.flush()
    else:
        import termios
        import tty
        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            while True:
                ch = sys.stdin.read(1)
                if ch in ("\r", "\n"):
                    with print_lock:
                        sys.stdout.write("\r\n")
                        sys.stdout.flush()
                    break
                elif ch == "\x03": #Ctrl+C
                    raise KeyboardInterrupt
                elif ch == "\x04": #Ctrl+D (EOF on Unix)
                    raise EOFError
                elif ch in ("\x7f", "\x08"): #Backspace / Delete
                    if chars:
                        chars.pop()
                        with print_lock:
                            sys.stdout.write("\b \b")
                            sys.stdout.flush()
                else:
                    chars.append(ch)
                    with print_lock:
                        sys.stdout.write("*")
                        sys.stdout.flush()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    text = "".join(chars)
    if not text:
        raise Cancelled()
    return text


def ask_amount(prompt, default=None):
    while True:
        text = ask(prompt, default)
        try:
            value = float(text.replace(",", ""))
        except ValueError:
            say("  Type a number, for example 1200.50")
            continue
        if not math.isfinite(value) or value <= 0:
            say("  The amount must be more than zero.")
            continue
        return round(value, 2)


def ask_int(prompt, low, high, default=None):
    while True:
        text = ask(prompt, default)
        if text.isdigit() and low <= int(text) <= high:
            return int(text)
        say(f"  Type a whole number from {low} to {high}.")


def ask_option(prompt, options, default=None):
    #shows "1=LIFE 2=HEALTH ..." and accepts the number or the name
    say(f"  {prompt}")
    say("    " + "   ".join(f"{i}={name}" for i, name in enumerate(options, start=1)))
    while True:
        text = ask("Choose", default)
        if text.isdigit() and 1 <= int(text) <= len(options):
            return options[int(text) - 1]
        for name in options:
            if name.lower() == text.lower():
                return name
        say("  Pick one of the numbers or names above.")


def confirm(question):
    return input(f"  {question} (y/n): ").strip().lower() in ("y", "yes")


def pick_row(rows, key, prompt):
    #the rows were shown with numbers. the user types the number or the value of `key`
    while True:
        text = ask(prompt)
        if text.isdigit() and 1 <= int(text) <= len(rows):
            return rows[int(text) - 1]
        for row in rows:
            if str(row[key]).lower() == text.lower():
                return row
        say("  Type the number in the first column, or the exact name.")


# ---------------------------------------------------------------------------
# the application
# ---------------------------------------------------------------------------
class ClientApp:
    def __init__(self, host, port, p2p_port, inbox_dir):
        self.host = host
        self.port = port
        self.api = ApiClient(host, port) #the link to the server
        self.node = PeerNode("guest", port=p2p_port, inbox=inbox_dir,
                             on_chat=self._on_chat, on_file=self._on_file) #the peer part. renamed at login
        self.received = deque(maxlen=50) #messages and files that arrived, newest last
        self.peer_roles = {} #username -> role, learned from the server directory

    # --- peer callbacks (run in the peer listener threads) ---
    def _on_chat(self, sender, text):
        self.received.append((time.strftime("%H:%M:%S"), "message", sender, text))
        notify(f"message from {sender}: {text}")

    def _on_file(self, sender, path, size, sha256):
        detail = f"saved as {path} ({size_text(size)}), SHA-256 {sha256}"
        self.received.append((time.strftime("%H:%M:%S"), "file", sender, detail))
        notify(f"file from {sender}: {detail}")

    # --- main loop ---
    def run(self):
        try:
            self.node.start() #the peer listener thread
        except OSError as e:
            say(f"  Cannot open the peer port {self.node.port}: {e}")
            return
        say(banner())
        say(f"  Server: {self.host}:{self.port}    Your peer port: {self.node.port}")
        say(f"  Received files go to the folder {self.node.inbox}/")
        self.server_status()
        try:
            while True:
                if self.api.user is None:
                    if not self.start_menu():
                        break
                else:
                    self.user_menu()
        except (EOFError, KeyboardInterrupt):
            say() #Ctrl+C or end of input, leave quietly
        finally:
            self.shutdown()

    def shutdown(self):
        if self.api.user is not None:
            try:
                self.api.logout() #takes us out of the server's peer directory
            except (ApiError, ConnectionLost):
                pass
        self.api.close()
        self.node.stop()
        say("  Goodbye.")

    def render_menu(self, title, sections, zero_label, info=()):
        clear_screen() #Clear Screen
        say(banner())
        #draws the menu, returns {"1": function, "2": function, ...}
        actions = {}
        lines = list(info) + ([None] if info else [])
        number = 1
        for heading, items in sections:
            lines.append(heading.upper())
            for label, func in items:
                lines.append(f"  {number:>2}. {label}")
                actions[str(number)] = func
                number += 1
            lines.append("")
        lines[-1] = None #a rule instead of the last blank line
        lines.append(f"   0. {zero_label}")
        say("\n" + box(lines, title))
        return actions

    def run_action(self, func):
        #runs one menu action and turns every kind of failure into a readable message
        was_logged_in = self.api.user is not None
        clear_screen() #Clear Screen
        say(banner())
        
        try:
            func()
        except Cancelled:
            say("  Cancelled.")
        except ApiError as e:
            say(box([str(e)], "REQUEST REFUSED"))
        except ConnectionLost as e:
            lines = [str(e)]
            if self.api.user is not None:
                lines += ["", "Peer to peer still works: messages and documents can be sent",
                          "to the peers in your peer table."]
            say(box(lines, "THE SERVER IS NOT AVAILABLE"))
        except PeerError as e:
            say(box([str(e)], "PEER ERROR"))
        if was_logged_in and self.api.user is None:
            say("  You are not logged in any more. Please log in again.") #for example the server restarted and the login failed
        input("\n  Press Enter to continue...")

    # --- menus ---
    def start_menu(self):
        error = None
        sections = [("Welcome", [
            ("Log in", self.login),
            ("Register a new customer account", self.register),
            ("Check the server", self.server_status),
        ])]
        
        #Keep displaying the landing Page even with error input and until a valid action is succeeded
        
        while True:
            info = [error] if error else []
            actions = self.render_menu(
                "E-SURANCE",
                sections,
                "EXIT",
                info
            ) 
            choice = input("  Choose: ").strip()
            if choice == "0":
                return False
            if choice in actions:
                self.run_action(actions[choice])
                return True
            #Display the error on the next landing-page redraw
            error = "Invalid choice. Please enter one of the displayed numbers."

    def user_menu(self):
        error = None
        while True:
            user = self.api.user
            info = [f"{user['full_name']}  ({user['role']})",
                f"Server {self.host}:{self.port}   |   Peer port {self.node.port}"]
            
            if error:
                info.append(error)
            actions = self.render_menu("E-SURANCE MAIN MENU", self.sections_for(user["role"]), "Log out", info)
            choice = input("  Choose: ").strip()
            if choice == "0":
                self.logout()
                return
            if choice in actions:
                self.run_action(actions[choice])
                return
            
            error = "Invalid choice. Please enter one of the displayed numbers."

    def sections_for(self, role):
        #each role only sees what it can use. the server checks the role again anyway
        if role == "customer":
            sections = [("Insurance", [
                ("My policies", self.show_policies),
                ("Pay a premium", self.pay_premium),
                ("My payments", self.show_payments),
                ("File a claim", self.file_claim),
                ("My claims", self.show_claims),
                ("Documents of a claim", self.show_documents),
            ])]
        elif role == "agent":
            sections = [("Insurance", [
                ("List customers", self.show_users),
                ("Create a policy for a customer", self.create_policy),
                ("Policies of my customers", self.show_policies),
                ("Record a premium payment", self.pay_premium),
                ("Payments of my customers", self.show_payments),
                ("Claims of my customers", self.show_claims),
                ("Documents of a claim", self.show_documents),
            ])]
        else:
            sections = [
                ("Accounts", [
                    ("Create an account", self.create_account),
                    ("List users", self.show_users),
                ]),
                ("Insurance", [
                    ("Create a policy for a customer", self.create_policy),
                    ("All policies", self.show_policies),
                    ("Record a premium payment", self.pay_premium),
                    ("All payments", self.show_payments),
                    ("All claims", self.show_claims),
                    ("Approve or reject a claim", self.decide_claim),
                    ("Documents of a claim", self.show_documents),
                    ("Summary report", self.show_summary),
                ]),
            ]
        sections.append(("Peer to peer", [
            ("Online users (server directory)", self.show_directory),
            ("Known peers (my peer table)", self.show_known_peers),
            ("Connect to a peer (host:port)", self.connect_peer),
            ("Send a message", self.send_message),
            ("Send a document for a claim", self.send_document),
            (f"Received messages and files ({len(self.received)})", self.show_received),
        ]))
        return sections

    # --- server and account ---
    def server_status(self):
        try:
            self.api.ping()
        except ConnectionLost as e:
            say(f"  Server {self.host}:{self.port} is NOT available ({e})")
            return
        except ApiError as e:
            say(f"  Server {self.host}:{self.port} answered with an error: {e}")
            return
        say(f"  Server {self.host}:{self.port} is online.")

    def register(self):
        say("  Register a customer account (Press ENTER on an empty line, cancels registration)")
        while True:
            username = ask("Username (3 to 20 letters, digits or _)")
            if USERNAME_RE.fullmatch(username):
                break
            say("  Use 3 to 20 letters, digits or underscores.")
        full_name = ask("Full name")
        while True:
            password = ask_secret(f"Password ({MIN_PASSWORD_LENGTH} characters or more)")
            if len(password) < MIN_PASSWORD_LENGTH:
                say(f"  The password needs {MIN_PASSWORD_LENGTH} characters or more.")
                continue
            if password != ask_secret("Repeat the password"):
                say("  The two passwords are not the same.")
                continue
            break
        user = self.api.register(username, password, full_name)
        say(card("ACCOUNT CREATED", [("Username", user["username"]), ("Name", user["full_name"]),
                                      ("Role", user["role"])]))
        if confirm("Log in now?"):
            self._do_login(username, password)

    def login(self):
        say("  Log in ( Press ENTER on an empty line, cancels log in)")
        username = ask("Username")
        password = ask_secret("Password")
        self._do_login(username, password)

    def _do_login(self, username, password):
        user = self.api.login(username, password, self.node.port) #tells the server where our peer listens
        self.node.name = user["username"] #other peers see this name in "from"
        self.refresh_directory()
        say(box([f"Welcome, {user['full_name']}.", f"You are logged in as {user['role']}."], "LOGGED IN"))

    def logout(self):
        try:
            self.api.logout()
        except (ApiError, ConnectionLost):
            pass #the server is gone: we are logged out here anyway
        self.node.name = "guest"
        say("  You are logged out.")

    def create_account(self):
        say("  Create an account (Press ENTER on an empty line, cancels creating an account)")
        while True:
            username = ask("Username (3 to 20 letters, digits or _)")
            if USERNAME_RE.fullmatch(username):
                break
            say("  Use 3 to 20 letters, digits or underscores.")
        full_name = ask("Full name")
        while True:
            password = ask_secret(f"Password ({MIN_PASSWORD_LENGTH} characters or more)")
            if len(password) >= MIN_PASSWORD_LENGTH:
                break
            say(f"  The password needs {MIN_PASSWORD_LENGTH} characters or more.")
        role = ask_option("Role", ROLES, default="customer")
        user = self.api.create_user(username, password, full_name, role)
        say(card("ACCOUNT CREATED", [("Username", user["username"]), ("Name", user["full_name"]),
                                      ("Role", user["role"])]))

    def show_users(self):
        if self.api.user["role"] == "administrator":
            role = ask_option("Show which users?", ("ALL",) + ROLES, default="ALL")
            users = self.api.list_users(None if role == "ALL" else role)
        else:
            users = self.api.list_users() #an agent sees customers only
        say(f"\n  Users ({len(users)})")
        rows = [[u["id"], u["username"], u["full_name"], u["role"], when(u["created_at"])] for u in users]
        say(table(["ID", "Username", "Full name", "Role", "Created"], rows, shrink=("Full name",)))

    # --- policies ---
    def policy_table(self, policies, numbered=False):
        role = self.api.user["role"]
        headers = ["Policy No", "Type"]
        if role != "customer":
            headers.append("Customer")
        if role != "agent":
            headers.append("Agent")
        headers += ["Coverage", "Premium", "Ends", "Status"]
        rows = []
        for p in policies:
            row = [p["policy_no"], p["policy_type"]]
            if role != "customer":
                row.append(p["customer"])
            if role != "agent":
                row.append(p["agent"] or "-") #a policy made by an administrator has no agent
            row += [money(p["coverage"]), money(p["premium"]), p["end_date"], p["status"]]
            rows.append(row)
        return table(headers, rows, numbered, shrink=("Customer", "Agent"))

    def show_policies(self):
        policies = self.api.call("LIST_POLICIES")["policies"]
        if not policies:
            say("  No policies yet.")
            return
        say(f"\n  Policies ({len(policies)})")
        say(self.policy_table(policies))

    def create_policy(self):
        say("  Create a policy (Press ENTER on an empty line, cancels creating a policy)")
        customers = self.api.list_users("customer")
        if not customers:
            say("  There is no customer account yet.")
            return
        say("\n  Choose the customer")
        say(table(["Username", "Full name"], [[c["username"], c["full_name"]] for c in customers], numbered=True))
        customer = pick_row(customers, "username", "Customer (number or username)")
        policy_type = ask_option("Policy type", POLICY_TYPES)
        coverage = ask_amount("Coverage amount")
        while True:
            premium = ask_amount("Premium amount")
            if premium < coverage:
                break
            say("  The premium must be less than the coverage.")
        term = ask_int(f"Term in months (1 to {MAX_TERM_MONTHS})", 1, MAX_TERM_MONTHS, default="12")
        if not confirm(f"Create a {policy_type} policy for {customer['username']}?"):
            raise Cancelled()
        reply = self.api.call("CREATE_POLICY", customer=customer["username"], policy_type=policy_type,
                              coverage=coverage, premium=premium, term_months=term)
        p = reply["policy"]
        say(card("POLICY CREATED", [
            ("Policy no", p["policy_no"]), ("Type", p["policy_type"]), ("Customer", p["customer"]),
            ("Coverage", money(p["coverage"])), ("Premium", money(p["premium"])),
            ("Period", f"{p['start_date']} to {p['end_date']}"), ("Status", p["status"])]))

    # --- payments ---
    def pay_premium(self):
        policies = [p for p in self.api.call("LIST_POLICIES")["policies"] if p["status"] == "ACTIVE"]
        if not policies:
            say("  There is no active policy to pay for.")
            return
        say("\n  Choose the policy (Press ENTER on an empty line, cancels choosing a policy)")
        say(self.policy_table(policies, numbered=True))
        policy = pick_row(policies, "policy_no", "Policy (number or policy no)")
        amount = ask_amount("Amount", default=f"{policy['premium']:.2f}")
        if not confirm(f"Pay {money(amount)} for {policy['policy_no']}?"):
            raise Cancelled()
        pay = self.api.call("PAY_PREMIUM", policy_no=policy["policy_no"], amount=amount)
        say(card("PAYMENT RECORDED", [
            ("Reference", pay["reference"]), ("Policy", pay["policy_no"]),
            ("Amount", money(pay["amount"])), ("Paid at", when(pay["paid_at"]) + " UTC")]))

    def show_payments(self):
        payments = self.api.call("LIST_PAYMENTS")["payments"]
        if not payments:
            say("  No payments yet.")
            return
        say(f"\n  Payments ({len(payments)})")
        rows = [[p["reference"], p["policy_no"], money(p["amount"]), p["paid_by"], when(p["paid_at"])]
                for p in payments]
        say(table(["Reference", "Policy", "Amount", "Paid by", "Paid at"], rows))
        say(f"  Total: {money(sum(p['amount'] for p in payments))}")

    # --- claims ---
    def claims_table(self, claims, numbered=False):
        rows = [[c["claim_no"], c["policy_no"], money(c["amount"]), c["status"],
                 when(c["filed_at"]), c["description"]] for c in claims]
        return table(["Claim No", "Policy", "Amount", "Status", "Filed", "Description"], rows, numbered,
                     shrink=("Description",))

    def claim_card(self, title, c):
        pairs = [("Claim no", c["claim_no"]), ("Policy", c["policy_no"]), ("Amount", money(c["amount"])),
                 ("Status", c["status"]), ("Filed", when(c["filed_at"]) + " UTC")]
        if c["decided_at"]:
            pairs += [("Decided", when(c["decided_at"]) + " UTC"), ("Decided by", c["decided_by"])]
        if c["remarks"]:
            pairs.append(("Remarks", c["remarks"]))
        return card(title, pairs, extra=[None, "Description:", "  " + c["description"]])

    def choose_claim(self, claims):
        say("\n  Choose a claim (Press ENTER on an empty line, cancels choosing a claim)")
        say(self.claims_table(claims, numbered=True))
        return pick_row(claims, "claim_no", "Claim (number or claim no)")

    def file_claim(self):
        policies = [p for p in self.api.call("LIST_POLICIES")["policies"] if p["status"] == "ACTIVE"]
        if not policies:
            say("  You have no active policy to claim on.")
            return
        say("\n  Choose the policy for the claim (Press ENTER on an empty line, cancels choosing a policy for the claim)")
        say(self.policy_table(policies, numbered=True))
        policy = pick_row(policies, "policy_no", "Policy (number or policy no)")
        while True:
            description = ask("What happened (short description)")
            if len(description) <= 1000:
                break
            say("  Too long: 1000 characters at most.")
        while True:
            amount = ask_amount("Claim amount")
            if amount <= policy["coverage"]:
                break
            say(f"  More than the coverage ({money(policy['coverage'])}).")
        if not confirm(f"File a claim of {money(amount)} on {policy['policy_no']}?"):
            raise Cancelled()
        reply = self.api.call("FILE_CLAIM", policy_no=policy["policy_no"], description=description, amount=amount)
        say(self.claim_card("CLAIM FILED", reply["claim"]))

    def show_claims(self):
        status = ask_option("Show which claims?", ("ALL",) + CLAIM_STATUSES, default="ALL")
        data = {} if status == "ALL" else {"status": status}
        claims = self.api.call("LIST_CLAIMS", **data)["claims"]
        if not claims:
            say("  No claims found.")
            return
        say(f"\n  Claims ({len(claims)})")
        say(self.claims_table(claims))

    def decide_claim(self):
        claims = self.api.call("LIST_CLAIMS", status="PENDING")["claims"]
        if not claims:
            say("  There is no pending claim.")
            return
        claim = self.choose_claim(claims)
        say(self.claim_card("CLAIM TO DECIDE", claim))
        decision = ask_option("Decision", ("APPROVED", "REJECTED"))
        remarks = ask("Remarks (optional, Enter to skip)", default="")
        if not confirm(f"Mark {claim['claim_no']} as {decision}? This cannot be changed."):
            raise Cancelled()
        data = {"claim_no": claim["claim_no"], "decision": decision}
        if remarks:
            data["remarks"] = remarks
        reply = self.api.call("DECIDE_CLAIM", **data)
        say(self.claim_card("DECISION RECORDED", reply["claim"]))

    # --- documents ---
    def show_documents(self):
        claims = self.api.call("LIST_CLAIMS")["claims"]
        if not claims:
            say("  There is no claim yet.")
            return
        claim = self.choose_claim(claims)
        docs = self.api.call("LIST_DOCUMENTS", claim_no=claim["claim_no"])["documents"]
        say(f"\n  Documents of {claim['claim_no']} ({len(docs)})")
        if not docs:
            say("  No document recorded for this claim.")
            return
        rows = [[d["filename"], size_text(d["size"]), short_hash(d["sha256"]), d["sent_by"],
                 d["sent_to"] or "-", when(d["sent_at"])] for d in docs]
        say(table(["File", "Size", "SHA-256", "Sent by", "Sent to", "Sent at"], rows, shrink=("File",)))
        say("  The server keeps only the name, the size and the checksum, not the file.")

    def show_summary(self):
        s = self.api.call("SUMMARY")
        users, policies, payments = s["users"], s["policies"], s["payments"]
        claims, documents = s["claims"], s["documents"]
        lines = ["USERS"]
        for label, role in (("Customers", "customer"), ("Agents", "agent"), ("Administrators", "administrator")):
            lines.append(f"  {label:<16}{users[role]:>6}")
        lines += [None, f"POLICIES (total {policies['total']})"]
        for status, count in policies["by_status"].items():
            lines.append(f"  {status:<16}{count:>6}")
        lines.append(f"  {'Total coverage':<16}{money(policies['total_coverage']):>20}")
        lines.append(f"  {'Total premium':<16}{money(policies['total_premium']):>20}")
        lines += [None, "PAYMENTS",
                  f"  {'Count':<16}{payments['count']:>6}",
                  f"  {'Total':<16}{money(payments['total']):>26}"]
        lines += [None, f"CLAIMS (total {claims['total']})", f"  {'Status':<16}{'Count':>6}{'Amount':>20}"]
        for status, v in claims["by_status"].items():
            lines.append(f"  {status:<16}{v['count']:>6}{money(v['amount']):>20}")
        lines += [None, "DOCUMENTS", f"  {'Recorded':<16}{documents['count']:>6}"]
        say(box(lines, "SUMMARY REPORT"))

    # --- peer to peer ---
    def refresh_directory(self):
        #asks the server who is online and adds them to the peer table. False if the server is not there
        try:
            entries = self.api.list_peers()
        except (ApiError, ConnectionLost):
            return False
        self.node.update_from_directory(entries)
        self.peer_roles = {e["username"]: e["role"] for e in entries}
        return True

    def known_peers(self):
        #the peer table as a list of rows, without ourselves
        rows = []
        for name, (host, port) in sorted(self.node.peers().items()):
            if name != self.node.name:
                rows.append({"name": name, "role": self.peer_roles.get(name, "-"), "address": f"{host}:{port}"})
        return rows

    def peer_table(self, peers, numbered=False):
        rows = [[p["name"], p["role"], p["address"]] for p in peers]
        return table(["Name", "Role", "Address"], rows, numbered)

    def show_directory(self):
        entries = self.api.list_peers() #raises ConnectionLost if the server is down
        self.node.update_from_directory(entries)
        self.peer_roles = {e["username"]: e["role"] for e in entries}
        say(f"\n  Users online ({len(entries)})")
        me = self.api.user["username"]
        rows = [[e["username"] + (" (you)" if e["username"] == me else ""), e["role"],
                 f"{e['host']}:{e['port']}"] for e in entries]
        say(table(["Name", "Role", "Address"], rows))

    def show_known_peers(self):
        peers = self.known_peers()
        if not peers:
            say("  The peer table is empty. Use 'Online users' or 'Connect to a peer'.")
            return
        say(f"\n  Known peers ({len(peers)})")
        say(self.peer_table(peers))
        say("  A peer in this table may be offline now.")

    def connect_peer(self):
        #join through one peer you know: HELLO to learn its name, then PEERS to learn the others
        address = ask("Peer address (host:port)")
        try:
            host, port = parse_address(address)
        except ValueError as e:
            say(f"  Error: {e}")
            return
        name = self.node.hello(host, port)
        learned = self.node.ask_peers(name)
        extra = f"; learned {', '.join(learned)}" if learned else ""
        say(f"  OK: connected to {name}{extra}")

    def choose_peer(self):
        #refreshes the table from the server if it can, then lets the user pick a peer
        if not self.refresh_directory():
            say("  (The server is not available: using the saved peer table.)")
        peers = self.known_peers()
        if not peers:
            say("  No known peers yet. Use 'Connect to a peer (host:port)'.")
            return None
        say("\n  Choose a peer (Press ENTER on an empty line, cancels choosing a peer)")
        say(self.peer_table(peers, numbered=True))
        return pick_row(peers, "name", "Peer (number or name)")["name"]

    def send_message(self):
        peer = self.choose_peer()
        if peer is None:
            return
        text = ask("Message")
        if len(text) > MAX_CHAT_LENGTH:
            text = text[:MAX_CHAT_LENGTH]
            say(f"  Only the first {MAX_CHAT_LENGTH} characters are sent.")
        self.node.send_chat(peer, text)
        say(f"  OK: delivered to {peer}")

    def send_document(self):
        #the file goes directly to the peer. then the server records only its name, size and checksum
        claim = None
        server_down = False
        try:
            claims = self.api.call("LIST_CLAIMS")["claims"]
        except ConnectionLost as e:
            say(box([str(e), "", "The file can still be sent to a peer, but it cannot be recorded",
                     "on a claim while the server is down."], "THE SERVER IS NOT AVAILABLE"))
            claims = []
            server_down = True
        if claims:
            claim = self.choose_claim(claims)
        else:
            if not server_down:
                say("  There is no claim to attach the document to.")
            if not confirm("Send the file anyway, without a record on the server?"):
                raise Cancelled()
        peer = self.choose_peer()
        if peer is None:
            return
        path = os.path.expanduser(ask("File path").strip('"').strip("'")) #strip quotes in case the path was pasted with them
        if not os.path.isfile(path):
            say("  Error: file not found")
            return
        say(f"  Sending {os.path.basename(path)} to {peer} ...")
        sent = self.node.send_file(peer, path) #raises PeerError if the peer says no
        say(box([f"File      {sent['filename']}  ({sent['size']:,} bytes)",
                 f"Saved by  {peer}  as  {sent['saved_as']}",
                 "SHA-256 (the receiver checked it):", "  " + sent["sha256"]], "DOCUMENT DELIVERED"))
        if claim is not None:
            self.record_document(claim["claim_no"], sent, peer)
        else:
            say("  Not recorded on the server.")

    def record_document(self, claim_no, sent, peer):
        while True:
            try:
                reply = self.api.call("RECORD_DOCUMENT", claim_no=claim_no, filename=sent["filename"],
                                      size=sent["size"], sha256=sent["sha256"], sent_to=peer)
                say(f"  OK: recorded on {claim_no} (document no {reply['document']['id']}).")
                return
            except (ApiError, ConnectionLost) as e:
                say(box([f"The file was delivered, but the record on the server failed:", str(e)],
                        "NOT RECORDED"))
                if not confirm("Try to record it again? (Check the claim's documents first if you are not sure)"):
                    return

    def show_received(self):
        if not self.received:
            say("  Nothing received yet.")
            return
        say(f"\n  Received ({len(self.received)})")
        for stamp, kind, sender, detail in self.received:
            say(f"  [{stamp}] {kind} from {sender}")
            for part in textwrap.wrap(detail, 66) or [""]:
                say("      " + part)


def main():
    parser = argparse.ArgumentParser(description="E-Surance client")
    parser.add_argument("--host", default="127.0.0.1", help="address of the server (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="port of the server (default 5000)")
    parser.add_argument("--p2p-port", type=int, default=0, help="peer listen port (default: any free port)")
    parser.add_argument("--inbox", default="received", help="folder for received files (default received)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s") #only problems, keeps the menu clean
    ClientApp(args.host, args.port, args.p2p_port, args.inbox).run()


if __name__ == "__main__":
    main()
