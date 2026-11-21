import json
import struct

MAX_MESSAGE_SIZE = 1024 * 1024  # 1 MB
HEADER_SIZE = 4  # Size of the header in bytes

class ProtocolError(Exception):
    """Other side sent a message that is not valid according to the protocol."""

def recv_exact(sock, n):
    #Loops until all bytes are collected
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProtocolError("Connection is closed")
        data.extend(chunk)
    return bytes(data)

#This part reads the exact number of bytes (n) from a network socket,
#keeping track of incoming data until the full expected amount arrives.

def send_message(sock, obj): 
    #turns dict into json
    body = json.dumps(obj).encode("utf-8")
   
    if len(body) > MAX_MESSAGE_SIZE:
        raise ProtocolError("Message Too Large") #stops operation cause the message is too big

    header = struct.pack(">I", len(body))
    sock.sendall(header + body)

#this reads a length-prefixed JSON message from a 
#network socket and converts it into a Python dictionary.

def recv_message(sock):
    #Reads one message and returns it as dict
    header = recv_exact(sock, HEADER_SIZE)
    (length,) = struct.unpack(">I", header)

    if length > MAX_MESSAGE_SIZE:
        raise ProtocolError("Message Too Large")
    body = recv_exact(sock, length)
    try:
        obj =json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProtocolError("Message not a valid JSON")
    if not isinstance(obj, dict):
        raise ProtocolError("Message not a JSON object")
    return obj