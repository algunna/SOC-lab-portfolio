"""Private ephemeral loopback bridge for an actual stdio child.

Only submit is relayed. The trusted parent owns all agent/reviewer/audit state.
This is an isolated synthetic training transport, NOT production IAM, TLS or DoS defense.
"""
import hmac
import json
import os
import re
import secrets
import socket
import socketserver
import struct
import threading
import time

from gateway import MAX_WIRE, response

HOST="127.0.0.1"
MAX_RESPONSE=8192
IO_TIMEOUT=2.0
PORT_ENV="GATEWAY_TRAINING_BRIDGE_PORT"
KEY_ENV="GATEWAY_TRAINING_BRIDGE_KEY"


def _exact(sock, n):
    result=bytearray()
    deadline=time.monotonic()+IO_TIMEOUT
    while len(result)<n:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise TimeoutError("bridge frame deadline")
        sock.settimeout(remaining)
        part=sock.recv(n-len(result))
        if not part:
            raise EOFError("incomplete bridge message")
        result.extend(part)
    return bytes(result)


def _send(sock, result):
    payload=json.dumps(result,ensure_ascii=True,separators=(",",":")).encode("ascii")
    if len(payload)>MAX_RESPONSE:
        payload=b'{"status":"denied","reason":"internal_error"}'
    sock.sendall(struct.pack("!I",len(payload))+payload)


class LocalSubmitBridge:
    """Single-worker listener on an ephemeral loopback port; bounded frame and timeout."""
    def __init__(self,gateway,agent_token):
        self.gateway=gateway
        self.agent_token=agent_token
        self.key=secrets.token_bytes(32)
        owner=self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock=self.request
                sock.settimeout(IO_TIMEOUT)
                try:
                    supplied=_exact(sock,32)
                    if not hmac.compare_digest(supplied,owner.key):
                        owner.gateway.submit(None,b"")
                        _send(sock,response("denied","bridge_denied"))
                        return
                    length=struct.unpack("!I",_exact(sock,4))[0]
                    if length>MAX_WIRE:
                        owner.gateway.submit(owner.agent_token,b"")
                        _send(sock,response("denied","invalid_request"))
                        return
                    raw=_exact(sock,length)
                    try:
                        result=owner.gateway.submit(owner.agent_token,raw)
                    except Exception:
                        result=owner.gateway.transport_failure(owner.agent_token)
                    _send(sock,result)
                except (OSError,EOFError):
                    # Client disconnect or local timeout. No untrusted text in logs.
                    return
                except Exception:
                    try:
                        _send(sock,response("denied","internal_error"))
                    except (OSError,EOFError):
                        pass

        self.server=socketserver.TCPServer((HOST,0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,
                                     kwargs={"poll_interval":0.05},daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def child_environment(self):
        # Only the trusted SDK-launched child receives this short-lived bridge
        # capability. It is NOT a reviewer/agent credential.
        return {PORT_ENV:str(self.server.server_address[1]),KEY_ENV:self.key.hex(),"PYTHONUNBUFFERED":"1"}

    def __exit__(self,*exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)


def bridge_submit(port,key,raw):
    if type(raw) is not bytes or len(raw)>MAX_WIRE:
        return response("denied","invalid_request")
    try:
        with socket.create_connection((HOST,port),timeout=IO_TIMEOUT) as sock:
            sock.settimeout(IO_TIMEOUT)
            sock.sendall(key+struct.pack("!I",len(raw))+raw)
            length=struct.unpack("!I",_exact(sock,4))[0]
            if not 1<=length<=MAX_RESPONSE:
                return response("denied","bridge_unavailable")
            data=json.loads(_exact(sock,length))
            if type(data) is not dict or data.get("status") not in {"allowed","denied","pending"}:
                return response("denied","bridge_unavailable")
            return data
    except (OSError,EOFError,ValueError,RecursionError):
        return response("denied","bridge_unavailable")


def child_main():
    # Never permit a model-provided host, port, key, arbitrary method or credentials.
    port_text=os.environ.pop(PORT_ENV,"")
    key_text=os.environ.pop(KEY_ENV,"")
    if not re.fullmatch(r"[0-9]{1,5}",port_text) or not re.fullmatch(r"[a-f0-9]{64}",key_text):
        raise SystemExit("Missing trusted bridge configuration")
    port=int(port_text)
    if not 1<=port<=65535:
        raise SystemExit("Invalid trusted bridge configuration")
    key=bytes.fromhex(key_text)
    from mcp_stdio import create_proposal_server
    create_proposal_server(lambda raw:bridge_submit(port,key,raw)).run(transport="stdio")


if __name__=="__main__":
    child_main()
