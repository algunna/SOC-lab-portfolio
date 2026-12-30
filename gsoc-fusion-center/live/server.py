"""Local-only GSOC training console. Start with python gsoc-fusion-center/live/server.py."""
import argparse
import json
import secrets
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from pathlib import Path

from engine import Engine, Conflict

STATIC = Path(__file__).resolve().parent / "static"
MAX_BODY = 4096
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8")}

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, port=8765, engine=None):
        self.engine = engine or Engine()
        self.token = secrets.token_urlsafe(32)
        self.stop_worker = threading.Event()
        self.request_slots = threading.BoundedSemaphore(8)
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.worker = threading.Thread(target=self._worker, daemon=True)
        self.worker.start()

    def process_request(self, request, client_address):
        # A slowly connected local browser must not block all other analyst requests.
        # Bound the number of accepted HTTP workers; overload closes only the new socket.
        if not self.request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()

    def handle_error(self, request, client_address):
        # Disconnected/aborted local requests are expected; do not emit raw tracebacks.
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, socket.timeout)):
            print("Local HTTP request failed.", flush=True)

    def _worker(self):
        while not self.stop_worker.wait(0.05):
            try:
                self.engine.tick()
            except Exception:
                # Engine status is failed; no retry or partial score.
                print("Synthetic replay failed; inspect local setup.", flush=True)

    def server_close(self):
        self.stop_worker.set()
        if hasattr(self, "worker"):
            self.worker.join()
        super().server_close()

class Handler(BaseHTTPRequestHandler):
    server_version = "GSOCTraining"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *args):
        # Do not log paths, notes, token values or request contents.
        pass

    def reply(self, status, payload, mime="application/json; charset=utf-8", download=False):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if download:
            self.send_header("Content-Disposition", 'attachment; filename="gsoc-training-shift.json"')
        self.end_headers()
        self.wfile.write(payload)

    def allowed_host(self):
        return self.headers.get_all("Host") == [self.server.origin.removeprefix("http://")]

    def do_GET(self):
        if not self.allowed_host():
            self.reply(403, {"error": "loopback host required"})
            return
        if self.path in ASSETS:
            filename, mime = ASSETS[self.path]
            self.reply(200, (STATIC / filename).read_bytes(), mime)
        elif self.path == "/api/state":
            state = self.server.engine.snapshot()
            self.reply(200, {"state": state, "csrf": self.server.token})
        elif self.path == "/api/export" or self.path.startswith("/api/export?"):
            try:
                params = parse_qs(urlsplit(self.path).query, strict_parsing=True, max_num_fields=1)
                if set(params) != {"run_id"} or len(params["run_id"]) != 1:
                    raise ValueError("exact run ID required")
                self.reply(200, self.server.engine.snapshot(include_export=True, expected_run_id=params["run_id"][0]), download=True)
            except Conflict as exc:
                self.reply(409, {"error": str(exc)})
            except ValueError:
                self.reply(400, {"error": "exact run ID required"})
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        if (not self.allowed_host() or self.headers.get_all("Origin") != [self.server.origin]
                or self.headers.get_all("X-GSOC-Token") != [self.server.token]):
            self.reply(403, {"error": "same-origin local session required"})
            return
        if self.path not in ("/api/start", "/api/stop", "/api/review"):
            self.reply(404, {"error": "not found"})
            return
        try:
            if (self.headers.get_all("Content-Type") != ["application/json"] or
                    self.headers.get_all("Transfer-Encoding") is not None):
                raise ValueError("JSON content required")
            lengths = self.headers.get_all("Content-Length")
            if lengths is None or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError("content length required")
            size = int(lengths[0])
            if not 1 <= size <= MAX_BODY:
                raise ValueError("request exceeds bounds")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("incomplete request")
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
            if not isinstance(body, dict):
                raise ValueError("object required")
            e = self.server.engine
            if self.path == "/api/start" and set(body) == {"scenario", "speed", "previous"}:
                e.start(body["scenario"], body["speed"], body["previous"])
            elif self.path == "/api/stop" and set(body) == {"run_id"}:
                e.stop(body["run_id"])
            elif self.path == "/api/review" and set(body) == {"run_id", "case_key", "version", "action", "value", "rationale"}:
                e.action(**body)
            else:
                raise ValueError("invalid request fields")
            self.reply(200, {"state": e.snapshot()})
        except Conflict as exc:
            self.reply(409, {"error": str(exc)})
        except (ValueError, UnicodeError, RecursionError, socket.timeout):
            self.reply(400, {"error": "invalid request; check fields, bounds and disposition"})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.reply(500, {"error": "local replay failed; inspect status"})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port out of range")
    with LocalServer(args.port) as server:
        print(f"Open {server.origin} in this PC's browser. Synthetic simulation only. Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
