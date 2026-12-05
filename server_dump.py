#!/usr/bin/env python3
"""PS4 exploit host — static files + kernel dump receiver + logger."""

import os
import json
import hashlib
import threading
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

PORT = 8000
DUMP_DIR = "dumps"
os.makedirs(DUMP_DIR, exist_ok=True)

dump_state = {"lock": threading.Lock(), "file": None, "total": 0, "chunks": 0, "log_lines": []}


def log(msg):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    line = f"[{ts}] {msg}"
    print(line)
    dump_state["log_lines"].append(line)


def access_code():
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return hashlib.sha256(("ak4ts0k1" + today).encode()).hexdigest()[:6]


class Handler(SimpleHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/dump_start":
            self._dump_start()
        elif self.path == "/dump_chunk":
            self._dump_chunk()
        elif self.path == "/dump_finish":
            self._dump_finish()
        elif self.path == "/dump_error":
            self._dump_error()
        else:
            self.send_error(404)

    def _cors(self, code=200, ct="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_OPTIONS(self):
        self._cors(204)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length)

    def _dump_start(self):
        body = json.loads(self._read_body())
        fw = body.get("firmware", "unknown")
        kbase = body.get("kbase", "unknown")
        size = body.get("size", 0)
        fname = f"kernel_{fw}.bin"
        path = os.path.join(DUMP_DIR, fname)

        with dump_state["lock"]:
            dump_state["log_lines"] = []
            dump_state["total"] = 0
            dump_state["chunks"] = 0
            if dump_state["file"]:
                dump_state["file"].close()
            dump_state["file"] = open(path, "wb")

        log(f"DUMP START — firmware={fw} kbase={kbase} expected_size={size} -> {fname}")
        self._cors()
        self.wfile.write(json.dumps({"ok": True, "file": fname}).encode())

    def _dump_chunk(self):
        data = self._read_body()
        with dump_state["lock"]:
            if dump_state["file"]:
                dump_state["file"].write(data)
                dump_state["file"].flush()
                dump_state["total"] += len(data)
                dump_state["chunks"] += 1
                if dump_state["chunks"] % 50 == 0:
                    log(f"  chunk #{dump_state['chunks']}  received={dump_state['total']} bytes")

        self._cors()
        self.wfile.write(json.dumps({"ok": True, "received": len(data)}).encode())

    def _dump_finish(self):
        body = json.loads(self._read_body())
        elapsed = body.get("elapsed_ms", 0)
        with dump_state["lock"]:
            total = dump_state["total"]
            chunks = dump_state["chunks"]
            if dump_state["file"]:
                dump_state["file"].close()
                dump_state["file"] = None
            log(f"DUMP COMPLETE — {total} bytes in {chunks} chunks, {elapsed}ms")

            # write log file
            log_path = os.path.join(DUMP_DIR, "dump_log.txt")
            with open(log_path, "w") as f:
                for line in dump_state["log_lines"]:
                    f.write(line + "\n")
            log(f"log saved -> {log_path}")

        self._cors()
        self.wfile.write(json.dumps({"ok": True, "total": total, "chunks": chunks}).encode())

    def _dump_error(self):
        body = json.loads(self._read_body())
        err = body.get("error", "unknown")
        with dump_state["lock"]:
            log(f"DUMP ERROR — {err} (received {dump_state['total']} bytes so far)")
            if dump_state["file"]:
                dump_state["file"].close()
                dump_state["file"] = None
            # save partial log
            log_path = os.path.join(DUMP_DIR, "dump_log.txt")
            with open(log_path, "w") as f:
                for line in dump_state["log_lines"]:
                    f.write(line + "\n")

        self._cors()
        self.wfile.write(json.dumps({"ok": False, "error": err}).encode())

    def log_message(self, fmt, *args):
        pass  # silence per-request spam


if __name__ == "__main__":
    print(f"serving on :{PORT}  access code: {access_code()}")
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()
