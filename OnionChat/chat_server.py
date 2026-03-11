#!/usr/bin/env python3
"""
=============================================================================
  chat_server.py — OnionChat Web Server
=============================================================================
  שרת HTTP שמגיש את ה-UI ומטפל בבקשות /send.
  משתמש ב-Engine לביצוע ה-Onion routing.

  הפעלה:
    python chat_server.py [port]     (ברירת מחדל: 8090)

  מצבים:
    LOCAL  — מריץ את 3 ה-relay nodes בתוך אותו process
    DOCKER — מתחבר ל-relay nodes שרצים ב-containers נפרדים
             (קבע DOCKER_MODE=1)
=============================================================================
"""

import json
import os
import pathlib
import socketserver
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import Engine

# ── הגדרות ──────────────────────────────────────────────────────────────────
DEFAULT_PORT = 8090
UI_FILE      = pathlib.Path(__file__).parent / "chat_ui.html"
DOCKER_MODE  = os.getenv("DOCKER_MODE", "0") == "1"

# ── אתחול מנוע ──────────────────────────────────────────────────────────────
engine = Engine()


class Handler(BaseHTTPRequestHandler):

    def do_GET(self):
        """הגש את קובץ ה-UI."""
        try:
            content = UI_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_error(404, "chat_ui.html not found")

    def do_POST(self):
        if self.path == "/send":
            self._handle_send()
        else:
            self.send_error(404)

    def _handle_send(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            body   = json.loads(self.rfile.read(length))
            result = engine.send(
                sender    = body.get("sender", "Anonymous"),
                recipient = body.get("recipient", "Bob"),
                text      = body.get("text", ""),
            )
            response = json.dumps(result if result else {"verified": False}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        except Exception as e:
            err = json.dumps({"verified": False, "error": str(e)}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)

    def log_message(self, *args):
        pass  # דכא לוגים של כל request


def main():
    print("""
  ╔══════════════════════════════════════════════════╗
  ║  OnionChat — Chat + Architecture Dashboard  🧅   ║
  ║  relay_core + kademlia_dht + onion_routing       ║
  ╚══════════════════════════════════════════════════╝
""")

    # הפעל מנוע
    inline = not DOCKER_MODE
    mode_str = "Docker (external nodes)" if DOCKER_MODE else "Local (inline nodes)"
    print(f"  Mode: {mode_str}")
    print("  ⏳ מפעיל nodes ומאתחל DHT...")
    engine.start(inline=inline)
    print("  ✅ Engine מוכן\n")

    # מצא פורט פנוי
    port = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PORT
    for _ in range(20):
        try:
            srv = socketserver.TCPServer(("", port), Handler)
            break
        except OSError:
            port += 1
    else:
        print("  ❌ לא נמצא פורט פנוי")
        sys.exit(1)

    url = f"http://localhost:{port}"
    print(f"  🌐 פתח: {url}")
    print("  Ctrl+C לעצירה\n")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  עוצר...")
        srv.shutdown()


if __name__ == "__main__":
    main()
