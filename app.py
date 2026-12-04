"""SentinelShield classroom traffic monitor."""
import csv
import io
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("SENTINEL_DB", ROOT / "events.sqlite3"))
WINDOW = 60
LIMIT = 8
RULES = {
    "SQL injection": re.compile(r"\bunion\s+(?:all\s+)?select\b|\b(?:information_schema|sleep\s*\()", re.I),
    "Cross-site scripting": re.compile(r"<\s*(?:script|iframe)\b|\bon(?:error|load)\s*=", re.I),
    "Directory traversal": re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)"),
    "Local file inclusion": re.compile(r"/etc/(?:passwd|shadow)\b|\b(?:php|file)://", re.I),
    "Command injection": re.compile(r"(?:[;|&]|\$\()\s*(?:sh|bash|powershell|cmd|whoami)\b", re.I),
}
SCENARIOS = {
    "normal": ("Normal request", "Allowed", "/catalog"),
    "sql": ("SQL injection", "Blocked", "/search"),
    "xss": ("Cross-site scripting", "Blocked", "/feedback"),
    "traversal": ("Directory traversal", "Blocked", "/assets"),
    "lfi": ("Local file inclusion", "Blocked", "/view"),
    "command": ("Command injection", "Blocked", "/tools"),
    "burst": ("Rate limit", "Rate limited", "/login"),
}
SCHEMA = """CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, ip TEXT NOT NULL,
    method TEXT NOT NULL, path TEXT NOT NULL, category TEXT NOT NULL,
    decision TEXT NOT NULL, source TEXT NOT NULL
)"""
INSERT = """INSERT INTO events(timestamp,ip,method,path,category,decision,source)
              VALUES(?,?,?,?,?,?,?)"""


def database():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize():
    with closing(database()) as db, db:
        db.execute(SCHEMA)
        db.execute("CREATE INDEX IF NOT EXISTS traffic_window ON events(source, ip, timestamp)")
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY)")
        if not db.execute("INSERT OR IGNORE INTO settings VALUES ('demo_initialized')").rowcount:
            return
        now = time.time()
        for hour, count in enumerate([8, 7, 11, 6, 13, 9, 16, 12, 19, 14, 23, 17]):
            for index in range(count):
                scenario = "normal" if index % 4 else list(SCENARIOS)[1 + (hour + index) % 6]
                category, decision, path = SCENARIOS[scenario]
                db.execute(INSERT, (now - (11 - hour) * 3600 - (count - index) * 42,
                                    f"192.0.2.{[14, 28, 47, 63, 81][(index + hour) % 5]}",
                                    "POST" if path in ("/login", "/feedback") else "GET",
                                    path, category, decision, "Demo"))


def inspect(fields):
    for field in fields:
        normalized = field
        for _ in range(3):
            for category, rule in RULES.items():
                if rule.search(normalized):
                    return category
            decoded = unquote_plus(normalized)
            if decoded == normalized:
                break
            normalized = decoded
    return "Normal request"


def record(ip, method, path, category, source, count=1):
    with closing(database()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        recent = db.execute(
            "SELECT count(*) FROM events WHERE ip=? AND source=? AND timestamp>?",
            (ip, source, now - WINDOW),
        ).fetchone()[0]
        results = []
        for index in range(count):
            label = category
            decision = "Blocked" if category != "Normal request" else "Allowed"
            if recent + index >= LIMIT:
                label, decision = "Rate limit", "Rate limited"
            cursor = db.execute(INSERT, (now, ip, method, path, label, decision, source))
            results.append(dict(db.execute("SELECT * FROM events WHERE id=?", (cursor.lastrowid,)).fetchone()))
    return results


class Handler(BaseHTTPRequestHandler):
    def send_content(self, status, content, kind, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def json(self, status, data, headers=None):
        self.send_content(status, json.dumps(data).encode(), "application/json; charset=utf-8", headers)

    def body(self):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Transfer-Encoding is unsupported")
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= 65536:
            raise ValueError("Request bodies must be at most 64 KiB")
        return self.rfile.read(size).decode("utf-8", errors="replace")

    def route(self):
        try:
            path = urlsplit(self.path).path
            if path == "/inspect" or path.startswith("/inspect/"):
                body = self.body()
                category = inspect([self.path, body, *(f"{k}: {v}" for k, v in self.headers.items())])
                event = record(self.client_address[0], self.command, path[:240], category, "HTTP")[0]
                status = {"Allowed": 200, "Blocked": 403, "Rate limited": 429}[event["decision"]]
                self.json(status, event, {"Retry-After": str(WINDOW)} if status == 429 else None)
                return
            if self.command == "POST" and path == "/api/lab":
                if self.headers.get_content_type() != "application/json":
                    self.json(415, {"error": "Expected application/json"})
                    return
                data = json.loads(self.body())
                if not isinstance(data, dict) or data.get("scenario") not in SCENARIOS:
                    self.json(400, {"error": "Choose a classroom scenario"})
                    return
                scenario = data["scenario"]
                category, _, target = SCENARIOS[scenario]
                count = LIMIT + 3 if scenario == "burst" else 1
                method = "POST" if scenario in ("burst", "xss") else "GET"
                ip = f"198.51.100.{list(SCENARIOS).index(scenario) + 10}"
                self.json(200, record(ip, method, target, "Normal request" if scenario == "burst" else category, "Lab", count))
                return
            if self.command in ("GET", "HEAD") and path in ("/api/events", "/api/export"):
                with closing(database()) as db:
                    rows = [dict(row) for row in db.execute("SELECT * FROM events ORDER BY timestamp DESC, id DESC")]
                if path == "/api/events":
                    self.json(200, rows)
                else:
                    output = io.StringIO()
                    fields = ("id", "timestamp", "ip", "method", "path", "category", "decision", "source")
                    writer = csv.DictWriter(output, fieldnames=fields)
                    writer.writeheader()
                    writer.writerows(rows)
                    self.send_content(200, output.getvalue().encode(), "text/csv; charset=utf-8",
                                      {"Content-Disposition": 'attachment; filename="sentinelshield-events.csv"'})
                return
            files = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
                     "/app.js": ("app.js", "text/javascript")}
            if self.command in ("GET", "HEAD") and path in files:
                file, kind = files[path]
                self.send_content(200, (ROOT / "static" / file).read_bytes(), kind + "; charset=utf-8")
                return
            self.json(404, {"error": "Route unavailable"})
        except (ValueError, TypeError):
            self.json(400, {"error": "Invalid request"})

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = route


if __name__ == "__main__":
    initialize()
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "3000"))), Handler).serve_forever()
