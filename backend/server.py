#!/usr/bin/env python3
"""ScamShield backend: serves the frontend and calls the C and C++ programs."""
import json
import os
import shutil
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXT = ".exe" if os.name == "nt" else ""
URLSCAN = os.path.join(ROOT, "bin", "urlscan" + EXT)
ENGINE = os.path.join(ROOT, "bin", "engine" + EXT)
MAX_BODY = 10_000
MAX_TEXT = 2000

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def load(name):
    with open(os.path.join(ROOT, "data", name), encoding="utf-8") as f:
        return json.load(f)


RULES = load("rules.json")
BRANDS = load("brands.json")


def clean(s):
    """Collapse tabs and newlines so values are safe in the tab-separated protocol."""
    return " ".join(str(s).split())


def build():
    os.makedirs(os.path.join(ROOT, "bin"), exist_ok=True)
    jobs = [
        ("gcc", ["-O2"], "c/urlscan.c", URLSCAN),
        ("g++", ["-O2", "-std=c++17"], "cpp/engine.cpp", ENGINE),
    ]
    for cc, flags, src, out in jobs:
        src = os.path.join(ROOT, src)
        if os.path.exists(out) and os.path.getmtime(out) >= os.path.getmtime(src):
            continue
        if not shutil.which(cc):
            sys.exit(f"'{cc}' not found. Install a C/C++ compiler first (see README).")
        print(f"Compiling {os.path.basename(src)} ...")
        subprocess.check_call([cc, *flags, "-o", out, src])


def run(exe, text):
    proc = subprocess.run([exe], input=text, capture_output=True, text=True, timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"{os.path.basename(exe)} failed")
    return proc.stdout


def analyze(text):
    text = clean(text)[:MAX_TEXT]
    if len(text) < 5:
        raise ValueError("Paste a message with at least a few words.")

    # Step 1: C scans the links.
    scan_in = "".join(
        f"B\t{','.join(b['names'])}\t{','.join(b['domains'])}\n" for b in BRANDS
    ) + f"T\t{text}\n"
    url_lines = [l for l in run(URLSCAN, scan_in).splitlines() if l.startswith("U\t")]

    # Step 2: C++ scores the message and the links.
    lines = []
    for r in RULES:
        for phrase in r["phrases"]:
            lines.append(f"R\t{r['category']}\t{clean(r['title'])}\t{int(r['weight'])}\t{clean(phrase)}")
        lines.append(f"A\t{r['category']}\t{clean(r['advice'])}")
    lines.extend(url_lines)
    lines.append(f"T\t{text}")
    out = run(ENGINE, "\n".join(lines) + "\n")

    result = {"score": 0, "level": "low", "reasons": [], "advice": []}
    for line in out.splitlines():
        p = line.split("\t")
        if p[0] == "SCORE" and len(p) > 1:
            result["score"] = int(p[1])
        elif p[0] == "LEVEL" and len(p) > 1:
            result["level"] = p[1]
        elif p[0] == "REASON" and len(p) >= 5:
            marks = [] if p[4] == "-" else p[4].split("|")
            result["reasons"].append(
                {"severity": p[1], "title": p[2], "detail": p[3], "marks": marks}
            )
        elif p[0] == "ADVICE" and len(p) >= 2:
            result["advice"].append(p[1])
    return result


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in STATIC:
            name, ctype = STATIC[path]
            with open(os.path.join(ROOT, "frontend", name), "rb") as f:
                return self._send(200, f.read(), ctype)
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/analyze":
            return self._send(404, {"error": "Not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= MAX_BODY:
                raise ValueError("Request is empty or too large.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict) or not isinstance(data.get("text"), str):
                raise ValueError("Send the message as text.")
            self._send(200, analyze(data["text"]))
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception:
            self._send(500, {"error": "Something went wrong."})


def main():
    build()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"ScamShield running at http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()