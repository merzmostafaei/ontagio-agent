"""A stand-in for Ontagio on this same machine, to try the installers without a server and without a tunnel.
    python fake_ontagio.py PORT FILE        FILE gets one line for each message
"""
import gzip
import hashlib
import http.server
import io
import json
import pathlib
import re
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = ("ontagio_agent.py", "install.sh", "install.ps1", "linux/ontagio-agent@.service", "macos/com.ontagio.agent.plist", "wazuh/ossec.conf")


def bundle():
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as z, tarfile.open(fileobj=z, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name in FILES:
            data = (ROOT / name).read_bytes()
            i = tarfile.TarInfo(name)
            i.size, i.mode = len(data), 0o755 if name.endswith(".sh") else 0o644
            t.addfile(i, io.BytesIO(data))
    return out.getvalue()


if __name__ == "__main__":
    port, log, data = int(sys.argv[1]), pathlib.Path(sys.argv[2]), bundle()
    version = re.search(r'^VERSION = "([0-9.]+)"', (ROOT / "ontagio_agent.py").read_text(encoding="utf-8"), re.M).group(1)
    keys = set()
    print(hashlib.sha256(data).hexdigest(), flush=True)

    class Handler(http.server.BaseHTTPRequestHandler):
        def say(self, code, body):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.say(200, data if self.path == "/agent/bundle" else {"version": version, "sha256": hashlib.sha256(data).hexdigest()})

        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/enroll":
                good = msg["token"] == "once_test"
                if good:
                    keys.add(msg["key"])
                return self.say(200 if good else 401, {"id": 7, "name": "test"} if good else {"error": "unknown_token"})
            if self.headers.get("Authorization", "").removeprefix("Bearer ") not in keys:
                return self.say(401, {"error": "unknown_agent"})
            with log.open("a") as f:
                f.write(json.dumps(msg) + "\n")
            self.say(200, {"stored": len(msg["events"]), "refused": 0})

        def log_message(self, *_):
            pass
    http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
