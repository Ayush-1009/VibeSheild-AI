"""Local scan-only socket. Never forward caller-supplied Docker configuration or tar headers."""
import io
import json
import os
import socketserver
import tarfile
from http.server import BaseHTTPRequestHandler
from pathlib import Path, PurePosixPath

from scanner_runner import execute

SOCKET = Path("/run/scanner/jobs.sock")
MAX_BYTES = 216 * 1024 * 1024


def sanitize(payload):
    output = io.BytesIO()
    names = set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as src, tarfile.open(
        fileobj=output, mode="w"
    ) as dst:
        for member in src:
            path = PurePosixPath(member.name)
            if (not member.isfile() or member.issparse() or member.size < 0
                    or len(path.parts) < 2 or path.parts[0] != "target"
                    or ".." in path.parts or "\\" in member.name
                    or path in names or len(names) >= 5000):
                raise ValueError("Invalid scan input")
            names.add(path)
            info = tarfile.TarInfo(str(path))
            info.size = member.size
            info.mode = 0o444
            dst.addfile(info, src.extractfile(member))
    if not names:
        raise ValueError("Empty scan input")
    return output.getvalue()


class ScanHandler(BaseHTTPRequestHandler):
    timeout = 30

    def address_string(self):
        # Unix domain clients have no IP address.
        return "local"

    def do_POST(self):
        if self.path != "/scan":
            return self.send_error(404)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BYTES:
                return self.send_error(413)
            payload = self.rfile.read(size)
            if len(payload) != size:
                return self.send_error(400)
            archive = sanitize(payload)
            del payload
        except (ValueError, tarfile.TarError, OSError, OverflowError):
            return self.send_error(400)
        reports, status = execute(archive)
        data = json.dumps({"reports": reports, "status": status}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    SOCKET.unlink(missing_ok=True)
    os.umask(0o077)
    with socketserver.UnixStreamServer(str(SOCKET), ScanHandler) as server:
        server.serve_forever()
