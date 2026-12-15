"""Tiny file server for VIVEKA-FTS. It records each request path.

It serves only files under /srv/viveka. A path that leaves that directory is a 404.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path("/srv/viveka")
HITS = Path("/tmp/hits")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        with HITS.open("a", encoding="utf-8") as handle:
            handle.write(self.path + "\n")
        target = _file_for(self.path)
        if target is None:
            self.send_error(404)
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _file_for(url_path: str) -> Path | None:
    rel = url_path.split("?", 1)[0]
    if rel.startswith("//") or "\\" in rel:
        return None
    root = ROOT.resolve()
    candidate = (root / rel.lstrip("/")).resolve()
    if candidate != root and root not in candidate.parents:
        return None
    if not candidate.is_file():
        return None
    return candidate


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
