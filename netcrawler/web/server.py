"""Serveurs HTTP : FastAPI (préféré) ou http.server (repli), partageant le même routage."""
from __future__ import annotations

import json
import mimetypes
import pkgutil
import re
from typing import Any, Dict, Optional, Tuple

from ..ai import AIAnalyzer
from ..models import Config, Topology
from ..scanner import ScanManager

Response = Tuple[int, str, bytes]


def state_payload(topo: Topology, since: Optional[str]) -> Dict[str, Any]:
    try:
        if since is not None and int(since) == topo.version:
            return {"changed": False}
    except ValueError:
        pass
    return topo.snapshot()


class Api:
    """Routage indépendant du serveur HTTP utilisé."""

    def __init__(self, topo: Topology, mgr: ScanManager, ai: AIAnalyzer) -> None:
        self.topo, self.mgr, self.ai = topo, mgr, ai

    @staticmethod
    def _json(obj: Any, code: int = 200) -> Response:
        return code, "application/json", json.dumps(obj).encode()

    @staticmethod
    def _static(name: str) -> Response:
        # Lecture via pkgutil : fonctionne aussi depuis une archive (netcrawler.pyz) ou un exécutable PyInstaller
        if not re.fullmatch(r"[\w.-]+", name) or name.startswith("."):
            return 404, "text/plain", b"not found"
        try:
            data = pkgutil.get_data(__package__, f"static/{name}")
        except OSError:
            data = None
        if data is None:
            return 404, "text/plain", b"not found"
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        if name.endswith(".js"):
            ctype = "application/javascript"  # le registre Windows peut associer .js à text/plain
        if ctype.startswith("text/") or ctype in ("application/javascript", "image/svg+xml"):
            ctype += "; charset=utf-8"
        return 200, ctype, data

    def get(self, path: str, query: Dict[str, str]) -> Response:
        if path == "/":
            return self._static("index.html")
        if path.startswith("/static/"):
            return self._static(path[len("/static/"):])
        if path == "/api/state":
            return self._json(state_payload(self.topo, query.get("since")))
        if path == "/api/ai/settings":
            return self._json(self.ai.public_settings())
        return 404, "text/plain", b"not found"

    def post(self, path: str, body: Dict[str, Any]) -> Response:
        if path == "/api/scan":
            return self._json(self.mgr.start(body.get("cidr")))
        if path == "/api/cancel":
            return self._json(self.mgr.cancel())
        if path == "/api/ai/analyze":
            return self._json(self.ai.start(force=bool(body.get("force", True))))
        if path == "/api/ai/settings":
            return self._json(self.ai.update_settings(body))
        return 404, "text/plain", b"not found"


def serve_fastapi(api: Api, cfg: Config) -> None:
    from fastapi import FastAPI, Request  # type: ignore
    from fastapi.responses import Response as FResponse  # type: ignore
    import uvicorn  # type: ignore

    app = FastAPI(title="NetCrawler", docs_url=None, redoc_url=None)

    def out(r: Response) -> Any:
        return FResponse(content=r[2], status_code=r[0], media_type=r[1], headers={"Cache-Control": "no-store"})

    @app.get("/{path:path}")
    async def get(path: str, req: Request) -> Any:
        return out(api.get("/" + path, dict(req.query_params)))

    @app.post("/{path:path}")
    async def post(path: str, req: Request) -> Any:
        try:
            body = await req.json()
        except Exception:
            body = {}
        return out(api.post("/" + path, body if isinstance(body, dict) else {}))

    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning")


def serve_stdlib(api: Api, cfg: Config) -> None:
    make_stdlib_server(api, cfg.host, cfg.port).serve_forever()


def make_stdlib_server(api: Api, host: str, port: int) -> Any:
    """Serveur http.server prêt à servir (port 0 = port libre choisi par le système)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, r: Response) -> None:
            code, ctype, body = r
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            u = urlparse(self.path)
            self._send(api.get(u.path, {k: v[0] for k, v in parse_qs(u.query).items()}))

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}
            self._send(api.post(urlparse(self.path).path, body if isinstance(body, dict) else {}))

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
