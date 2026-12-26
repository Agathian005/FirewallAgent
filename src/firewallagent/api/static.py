"""Serves the built dashboard, so that the page and the API share one address."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from starlette.staticfiles import StaticFiles

HEADERS = {
    # Only our own files may run. If someone managed to get markup into a page, it could
    # neither load a script nor send data to another site.
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-cache",
}


def serve_dashboard(app: FastAPI, folder: Path) -> None:
    """Call last: the final route answers every address that nothing else has claimed."""
    app.mount("/assets", StaticFiles(directory=folder / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def page(path: str, request: Request) -> FileResponse:
        """The same page for every address. The dashboard itself decides what to show."""
        if path.startswith("api/"):
            raise HTTPException(404, "There is no such endpoint.")
        return FileResponse(folder / "index.html", headers=HEADERS)
