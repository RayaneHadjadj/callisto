"""Captures d'écran RÉELLES.

Une capture est produite par un vrai navigateur sans tête (Chrome/Chromium)
qui rend l'URL demandée, puis le PNG est ENREGISTRÉ sur disque et HORODATÉ,
avec son empreinte SHA-256. Rien n'est « reconstitué » à partir d'un texte :
si le navigateur échoue, on lève ScreenshotError (jamais de faux succès).

Deux moteurs, essayés dans l'ordre :
  1. Playwright piloté sur le Chrome du système (channel="chrome") -> pleine page ;
  2. repli : Chrome en ligne de commande (`--headless --screenshot`).
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.events import Event, EventBus

_CHROME_CANDIDATES = ["google-chrome", "google-chrome-stable", "chromium",
                      "chromium-browser", "chrome"]


class ScreenshotError(Exception):
    pass


@dataclass
class Shot:
    url: str
    path: str
    sha256: str
    bytes: int
    engine: str
    width: int
    height: int
    full_page: bool
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return {"url": self.url, "path": self.path, "sha256": self.sha256,
                "bytes": self.bytes, "engine": self.engine, "width": self.width,
                "height": self.height, "full_page": self.full_page, "ts": self.ts}


def _find_chrome(explicit: str | None = None) -> str | None:
    if explicit and shutil.which(explicit):
        return explicit
    for c in _CHROME_CANDIDATES:
        p = shutil.which(c)
        if p:
            return p
    return None


def _slug(url: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "_", url)[:50].strip("_")
    return s or "page"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _try_playwright(url: str, out: Path, width: int, height: int,
                    full_page: bool, timeout: float) -> bool:
    """Capture via Playwright sur le Chrome système. Retourne True si réussi."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                channel="chrome", headless=True,
                args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"])
            page = browser.new_page(viewport={"width": width, "height": height})
            page.goto(url, timeout=timeout * 1000, wait_until="load")
            page.screenshot(path=str(out), full_page=full_page)
            browser.close()
        return out.exists() and out.stat().st_size > 0
    except Exception:
        return False


def _try_chrome_cli(url: str, out: Path, width: int, height: int,
                    timeout: float, chrome_bin: str) -> bool:
    cmd = [chrome_bin, "--headless", "--no-sandbox", "--disable-gpu",
           "--hide-scrollbars", "--disable-dev-shm-usage",
           f"--window-size={width},{height}", f"--screenshot={out}", url]
    try:
        subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return False
    except FileNotFoundError:
        return False
    return out.exists() and out.stat().st_size > 0


def capture_screenshot(url: str, out_dir: str | Path, *, full_page: bool = True,
                       width: int = 1366, height: int = 900, timeout: float = 60.0,
                       chrome_bin: str | None = None, bus: EventBus | None = None,
                       mission_id: str = "") -> Shot:
    """Capture `url` dans un vrai navigateur, enregistre le PNG et renvoie ses métadonnées."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fname = f"screenshot_{time.strftime('%Y%m%d_%H%M%S')}_{_slug(url)}.png"
    out = out_dir / fname

    engine = ""
    if _try_playwright(url, out, width, height, full_page, timeout):
        engine = "playwright+chrome"
    else:
        chrome = _find_chrome(chrome_bin)
        if chrome and _try_chrome_cli(url, out, width, height, timeout, chrome):
            engine = "chrome-cli"

    if not engine or not out.exists() or out.stat().st_size == 0:
        raise ScreenshotError(
            f"échec de la capture de {url} (aucun moteur navigateur n'a abouti)")

    # Vérification du format : un vrai PNG commence par la signature magique.
    head = out.read_bytes()[:8]
    if head != b"\x89PNG\r\n\x1a\n":
        raise ScreenshotError(f"le fichier produit n'est pas un PNG valide : {out}")

    shot = Shot(url=url, path=str(out), sha256=_sha256(out), bytes=out.stat().st_size,
                engine=engine, width=width, height=height, full_page=full_page)
    if bus is not None:
        bus.emit(Event(mission_id=mission_id, kind="evidence.screenshot",
                       message=f"capture {url}", data=shot.as_dict()))
    return shot
