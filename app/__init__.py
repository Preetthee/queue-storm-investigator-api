from __future__ import annotations

from pathlib import Path

package_root = Path(__file__).resolve().parent
src_app_path = package_root.parent / "src" / "app"

__path__ = [str(src_app_path), str(package_root)]

from app.main import app  # noqa: E402