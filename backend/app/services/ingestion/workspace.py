"""Isolated per-scan workspace separating original and sanitized files."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.exceptions import ConflictError
from app.utils.paths import normalize_relative_path, restrict_permissions, safe_join


class Workspace:
    """Manage original and sanitized copies for a single ``scan_id`` safely."""

    def __init__(self, scan_id: int, base_dir: Path | None = None) -> None:
        self.scan_id = int(scan_id)
        root_parent = Path(base_dir) if base_dir is not None else settings.workspaces_dir
        self.root = root_parent / str(self.scan_id)
        self.original_dir = self.root / "original"
        self.sanitized_dir = self.root / "sanitized"
        self.metadata_path = self.root / "metadata.json"

    def ensure_dirs(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.original_dir.mkdir(parents=True, exist_ok=True)
        self.sanitized_dir.mkdir(parents=True, exist_ok=True)
        restrict_permissions(self.root, is_dir=True)
        restrict_permissions(self.original_dir, is_dir=True)
        restrict_permissions(self.sanitized_dir, is_dir=True)

    def exists(self) -> bool:
        return self.root.exists()

    def save_original(self, rel_path: str, content: str | bytes) -> Path:
        self.ensure_dirs()
        target = safe_join(self.original_dir, rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        restrict_permissions(target, is_dir=False)
        return target

    def save_sanitized(self, rel_path: str, content: str) -> Path:
        self.ensure_dirs()
        target = safe_join(self.sanitized_dir, rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        restrict_permissions(target, is_dir=False)
        return target

    def has_original(self, rel_path: str) -> bool:
        try:
            target = safe_join(self.original_dir, rel_path)
        except Exception:
            return False
        return target.is_file()

    def read_original(self, rel_path: str) -> str:
        target = safe_join(self.original_dir, rel_path)
        if not target.is_file():
            raise ConflictError("The original file is not available in the workspace.")
        return target.read_text(encoding="utf-8", errors="replace")

    def has_sanitized(self, rel_path: str) -> bool:
        try:
            target = safe_join(self.sanitized_dir, rel_path)
        except Exception:
            return False
        return target.is_file()

    def read_sanitized(self, rel_path: str) -> str:
        target = safe_join(self.sanitized_dir, rel_path)
        if not target.is_file():
            raise ConflictError("The sanitized file is not available in the workspace.")
        return target.read_text(encoding="utf-8", errors="replace")

    def list_sanitized(self) -> list[str]:
        if not self.sanitized_dir.exists():
            return []
        paths: list[str] = []
        for path in sorted(self.sanitized_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self.sanitized_dir).as_posix()
                paths.append(normalize_relative_path(rel))
        return paths

    def list_original(self) -> list[str]:
        if not self.original_dir.exists():
            return []
        paths: list[str] = []
        for path in sorted(self.original_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self.original_dir).as_posix()
                paths.append(normalize_relative_path(rel))
        return paths

    def write_metadata(self, metadata: dict[str, Any]) -> None:
        self.ensure_dirs()
        self.metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")
        restrict_permissions(self.metadata_path, is_dir=False)

    def read_metadata(self) -> dict[str, Any]:
        if not self.metadata_path.is_file():
            return {}
        return json.loads(self.metadata_path.read_text(encoding="utf-8"))

    def delete(self) -> bool:
        if not self.root.exists():
            return False
        shutil.rmtree(self.root, ignore_errors=False)
        return True
