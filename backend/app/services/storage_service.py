import uuid
from pathlib import Path

from app.core.config import get_settings


class StorageService:
    """Private file storage abstraction using application-generated UUID paths."""

    def __init__(self, base_path: str | Path | None = None) -> None:
        settings = get_settings()
        self.base_dir = Path(base_path or settings.STORAGE_BASE_PATH).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _safe_resolve(self, relative_path: str) -> Path:
        target = (self.base_dir / relative_path).resolve()
        if not target.is_relative_to(self.base_dir):
            raise ValueError("Invalid storage path outside base directory.")
        return target

    def save_bytes(self, *, category: str, owner_scope: str, extension: str, content: bytes) -> str:
        """Persist bytes to a UUID-named file and return its relative storage path."""
        clean_ext = extension if extension.startswith(".") else f".{extension}"
        rel_path = f"{category}/{owner_scope}/{uuid.uuid4()}{clean_ext}"
        target = self._safe_resolve(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return rel_path

    def read_bytes(self, relative_path: str) -> bytes:
        """Read stored file bytes from a validated relative path."""
        target = self._safe_resolve(relative_path)
        if not target.is_file():
            raise FileNotFoundError(f"Stored artifact not found: {relative_path}")
        return target.read_bytes()

    def delete_file(self, relative_path: str) -> None:
        """Delete a stored file if it exists."""
        target = self._safe_resolve(relative_path)
        if target.is_file():
            target.unlink()
