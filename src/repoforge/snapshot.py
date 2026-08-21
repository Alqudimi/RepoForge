from __future__ import annotations

from pathlib import Path


class SnapshotError(ValueError):
    """Raised when a repository root cannot be inspected safely."""


class RepositorySnapshot:
    def __init__(self, root: Path, max_file_bytes: int = 1_000_000) -> None:
        resolved = root.expanduser().resolve()
        if not resolved.is_dir():
            raise SnapshotError(f"Repository root is not a directory: {root}")
        self.root = resolved
        self.max_file_bytes = max_file_bytes

    def relative(self, path: Path) -> str:
        return path.resolve().relative_to(self.root).as_posix()

    def files(self) -> list[Path]:
        result: list[Path] = []
        for path in self.root.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                path.resolve().relative_to(self.root)
            except ValueError:
                continue
            if any(part in {".git", ".venv", "node_modules", "__pycache__"} for part in path.parts):
                continue
            result.append(path)
        return sorted(result)

    def read_text(self, path: Path) -> str:
        if path.is_symlink():
            raise SnapshotError("Symlink reads are not permitted")
        path.resolve().relative_to(self.root)
        if path.stat().st_size > self.max_file_bytes:
            return ""
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
