from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class BasePlugin(ABC):
    """Standard blueprint that every INFERIS format plugin must follow."""

    # Every plugin must declare its name and the formats it handles (e.g., ("PNG", "BMP"))
    name: str = ""
    supported_formats: tuple[str, ...] = ()
    supports_embedding: bool = False

    @abstractmethod
    def analyze(self, file_path: Path) -> dict[str, Any]:
        """Inspect a file and return forensic findings as a dictionary."""
        raise NotImplementedError

    def embed(
        self,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        password: str | None = None,
        encrypt: bool = False,
    ) -> dict[str, Any]:
        """Hide a payload inside a carrier file. Override if supports_embedding is True."""
        raise NotImplementedError(f"Plugin '{self.name}' does not support embedding.")

    def extract(
        self,
        carrier_path: Path,
        output_dir: Path,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Recover a hidden payload from a carrier file. Override if supports_embedding is True."""
        raise NotImplementedError(f"Plugin '{self.name}' does not support extraction.")