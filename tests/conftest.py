"""
Pytest configuration.

Patches OUTPUT_DIR to a temp directory before downloader is imported so that
the module-level mkdir and FileHandler don't write into the project tree.
"""
import logging
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def isolated_output_dir(tmp_path, monkeypatch):
    """Redirect OUTPUT_DIR and its log file to a per-test temp directory."""
    import downloader

    monkeypatch.setattr(downloader, "OUTPUT_DIR", tmp_path)

    # Re-point the FileHandler to the temp directory so log writes don't fail.
    for handler in logging.getLogger("downloader").handlers:
        if isinstance(handler, logging.FileHandler):
            handler.stream.close()
            handler.baseFilename = str(tmp_path / "downloader.log")
            handler.stream = open(handler.baseFilename, "a", encoding="utf-8")
