"""Gets the code files from a snippet, a zip file or a public GitHub repository.

Zip files are read in memory and never unpacked to disk, and the real size is
checked while reading. The submitted code is only parsed, never executed.
"""

import io
import logging
import re
import subprocess
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

import httpx

from app.analysis.files import is_supported
from app.analysis.history import WINDOW_DAYS, RepoHistory, read_history
from app.analysis.paths import is_ignored
from app.core.config import get_settings

logger = logging.getLogger(__name__)
MAX_FILE_BYTES = 1024 * 1024
# Only github.com/owner/name is allowed, so nobody can point us at an internal server.
GITHUB_URL = re.compile(
    r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(\.git)?/?"
)


class SourceError(Exception):
    """The submitted code cannot be used. The message is shown to the user."""


def parse_github_url(url: str) -> tuple[str, str] | None:
    match = GITHUB_URL.fullmatch(url.strip())
    if match is None or match[2] in (".", ".."):
        return None
    return match[1], match[2]


def decode(data: bytes) -> str:
    # PostgreSQL cannot store the zero byte in text.
    return data.decode("utf-8-sig", "replace").replace("\x00", "")


def read_zip(data: bytes, skip_first_folder: bool = False) -> dict[str, str]:
    settings = get_settings()
    files: dict[str, str] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                parts = [p for p in PurePosixPath(info.filename).parts if p not in ("/", "..", ".")]
                path = "/".join(parts[1:] if skip_first_folder else parts)
                if info.is_dir() or not is_supported(path) or is_ignored(path):
                    continue
                if len(files) == settings.max_files:
                    raise SourceError(f"More than {settings.max_files} code files.")
                with archive.open(info) as file:
                    # The size in the zip header can be a lie, so limit what we read.
                    content = file.read(MAX_FILE_BYTES + 1)
                total += len(content)
                if total > settings.max_source_bytes:
                    raise SourceError("The code is too large.")
                if len(content) <= MAX_FILE_BYTES and len(path) <= 400:
                    files[path] = decode(content)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError) as error:
        raise SourceError("The zip file is damaged, encrypted or not a zip file.") from error
    if not files:
        raise SourceError("No Python, JavaScript or TypeScript files were found.")
    return files


def download_github(owner: str, name: str) -> dict[str, str]:
    url = f"https://codeload.github.com/{owner}/{name}/zip/HEAD"
    data = bytearray()
    with httpx.stream("GET", url, timeout=30) as response:
        if response.status_code == 404:
            raise SourceError("Repository not found. It must be public.")
        response.raise_for_status()
        for chunk in response.iter_bytes():
            data += chunk
            if len(data) > get_settings().max_source_bytes * 2:
                raise SourceError("The repository is too large.")
    return read_zip(bytes(data), skip_first_folder=True)


def load_github_history(owner: str, name: str) -> RepoHistory | None:
    """Get the commits of the last year and what they changed."""
    since = (datetime.now(UTC) - timedelta(days=WINDOW_DAYS + 1)).date().isoformat()
    with tempfile.TemporaryDirectory() as folder:
        command = [
            "git", "clone", "--quiet", "--bare", "--single-branch",
            f"--shallow-since={since}", f"https://github.com/{owner}/{name}.git", folder,
        ]  # fmt: skip
        try:
            subprocess.run(command, check=True, capture_output=True, timeout=120)
            history = read_history(Path(folder), datetime.now(UTC))
        except (subprocess.SubprocessError, FileNotFoundError) as error:
            # Also happens when the project had no commit in the last year.
            logger.warning("No Git history for %s/%s: %s", owner, name, error)
            return None
    return history if history.n_commits else None
