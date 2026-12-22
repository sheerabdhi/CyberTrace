
import hashlib
import mimetypes

from pathlib import Path
from datetime import datetime, timezone


def analyze_file_metadata(file_path: str):

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("Evidence file not found")

    # Read file properties
    file_stats = path.stat()

    # Calculate SHA-256 hash
    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    file_hash = sha256.hexdigest()

    # Detect MIME type using filename
    mime_type, encoding = mimetypes.guess_type(path.name)

    # Convert timestamps to readable UTC format
    modified_time = datetime.fromtimestamp(
        file_stats.st_mtime,
        tz=timezone.utc
    ).isoformat()

    created_time = datetime.fromtimestamp(
        file_stats.st_ctime,
        tz=timezone.utc
    ).isoformat()

    return {
        "filename": path.name,
        "file_extension": path.suffix.lower(),
        "file_size_bytes": file_stats.st_size,
        "mime_type": mime_type or "application/octet-stream",
        "created_time": created_time,
        "modified_time": modified_time,
        "sha256_hash": file_hash
    }
