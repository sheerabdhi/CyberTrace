
from pathlib import Path


# Known file signatures (magic bytes)
FILE_SIGNATURES = {
    "PDF": [b"%PDF-"],
    "PNG": [b"\x89PNG\r\n\x1a\n"],
    "JPEG": [b"\xff\xd8\xff"],
    "GIF": [b"GIF87a", b"GIF89a"],
    "ZIP": [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"],
    "RAR": [b"Rar!\x1a\x07"],
    "7Z": [b"7z\xbc\xaf\x27\x1c"],
    "EXE/DLL": [b"MZ"],
    "ELF": [b"\x7fELF"]
}


# Expected extensions for detected formats
EXPECTED_EXTENSIONS = {
    "PDF": [".pdf"],
    "PNG": [".png"],
    "JPEG": [".jpg", ".jpeg"],
    "GIF": [".gif"],
    "ZIP": [".zip", ".docx", ".xlsx", ".pptx"],
    "RAR": [".rar"],
    "7Z": [".7z"],
    "EXE/DLL": [".exe", ".dll"],
    "ELF": [".elf", ".so"]
}


def analyze_file_signature(file_path: str):

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("Evidence file not found")

    with open(path, "rb") as file:
        header = file.read(16)

    detected_format = "UNKNOWN"

    for file_format, signatures in FILE_SIGNATURES.items():

        for signature in signatures:

            if header.startswith(signature):
                detected_format = file_format
                break

        if detected_format != "UNKNOWN":
            break

    extension = path.suffix.lower()

    if detected_format == "UNKNOWN":
        matches_extension = None
        status = "UNKNOWN_FORMAT"

    else:
        allowed_extensions = EXPECTED_EXTENSIONS[detected_format]

        matches_extension = extension in allowed_extensions

        status = (
            "MATCH"
            if matches_extension
            else "EXTENSION_MISMATCH"
        )

    return {
        "filename": path.name,
        "file_extension": extension,
        "detected_format": detected_format,
        "matches_extension": matches_extension,
        "analysis_status": status,
        "file_signature_hex": header[:8].hex()
    }
