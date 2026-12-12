import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from secrets import token_hex
from sys import stderr
from uuid import uuid4


LEGACY_KEY_ID = "legacy"
ACTIVE_KEY_FILE = "active-key"
VERSIONED_KEY_ID = re.compile(r"key-[0-9a-f]{32}")
KEY_HEX = re.compile(r"[0-9a-fA-F]{64}")


class EvidenceKeyUnavailable(ValueError):
    pass


@dataclass(frozen=True)
class WrappingKey:
    id: str
    material: bytes = field(repr=False)


def read_key(material: str) -> bytes:
    if not KEY_HEX.fullmatch(material):
        raise EvidenceKeyUnavailable("The evidence wrapping key must contain 64 hexadecimal characters.")
    return bytes.fromhex(material)


def legacy_key() -> bytes:
    return read_key(os.environ.get("FORENSICS_EVIDENCE_KEY", "").strip())


def key_directory() -> Path | None:
    configured = os.environ.get("FORENSICS_EVIDENCE_KEYS_DIR")
    return Path(configured) if configured else None


def read_key_file(path: Path) -> str:
    try:
        with path.open(encoding="ascii") as stream:
            return stream.read(129).strip()
    except (OSError, UnicodeError):
        raise EvidenceKeyUnavailable("The configured evidence key file is unavailable.") from None


def wrapping_key(key_id: str) -> bytes:
    if key_id == LEGACY_KEY_ID:
        return legacy_key()
    directory = key_directory()
    if directory is None or not VERSIONED_KEY_ID.fullmatch(key_id):
        raise EvidenceKeyUnavailable("The stored evidence key version is unavailable.")
    return read_key(read_key_file(directory / f"{key_id}.key"))


def active_wrapping_key() -> WrappingKey:
    directory = key_directory()
    key_id = read_key_file(directory / ACTIVE_KEY_FILE) if directory is not None else LEGACY_KEY_ID
    return WrappingKey(key_id, wrapping_key(key_id))


def write_key_file(path: Path, content: str) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as stream:
        stream.write(content + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def rotate_wrapping_key(directory: Path) -> str:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_id = "key-" + uuid4().hex
    write_key_file(directory / f"{key_id}.key", token_hex(32))
    # Publish the ID after writing the key. Concurrent rotations keep both key files.
    staged = directory / f".active-{key_id}"
    write_key_file(staged, key_id)
    try:
        staged.replace(directory / ACTIVE_KEY_FILE)
    finally:
        staged.unlink(missing_ok=True)
    return key_id


def initialize_wrapping_key(directory: Path) -> str:
    try:
        (directory / ACTIVE_KEY_FILE).lstat()
    except FileNotFoundError:
        if any(directory.glob("key-*.key")):
            raise EvidenceKeyUnavailable("The active key marker is missing from an existing key directory.")
        return rotate_wrapping_key(directory)
    return active_wrapping_key().id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage local evidence wrapping keys.")
    parser.add_argument("action", choices=("status", "initialize", "rotate"))
    args = parser.parse_args(argv)
    try:
        if args.action == "status":
            key_id = active_wrapping_key().id
        else:
            directory = key_directory()
            if directory is None:
                raise EvidenceKeyUnavailable("Configure FORENSICS_EVIDENCE_KEYS_DIR to manage keys.")
            if args.action == "initialize":
                key_id = initialize_wrapping_key(directory)
            else:
                key_id = rotate_wrapping_key(directory)
        print(f"Active evidence wrapping key ID: {key_id}")
    except EvidenceKeyUnavailable as error:
        print(error, file=stderr)
        return 1
    except OSError:
        print("Could not manage the evidence key. Check access to the key directory.", file=stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
