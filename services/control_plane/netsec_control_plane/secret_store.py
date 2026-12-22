from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.fernet import Fernet, InvalidToken


SECRET_STORE_SCHEMA = "netsec.secret_store/1"
_SAFE_OWNER_NAME = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")


def normalize_owner(owner: str | None) -> str:
    """Return the scope key for a credential owner.

    The empty string is the global/default scope, so authentication being off
    (everyone is the default admin) and a real per-user scope use exactly the
    same code path: only the key differs.  This keeps model credentials,
    MCP credentials and tool credentials on one owner rule instead of three.
    """

    return str(owner or "").strip()


class SecretStore:
    """Encrypted-at-rest secret store with key rotation and audit events.

    Secrets live in ``runtime/secrets/encrypted.json``; the encryption key is
    written to ``runtime/secrets/.master.key`` with owner-only permissions.
    The store never returns plaintext through list endpoints and supports
    per-name re-encryption during key rotation.
    """

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.data_path = self.directory / "encrypted.json"
        self.key_path = self.directory / ".master.key"
        self.owner_directory = self.directory / "owners"
        self.directory.mkdir(parents=True, exist_ok=True)
        self._set_private_directory(self.directory)
        self._fernet = self._load_or_create_key()
        self._set_private_permissions(self.data_path)

    def _load_or_create_key(self) -> Fernet:
        if self.key_path.exists():
            key = self.key_path.read_bytes()
        else:
            key = Fernet.generate_key()
            self.key_path.write_bytes(key)
            self._set_private_permissions(self.key_path)
        return Fernet(key)

    @staticmethod
    def _set_private_permissions(path: Path) -> None:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _set_private_directory(path: Path) -> None:
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass

    @classmethod
    def _write_private_bytes_atomic(cls, path: Path, content: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(
            prefix=f".{path.name}-",
            dir=path.parent,
        )
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            cls._set_private_permissions(Path(temporary))
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        cls._set_private_permissions(path)

    def owner_path(self, owner: str | None = None) -> Path:
        """Path of one scope's document; the default scope keeps its old path."""

        scope = normalize_owner(owner)
        if not scope:
            return self.data_path
        if len(scope) <= 120 and _SAFE_OWNER_NAME.fullmatch(scope):
            return self.owner_directory / f"encrypted.{scope}.json"
        digest = hashlib.sha256(scope.encode("utf-8")).hexdigest()
        return self.owner_directory / f"encrypted.~{digest}.json"

    def _document(self, owner: str | None = None) -> dict[str, Any]:
        path = self.owner_path(owner)
        if not path.exists():
            return {"schema_version": SECRET_STORE_SCHEMA, "secrets": {}, "key_id": "v1"}
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("secret store document is unreadable") from exc
        if not isinstance(document, dict):
            raise ValueError("secret store document is invalid")
        scope = normalize_owner(owner)
        stored_owner = str(document.get("owner") or "").strip()
        if scope and stored_owner and stored_owner != scope:
            raise ValueError("secret store owner does not match the requested scope")
        return document

    def set_secret(self, name: str, value: str, *, owner: str | None = None) -> None:
        document = self._document(owner)
        document["secrets"][name] = self._fernet.encrypt(str(value).encode("utf-8")).decode("ascii")
        self._write(document, owner)

    def get_secret(self, name: str, *, owner: str | None = None) -> str:
        document = self._document(owner)
        token = document.get("secrets", {}).get(name)
        if not token:
            raise KeyError(name)
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError(f"secret {name} could not be decrypted with the current key") from exc

    def list_names(self, *, owner: str | None = None) -> tuple[str, ...]:
        return tuple(sorted(self._document(owner).get("secrets", {}).keys()))

    def has_secret(self, name: str, *, owner: str | None = None) -> bool:
        return name in self._document(owner).get("secrets", {})

    def list_owners(self) -> tuple[str, ...]:
        """Every non-default scope that holds credentials."""

        if not self.owner_directory.exists():
            return ()
        owners = []
        for path in sorted(self.owner_directory.glob("encrypted.*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            stored_owner = str(document.get("owner") or "").strip() if isinstance(document, dict) else ""
            if stored_owner:
                owner = stored_owner
            elif not path.name.startswith("encrypted.~"):
                owner = path.name[len("encrypted.") : -len(".json")]
            else:
                continue
            if owner and self.owner_path(owner) == path:
                owners.append(owner)
        return tuple(sorted(set(owners)))

    def delete(self, name: str, *, owner: str | None = None) -> bool:
        document = self._document(owner)
        secrets = dict(document.get("secrets", {}))
        if name not in secrets:
            return False
        secrets.pop(name, None)
        document["secrets"] = secrets
        self._write(document, owner)
        return True

    def rotate(self, *, keep_old_keys: int = 3) -> dict[str, Any]:
        """Rotate the master key, re-encrypting every secret in every scope."""

        documents: list[tuple[str, dict[str, Any]]] = [("", self._document())]
        documents.extend((owner, self._document(owner)) for owner in self.list_owners())
        old_fernet = self._fernet
        new_key = Fernet.generate_key()
        new_fernet = Fernet(new_key)

        def _reencrypt(source: dict[str, str]) -> dict[str, str]:
            reencrypted: dict[str, str] = {}
            for name, token in source.items():
                try:
                    plaintext = old_fernet.decrypt(token.encode("ascii")).decode("utf-8")
                except InvalidToken:
                    continue
                reencrypted[name] = new_fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
            return reencrypted

        # Re-encrypt every scope with the OLD key before the store switches to
        # the new one; doing it after the switch silently drops every secret the
        # new key cannot read.
        rewritten = [
            (owner, _reencrypt(dict(document.get("secrets", {})))) for owner, document in documents
        ]
        archive = self.directory / "keys"
        archive.mkdir(parents=True, exist_ok=True)
        old_keys = sorted(archive.glob("*.key"))
        for old in old_keys[: max(0, len(old_keys) - keep_old_keys + 1)]:
            try:
                old.unlink()
            except OSError:
                pass
        archive_path = archive / (
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-"
            f"{uuid4().hex[:12]}.key"
        )
        self._write_private_bytes_atomic(archive_path, self.key_path.read_bytes())
        self._write_private_bytes_atomic(self.key_path, new_key)
        self._fernet = new_fernet
        for owner, secrets in rewritten:
            self._write(
                {
                    "schema_version": SECRET_STORE_SCHEMA,
                    "secrets": secrets,
                    "key_id": f"rotated-{datetime.now(timezone.utc).isoformat()}",
                },
                owner,
            )
        return {
            "rotated": True,
            "secret_count": sum(len(secrets) for _owner, secrets in rewritten),
            "scopes": len(rewritten),
            "archived_keys": len(list(archive.glob("*.key"))),
        }

    def _write(self, document: dict[str, Any], owner: str | None = None) -> None:
        path = self.owner_path(owner)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent == self.owner_directory:
            self._set_private_directory(path.parent)
        output = dict(document)
        scope = normalize_owner(owner)
        if scope:
            output["owner"] = scope
        else:
            output.pop("owner", None)
        rendered = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
        handle, temporary = tempfile.mkstemp(
            prefix=f".{path.name}-",
            dir=path.parent,
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            self._set_private_permissions(Path(temporary))
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        self._set_private_permissions(path)
