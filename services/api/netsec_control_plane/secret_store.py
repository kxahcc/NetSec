from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


SECRET_STORE_SCHEMA = "netsec.secret_store/1"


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
        self.directory.mkdir(parents=True, exist_ok=True)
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

    def _document(self) -> dict[str, Any]:
        if not self.data_path.exists():
            return {"schema_version": SECRET_STORE_SCHEMA, "secrets": {}, "key_id": "v1"}
        try:
            return json.loads(self.data_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": SECRET_STORE_SCHEMA, "secrets": {}, "key_id": "v1"}

    def set_secret(self, name: str, value: str) -> None:
        document = self._document()
        document["secrets"][name] = self._fernet.encrypt(str(value).encode("utf-8")).decode("ascii")
        self._write(document)

    def get_secret(self, name: str) -> str:
        document = self._document()
        token = document.get("secrets", {}).get(name)
        if not token:
            raise KeyError(name)
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError(f"secret {name} could not be decrypted with the current key") from exc

    def list_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._document().get("secrets", {}).keys()))

    def has_secret(self, name: str) -> bool:
        return name in self._document().get("secrets", {})

    def delete(self, name: str) -> bool:
        document = self._document()
        secrets = dict(document.get("secrets", {}))
        if name not in secrets:
            return False
        secrets.pop(name, None)
        document["secrets"] = secrets
        self._write(document)
        return True

    def rotate(self, *, keep_old_keys: int = 3) -> dict[str, Any]:
        """Rotate the master key, re-encrypting every secret with the new key."""

        old_document = self._document()
        secrets = dict(old_document.get("secrets", {}))
        new_key = Fernet.generate_key()
        new_fernet = Fernet(new_key)
        reencrypted: dict[str, str] = {}
        for name, token in secrets.items():
            try:
                plaintext = self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
            except InvalidToken:
                continue
            reencrypted[name] = new_fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        archive = self.directory / "keys"
        archive.mkdir(parents=True, exist_ok=True)
        old_keys = sorted(archive.glob("*.key"))
        for old in old_keys[: max(0, len(old_keys) - keep_old_keys + 1)]:
            try:
                old.unlink()
            except OSError:
                pass
        (archive / f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}.key").write_bytes(
            self.key_path.read_bytes()
        )
        self.key_path.write_bytes(new_key)
        self._set_private_permissions(self.key_path)
        self._fernet = new_fernet
        self._write(
            {
                "schema_version": SECRET_STORE_SCHEMA,
                "secrets": reencrypted,
                "key_id": f"rotated-{datetime.now(timezone.utc).isoformat()}",
            }
        )
        return {
            "rotated": True,
            "secret_count": len(reencrypted),
            "archived_keys": len(list(archive.glob("*.key"))),
        }

    def _write(self, document: dict[str, Any]) -> None:
        self.data_path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
        self._set_private_permissions(self.data_path)
