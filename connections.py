"""Saved connection profiles with enable/disable toggles, an active selection and API/SSH transports.

The profile file never contains a plaintext key or password. API keys and SSH passwords live in
memory for the session, or — only when "remember" is chosen — as Windows DPAPI blobs bound to the
current user. API passwords used for key generation are never stored.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import tempfile
import uuid
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional

from credential_store import CredentialStoreError, default_store
from panos_reader import PanOSReader, normalize_endpoint, xpath_literal
from ssh_reader import NO_KEY_NOTE, FallbackReader, SSHPolicyReader, ssh_hostname

CONNECTIONS_FILE = "connections.json"
AUTH_METHODS = ("api_key", "credentials")
DEVICE_TYPES = ("firewall", "panorama")
TRANSPORTS = ("api", "auto", "ssh")
TRANSPORT_LABELS = {"api": "XML API", "auto": "API → SSH fallback", "ssh": "SSH CLI"}
SSH_AUTH_METHODS = ("password", "key_file")
FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Connection:
    name: str
    host: str
    scope: str = "vsys1"
    rulebase: str = "local"
    device_type: str = "firewall"
    ca_file: str = ""
    timeout: float = 30.0
    enabled: bool = True
    auth_method: str = "api_key"
    username: str = ""
    remember_key: bool = False
    key_blob: str = ""
    transport: str = "api"
    ssh_username: str = ""
    ssh_port: int = 22
    ssh_auth: str = "password"
    ssh_key_file: str = ""
    ssh_host_fingerprint: str = ""
    ssh_remember_password: bool = False
    ssh_password_blob: str = ""
    notes: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)
    last_test_at: str = ""
    last_test_ok: Optional[bool] = None
    last_test_message: str = ""
    device_info: Dict[str, Any] = field(default_factory=dict)
    discovered_scopes: List[str] = field(default_factory=list)

    def validate(self) -> "Connection":
        self.name = self.name.strip()
        if not self.name or len(self.name) > 64 or any(ord(c) < 32 for c in self.name):
            raise ValueError("Connection name is required (1-64 printable characters)")
        normalize_endpoint(self.host)
        self.host = self.host.strip()
        self.scope = self.scope.strip()
        xpath_literal(self.scope)
        if self.device_type not in DEVICE_TYPES:
            raise ValueError("Device type must be firewall or panorama")
        allowed = {"local"} if self.device_type == "firewall" else {"pre", "post"}
        if self.rulebase not in allowed:
            raise ValueError("Firewalls use the local rulebase; Panorama uses pre or post")
        try:
            self.timeout = float(self.timeout)
        except (TypeError, ValueError):
            raise ValueError("Timeout must be a number of seconds") from None
        if not 1 <= self.timeout <= 300:
            raise ValueError("Timeout must be between 1 and 300 seconds")
        if self.auth_method not in AUTH_METHODS:
            raise ValueError("Authentication must be api_key or credentials")
        self.username = self.username.strip()
        if self.auth_method == "credentials" and not self.username and self.transport != "ssh":
            raise ValueError("Username is required for username/password authentication")
        if any(ord(c) < 32 for c in self.username):
            raise ValueError("Username cannot contain control characters")
        if self.ca_file and not os.path.isfile(self.ca_file):
            raise ValueError(f"Trusted CA file not found: {self.ca_file}")
        if self.transport not in TRANSPORTS:
            raise ValueError("Transport must be api, auto (API with SSH fallback) or ssh")
        try:
            self.ssh_port = int(self.ssh_port)
        except (TypeError, ValueError):
            raise ValueError("SSH port must be a number") from None
        if not 1 <= self.ssh_port <= 65535:
            raise ValueError("SSH port must be between 1 and 65535")
        if self.ssh_auth not in SSH_AUTH_METHODS:
            raise ValueError("SSH authentication must be password or key_file")
        self.ssh_username = self.ssh_username.strip()
        if any(ord(c) < 32 for c in self.ssh_username):
            raise ValueError("SSH username cannot contain control characters")
        if self.transport == "ssh" and not self.ssh_username:
            raise ValueError("SSH username is required for the SSH transport")
        if self.transport != "api":
            ssh_hostname(self.host)
        if self.ssh_auth == "key_file" and self.ssh_username and self.transport != "api" and not self.ssh_key_file:
            raise ValueError("Choose an SSH private key file or use password authentication")
        if self.ssh_key_file and not os.path.isfile(self.ssh_key_file):
            raise ValueError(f"SSH private key file not found: {self.ssh_key_file}")
        self.ssh_host_fingerprint = self.ssh_host_fingerprint.strip()
        if self.ssh_host_fingerprint and not FINGERPRINT.match(self.ssh_host_fingerprint):
            raise ValueError("SSH host fingerprint must look like SHA256: followed by 43 base64 characters")
        return self

    @property
    def label(self) -> str:
        return f"{self.name} — {self.host} · {self.scope}/{self.rulebase}"

    def public_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data.pop("key_blob")
        data.pop("ssh_password_blob")
        data["key_saved"] = bool(self.key_blob)
        data["ssh_password_saved"] = bool(self.ssh_password_blob)
        return data


class ConnectionManager:
    def __init__(self, path, store=None, environ=None):
        self.path = Path(path)
        self.store = store if store is not None else default_store()
        self.environ = os.environ if environ is None else environ
        self.connections: List[Connection] = []
        self.active_id: str = ""
        self._session_keys: Dict[str, str] = {}
        self._session_ssh: Dict[str, str] = {}
        self.warnings: List[str] = []

    # ----- persistence -----
    def load(self) -> List[str]:
        self.warnings = []
        if not self.path.is_file():
            return self.warnings
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            known = {f.name for f in fields(Connection)}
            loaded = []
            for item in data.get("connections", []):
                connection = Connection(**{k: v for k, v in item.items() if k in known})
                try:
                    loaded.append(connection.validate())
                except ValueError as exc:
                    connection.enabled = False
                    loaded.append(connection)
                    self.warnings.append(f"Connection '{connection.name}' needs attention: {exc}")
            self.connections = loaded
            self.active_id = data.get("active_id", "") if any(c.id == data.get("active_id") for c in loaded) else ""
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            backup = self.path.with_name(self.path.name + ".corrupt-" + dt.datetime.now().strftime("%Y%m%d%H%M%S"))
            try:
                os.replace(self.path, backup)
            except OSError:
                pass
            self.connections, self.active_id = [], ""
            self.warnings.append(f"Connection file was unreadable ({exc}); moved to {backup.name}")
        self._ensure_active()
        return self.warnings

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": 2, "active_id": self.active_id,
                   "connections": [asdict(c) for c in self.connections]}
        fd, temporary = tempfile.mkstemp(prefix=".connections-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)

    # ----- queries -----
    def get(self, connection_id: str) -> Connection:
        for connection in self.connections:
            if connection.id == connection_id:
                return connection
        raise KeyError(f"Unknown connection: {connection_id}")

    def find(self, name_or_id: str) -> Connection:
        wanted = name_or_id.strip().casefold()
        for connection in self.connections:
            if connection.id == name_or_id or connection.name.casefold() == wanted:
                return connection
        raise KeyError(f"No saved connection named '{name_or_id}'")

    def enabled_connections(self) -> List[Connection]:
        return [c for c in self.connections if c.enabled]

    @property
    def active(self) -> Optional[Connection]:
        try:
            return self.get(self.active_id) if self.active_id else None
        except KeyError:
            return None

    # ----- mutations -----
    def _check_unique(self, connection: Connection):
        for other in self.connections:
            if other.id != connection.id and other.name.casefold() == connection.name.casefold():
                raise ValueError(f"A connection named '{connection.name}' already exists")

    def add(self, connection: Connection) -> Connection:
        connection.validate()
        self._check_unique(connection)
        self.connections.append(connection)
        self._ensure_active()
        return connection

    def update(self, connection: Connection) -> Connection:
        connection.validate()
        self._check_unique(connection)
        for index, existing in enumerate(self.connections):
            if existing.id == connection.id:
                if connection.ssh_host_fingerprint and connection.ssh_host_fingerprint == existing.ssh_host_fingerprint:
                    try:
                        moved = (ssh_hostname(existing.host), int(existing.ssh_port)) != (ssh_hostname(connection.host), connection.ssh_port)
                    except (ValueError, TypeError):
                        moved = True
                    if moved:
                        # A pinned host key belongs to one SSH endpoint; a new host or port must be trusted again.
                        connection.ssh_host_fingerprint = ""
                connection.updated_at = _now()
                self.connections[index] = connection
                self._ensure_active()
                return connection
        raise KeyError(f"Unknown connection: {connection.id}")

    def remove(self, connection_id: str) -> None:
        self.get(connection_id)
        self.connections = [c for c in self.connections if c.id != connection_id]
        self._session_keys.pop(connection_id, None)
        self._session_ssh.pop(connection_id, None)
        if self.active_id == connection_id:
            self.active_id = ""
        self._ensure_active()

    def set_enabled(self, connection_id: str, enabled: bool) -> None:
        connection = self.get(connection_id)
        connection.enabled = bool(enabled)
        connection.updated_at = _now()
        self._ensure_active()

    def set_active(self, connection_id: str) -> None:
        connection = self.get(connection_id)
        if not connection.enabled:
            raise ValueError("Enable the connection before making it active")
        self.active_id = connection_id

    def _ensure_active(self) -> None:
        current = self.active
        if current is None or not current.enabled:
            enabled = self.enabled_connections()
            self.active_id = enabled[0].id if enabled else ""

    # ----- secrets -----
    def _store_secret(self, connection: Connection, session: Dict[str, str], secret: str, remember: bool,
                      blob_field: str, remember_field: str, label: str) -> str:
        session[connection.id] = secret
        setattr(connection, remember_field, bool(remember))
        if not remember:
            setattr(connection, blob_field, "")
            return f"{label} held in memory for this session"
        try:
            setattr(connection, blob_field, self.store.protect(secret))
            return f"{label} saved with {self.store.description}"
        except CredentialStoreError as exc:
            setattr(connection, blob_field, "")
            setattr(connection, remember_field, False)
            return str(exc)

    def _read_secret(self, connection: Connection, session: Dict[str, str], blob: str, variable: str) -> str:
        if connection.id in session:
            return session[connection.id]
        if blob:
            try:
                secret = self.store.unprotect(blob)
                session[connection.id] = secret
                return secret
            except CredentialStoreError as exc:
                message = f"{connection.name}: {exc}"
                if message not in self.warnings:
                    self.warnings.append(message)
        return self.environ.get(variable, "")

    def _source(self, connection: Connection, session: Dict[str, str], blob: str, variable: str) -> str:
        if connection.id in session:
            return "saved" if blob else "session"
        if blob:
            return "saved"
        return "environment" if self.environ.get(variable) else "missing"

    def set_key(self, connection_id: str, key: str, remember: Optional[bool] = None) -> str:
        """Store an API key for the session and optionally as a DPAPI blob. Returns a status message."""
        connection = self.get(connection_id)
        key = key.strip()
        if not key or any(ord(c) < 32 for c in key):
            raise ValueError("API key is required and cannot contain control characters")
        remember = connection.remember_key if remember is None else remember
        return self._store_secret(connection, self._session_keys, key, remember, "key_blob", "remember_key", "Key")

    def forget_key(self, connection_id: str) -> None:
        connection = self.get(connection_id)
        self._session_keys.pop(connection_id, None)
        connection.key_blob = ""
        connection.remember_key = False

    def get_key(self, connection_id: str) -> str:
        connection = self.get(connection_id)
        return self._read_secret(connection, self._session_keys, connection.key_blob, "PANOS_API_KEY")

    def credential_source(self, connection_id: str) -> str:
        connection = self.get(connection_id)
        return self._source(connection, self._session_keys, connection.key_blob, "PANOS_API_KEY")

    def set_ssh_password(self, connection_id: str, password: str, remember: Optional[bool] = None) -> str:
        connection = self.get(connection_id)
        if not password or any(ord(c) < 32 and c != "\t" for c in password):
            raise ValueError("SSH password is required and cannot contain control characters")
        remember = connection.ssh_remember_password if remember is None else remember
        return self._store_secret(connection, self._session_ssh, password, remember, "ssh_password_blob",
                                  "ssh_remember_password", "SSH password")

    def forget_ssh_password(self, connection_id: str) -> None:
        connection = self.get(connection_id)
        self._session_ssh.pop(connection_id, None)
        connection.ssh_password_blob = ""
        connection.ssh_remember_password = False

    def forget_credentials(self, connection_id: str) -> None:
        """Remove the API key and SSH password (session and saved) for a connection."""
        self.forget_key(connection_id)
        self.forget_ssh_password(connection_id)

    def get_ssh_password(self, connection_id: str) -> str:
        connection = self.get(connection_id)
        return self._read_secret(connection, self._session_ssh, connection.ssh_password_blob, "PANOS_SSH_PASSWORD")

    def ssh_credential_source(self, connection_id: str) -> str:
        connection = self.get(connection_id)
        if connection.ssh_auth == "key_file" and connection.ssh_key_file:
            return "key_file"
        return self._source(connection, self._session_ssh, connection.ssh_password_blob, "PANOS_SSH_PASSWORD")

    def pin_host_key(self, connection_id: str, fingerprint: str) -> None:
        connection = self.get(connection_id)
        fingerprint = fingerprint.strip()
        if not FINGERPRINT.match(fingerprint):
            raise ValueError("SSH host fingerprint must look like SHA256: followed by 43 base64 characters")
        connection.ssh_host_fingerprint = fingerprint
        connection.updated_at = _now()

    def ssh_missing(self, connection_id: str) -> List[str]:
        """What prevents an SSH connection attempt (the host key is enforced at connect time)."""
        connection = self.get(connection_id)
        missing = []
        if not connection.ssh_username:
            missing.append("no SSH username")
        if connection.ssh_auth == "key_file":
            if not connection.ssh_key_file:
                missing.append("no SSH private key file")
        elif not self.get_ssh_password(connection_id):
            missing.append("no SSH password")
        return missing

    # ----- runtime -----
    def reader_for(self, connection_id: str, cancel=None) -> PanOSReader:
        connection = self.get(connection_id)
        key = self.get_key(connection_id)
        if not key:
            hint = "generate one with the username and password" if connection.auth_method == "credentials" else "enter the API key"
            raise ValueError(f"No API key available for '{connection.name}'; {hint}.")
        return PanOSReader(connection.host, key, connection.scope, connection.rulebase,
                           connection.ca_file or None, connection.timeout, cancel)

    def ssh_reader_for(self, connection_id: str, cancel=None) -> SSHPolicyReader:
        connection = self.get(connection_id)
        missing = self.ssh_missing(connection_id)
        if missing:
            raise ValueError(f"SSH is not ready for '{connection.name}': {', '.join(missing)}.")
        key_file = connection.ssh_key_file if connection.ssh_auth == "key_file" else ""
        return SSHPolicyReader(connection.host, connection.ssh_username, self.get_ssh_password(connection_id), key_file,
                               connection.ssh_port, connection.ssh_host_fingerprint, connection.scope,
                               connection.rulebase, connection.timeout, cancel)

    def open_reader(self, connection_id: str, cancel=None, transport: Optional[str] = None):
        """Reader for the connection's transport: API, SSH, or API with automatic SSH fallback."""
        connection = self.get(connection_id)
        transport = transport or connection.transport
        if transport == "api":
            return self.reader_for(connection_id, cancel)
        if transport == "ssh":
            return self.ssh_reader_for(connection_id, cancel)
        ssh_ready = not self.ssh_missing(connection_id)
        factory = (lambda: self.ssh_reader_for(connection_id, cancel)) if ssh_ready else None
        if self.get_key(connection_id):
            return FallbackReader(self.reader_for(connection_id, cancel), factory)
        if factory is not None:
            reader = factory()
            reader.warnings.append(NO_KEY_NOTE)
            return reader
        raise ValueError(f"No API key available for '{connection.name}' and the SSH fallback is not ready "
                         f"({', '.join(self.ssh_missing(connection_id))}).")

    def record_test(self, connection_id: str, ok: bool, message: str, device: Optional[Dict[str, Any]] = None) -> None:
        connection = self.get(connection_id)
        connection.last_test_at = _now()
        connection.last_test_ok = bool(ok)
        connection.last_test_message = message
        if device:
            connection.device_info = dict(device)

    def import_legacy(self, conf: Dict[str, Any]) -> Optional[Connection]:
        """Seed a profile from the pre-4.0 single-endpoint configuration."""
        host = str(conf.get("api_url", "")).strip()
        if self.connections or not host or host == "fw-mgmt.example.com":
            return None
        rulebase = conf.get("rulebase", "local")
        connection = Connection(name="Default", host=host, scope=str(conf.get("vsys", "vsys1")) or "vsys1",
                                rulebase=rulebase if rulebase in {"local", "pre", "post"} else "local",
                                device_type="panorama" if rulebase in {"pre", "post"} else "firewall",
                                ca_file=str(conf.get("ca_file", "")), timeout=float(conf.get("timeout", 30) or 30))
        try:
            return self.add(connection)
        except ValueError:
            return None
