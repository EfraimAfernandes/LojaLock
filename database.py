"""
Camada de persistência SQLite local do LojaLock.

Armazena:
- Configurações globais (hash da senha mestra, pergunta/resposta de segurança,
  hash do código de recuperação, estado de proteção e preferências).
- Lista de aplicativos monitorados/bloqueados (com suporte a app_root para
  bloquear o aplicativo e todos os seus subprocessos/arquivos executáveis em subpastas).
- Lista de pastas gerenciadas com status de bloqueio.
- Registro de auditoria local.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from security import hash_secret, normalize_security_answer, verify_secret


def get_app_data_dir() -> Path:
    """Retorna o diretório de dados persistentes (%APPDATA%\\LojaLock no Windows)."""
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home())
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    data_dir = Path(base) / "LojaLock"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


class Database:
    """Gerenciador thread-safe do banco de dados SQLite do LojaLock."""

    def __init__(self, db_path: Optional[str | Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else (get_app_data_dir() / "lojalock.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()
        self._migrate_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS locked_apps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    exe_path TEXT NOT NULL UNIQUE,
                    exe_name TEXT NOT NULL,
                    app_root TEXT NOT NULL DEFAULT '',
                    shortcut_path TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS locked_folders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    folder_path TEXT NOT NULL UNIQUE,
                    is_locked INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            defaults = {
                "protection_active": "1",
                "relock_folders_on_minimize": "1",
            }
            for key, val in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)",
                    (key, val),
                )

    def _migrate_schema(self) -> None:
        """Atualiza bancos antigos adicionando app_root e shortcut_path sem perder dados."""
        with self._lock, self._connect() as conn:
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(locked_apps)").fetchall()
            }
            if "app_root" not in cols:
                conn.execute("ALTER TABLE locked_apps ADD COLUMN app_root TEXT NOT NULL DEFAULT ''")
            if "shortcut_path" not in cols:
                conn.execute("ALTER TABLE locked_apps ADD COLUMN shortcut_path TEXT NOT NULL DEFAULT ''")

            # Preenche app_root automaticamente para registros antigos sem app_root
            legacy_rows = conn.execute(
                "SELECT id, exe_path FROM locked_apps WHERE app_root = ''"
            ).fetchall()
            if legacy_rows:
                try:
                    from shortcut_resolver import infer_app_root

                    for row in legacy_rows:
                        inferred = infer_app_root(row["exe_path"])
                        if inferred:
                            conn.execute(
                                "UPDATE locked_apps SET app_root = ? WHERE id = ?",
                                (inferred, row["id"]),
                            )
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Configurações gerais
    # ------------------------------------------------------------------
    def get_config(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM config WHERE key = ?", (key,)
            ).fetchone()
            return row["value"] if row else default

    def set_config(self, key: str, value: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO config (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def is_initialized(self) -> bool:
        return bool(self.get_config("master_password_hash"))

    def setup_master_credentials(
        self,
        password: str,
        security_question: str,
        security_answer: str,
        recovery_code: str,
    ) -> None:
        pwd_hash = hash_secret(password)
        ans_hash = hash_secret(normalize_security_answer(security_answer))
        code_hash = hash_secret(recovery_code.strip().upper())

        with self._lock, self._connect() as conn:
            items = [
                ("master_password_hash", pwd_hash),
                ("security_question", security_question.strip()),
                ("security_answer_hash", ans_hash),
                ("recovery_code_hash", code_hash),
            ]
            for key, val in items:
                conn.execute(
                    "INSERT INTO config (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, val),
                )
        self.log_event("SETUP", "Credenciais mestras configuradas.")

    def verify_master_password(self, password: str) -> bool:
        stored_hash = self.get_config("master_password_hash", "")
        return verify_secret(password, stored_hash or "")

    def update_master_password(self, new_password: str) -> None:
        self.set_config("master_password_hash", hash_secret(new_password))
        self.log_event("PASSWORD_CHANGE", "Senha mestra alterada.")

    def get_security_question(self) -> str:
        return self.get_config("security_question", "") or ""

    def verify_security_answer(self, answer: str) -> bool:
        stored_hash = self.get_config("security_answer_hash", "")
        return verify_secret(normalize_security_answer(answer), stored_hash or "")

    def verify_recovery_code(self, code: str) -> bool:
        stored_hash = self.get_config("recovery_code_hash", "")
        return verify_secret(code.strip().upper(), stored_hash or "")

    def update_recovery_code(self, new_code: str) -> None:
        self.set_config("recovery_code_hash", hash_secret(new_code.strip().upper()))
        self.log_event("RECOVERY_CODE_ROTATED", "Novo código de recuperação gerado.")

    def is_protection_active(self) -> bool:
        return self.get_config("protection_active", "1") == "1"

    def set_protection_active(self, active: bool) -> None:
        self.set_config("protection_active", "1" if active else "0")
        self.log_event("PROTECTION", "Proteção ativada." if active else "Proteção pausada.")

    def get_relock_on_minimize(self) -> bool:
        return self.get_config("relock_folders_on_minimize", "1") == "1"

    def set_relock_on_minimize(self, enabled: bool) -> None:
        self.set_config("relock_folders_on_minimize", "1" if enabled else "0")

    # ------------------------------------------------------------------
    # Aplicativos bloqueados
    # ------------------------------------------------------------------
    def list_apps(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, exe_path, exe_name, app_root, shortcut_path, enabled, created_at "
                "FROM locked_apps ORDER BY name COLLATE NOCASE ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_app(
        self,
        name: str,
        exe_path: str,
        app_root: str = "",
        shortcut_path: str = "",
    ) -> tuple[bool, str]:
        norm_path = os.path.normpath(exe_path)
        norm_root = os.path.normpath(app_root) if app_root else ""
        norm_lnk = os.path.normpath(shortcut_path) if shortcut_path else ""
        exe_name = os.path.basename(norm_path).lower()
        now = datetime.now().isoformat(timespec="seconds")
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO locked_apps (name, exe_path, exe_name, app_root, shortcut_path, enabled, created_at) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (name.strip() or exe_name, norm_path, exe_name, norm_root, norm_lnk, now),
                )
            scope_desc = f" (pasta inteira: {norm_root})" if norm_root else ""
            self.log_event("APP_ADD", f"Aplicativo adicionado: {norm_path}{scope_desc}")
            return True, "Aplicativo bloqueado com sucesso."
        except sqlite3.IntegrityError:
            return False, "Este aplicativo já está na lista de bloqueados."

    def set_app_enabled(self, app_id: int, enabled: bool) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE locked_apps SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, app_id),
            )

    def remove_app(self, app_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM locked_apps WHERE id = ?", (app_id,))
        self.log_event("APP_REMOVE", f"Aplicativo removido (ID={app_id}).")

    # ------------------------------------------------------------------
    # Pastas bloqueadas
    # ------------------------------------------------------------------
    def list_folders(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, folder_path, is_locked, created_at "
                "FROM locked_folders ORDER BY name COLLATE NOCASE ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_folder(self, folder_path: str, is_locked: bool = True) -> tuple[bool, str]:
        norm_path = os.path.normpath(folder_path)
        name = os.path.basename(norm_path) or norm_path
        now = datetime.now().isoformat(timespec="seconds")
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO locked_folders (name, folder_path, is_locked, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (name, norm_path, 1 if is_locked else 0, now),
                )
            self.log_event("FOLDER_ADD", f"Pasta adicionada: {norm_path}")
            return True, "Pasta bloqueada com sucesso."
        except sqlite3.IntegrityError:
            return False, "Esta pasta já está na lista de protegidas."

    def set_folder_locked(self, folder_id: int, is_locked: bool) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE locked_folders SET is_locked = ? WHERE id = ?",
                (1 if is_locked else 0, folder_id),
            )

    def remove_folder(self, folder_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM locked_folders WHERE id = ?", (folder_id,))
        self.log_event("FOLDER_REMOVE", f"Pasta removida (ID={folder_id}).")

    # ------------------------------------------------------------------
    # Auditoria
    # ------------------------------------------------------------------
    def log_event(self, event_type: str, details: str) -> None:
        now = datetime.now().isoformat(timespec="seconds")
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO audit_log (event_type, details, created_at) VALUES (?, ?, ?)",
                    (event_type, details, now),
                )
        except sqlite3.Error:
            pass
