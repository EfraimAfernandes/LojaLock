"""
Monitor ultraleve de aplicativos e subprocessos (.exe / pasta raiz do app).

Otimizações de responsividade:
- Regras e flag protection_active são mantidas EM MEMÓRIA (zero leitura SQLite no loop).
- Cache de processos pid -> (create_time, exe_path): a varredura usa apenas
  ['pid', 'name'] (~16 ms em vez de ~226 ms), consultando o caminho do executável
  somente para processos novos.
- Quando uma regra possui app_root (ex.: ...\\Codex ou ...\\R-4.6.1), bloqueia
  automaticamente o executável principal E TODOS os subprocessos .exe dentro de
  qualquer subpasta daquela app_root (via prefixo O(1)).
- Desbloqueio temporário (15 min ou até fechar) libera a mesma app_root inteira,
  evitando falsos pop-ups com helpers/renderers/updaters do próprio app liberado.
- Sem match genérico por nome (evita matar Update.exe de outros programas).
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import psutil

from database import Database
from security import is_windows

PROTECTED_SYSTEM_EXES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "lojalock.exe",
}


@dataclass
class TempUnlockEntry:
    scope_key: str
    mode: str  # "timed" ou "until_close"
    expires_at: Optional[float] = None
    seen_running: bool = False
    created_at: float = 0.0


def normalize_exe_key(exe_path: str) -> str:
    return os.path.normpath(exe_path).lower()


def normalize_root_prefix(app_root: str) -> str:
    if not app_root:
        return ""
    norm = os.path.normpath(app_root).lower().rstrip("\\/")
    return norm + os.sep


def app_scope_key(app: dict) -> str:
    """Chave lógica única de bloqueio/liberação (app_root se houver, senão exe_path)."""
    root = (app.get("app_root") or "").strip()
    if root:
        return "root:" + normalize_root_prefix(root)
    return "exe:" + normalize_exe_key(app["exe_path"])


def is_protected_system_app(exe_path: str) -> bool:
    base = os.path.basename(exe_path).lower()
    if base in PROTECTED_SYSTEM_EXES:
        return True
    try:
        if os.path.abspath(exe_path).lower() == os.path.abspath(sys.executable).lower():
            return True
    except Exception:
        pass
    return False


def launch_application(exe_path: str, shortcut_path: str = "") -> tuple[bool, str]:
    """Abre o aplicativo (prefere o atalho original se existir para preservar argumentos)."""
    target = shortcut_path if shortcut_path and os.path.isfile(shortcut_path) else exe_path
    if not os.path.exists(target):
        return False, "Aplicativo não encontrado no computador."
    try:
        work_dir = os.path.dirname(exe_path) or None
        if is_windows():
            os.startfile(target)  # type: ignore[attr-defined]
        else:
            subprocess.Popen([target], cwd=work_dir)
        return True, "Aplicativo iniciado."
    except Exception as exc:
        return False, f"Não foi possível iniciar o aplicativo: {exc}"


def discover_running_apps() -> list[dict[str, str]]:
    """Retorna apenas aplicativos atualmente em execução (rápido, para thread background)."""
    found: dict[str, dict[str, str]] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = proc.info.get("name") or ""
            if not name or name.lower() in PROTECTED_SYSTEM_EXES:
                continue
            exe = proc.exe()
            if not exe or not os.path.isfile(exe):
                continue
            if is_protected_system_app(exe):
                continue
            key = normalize_exe_key(exe)
            if key not in found:
                display_name = os.path.splitext(name)[0].replace("_", " ").title()
                found[key] = {
                    "name": display_name or name,
                    "exe_path": os.path.normpath(exe),
                    "source": "Em execução",
                }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(found.values(), key=lambda item: item["name"].lower())


class AppLockerMonitor:
    """Serviço em segundo plano com cache em memória e baixíssimo uso de CPU."""

    def __init__(
        self,
        db: Database,
        on_app_blocked: Optional[Callable[[dict[str, str]], None]] = None,
        poll_interval: float = 0.75,
    ) -> None:
        self.db = db
        self.on_app_blocked = on_app_blocked
        self.poll_interval = max(0.35, poll_interval)

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state_lock = threading.RLock()

        # Cache em memória sincronizado somente quando o usuário altera regras
        self._protection_active: bool = True
        self._exact_rules: dict[str, dict] = {}
        self._root_rules: list[tuple[str, dict]] = []

        # Cache pid -> (create_time, exe_lower)
        self._pid_exe_cache: dict[int, tuple[float, str]] = {}

        # Desbloqueios temporários: scope_key -> TempUnlockEntry
        self._temp_unlocks: dict[str, TempUnlockEntry] = {}
        self._last_popup_at: dict[str, float] = {}
        self._popup_cooldown_sec = 4.0

        self._own_pid = os.getpid()
        self.refresh_rules()

    def refresh_rules(self) -> None:
        """Recarrega regras e status de proteção do SQLite para a memória."""
        active = self.db.is_protection_active()
        apps = [a for a in self.db.list_apps() if a["enabled"]]
        exact: dict[str, dict] = {}
        roots: list[tuple[str, dict]] = []
        for app in apps:
            root = (app.get("app_root") or "").strip()
            if root:
                prefix = normalize_root_prefix(root)
                roots.append((prefix, app))
            exact[normalize_exe_key(app["exe_path"])] = app

        # Prefixos mais longos primeiro para match mais específico
        roots.sort(key=lambda pair: len(pair[0]), reverse=True)

        with self._state_lock:
            self._protection_active = active
            self._exact_rules = exact
            self._root_rules = roots

    def start(self) -> None:
        with self._state_lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="LojaLock-AppMonitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def unlock_app_for_minutes(self, app: dict, minutes: int = 15) -> None:
        skey = app_scope_key(app)
        now = time.monotonic()
        with self._state_lock:
            self._temp_unlocks[skey] = TempUnlockEntry(
                scope_key=skey,
                mode="timed",
                expires_at=now + (minutes * 60),
                created_at=now,
            )
        self.db.log_event("APP_TEMP_UNLOCK", f"{app.get('name')} liberado por {minutes} min.")

    def unlock_app_until_close(self, app: dict) -> None:
        skey = app_scope_key(app)
        now = time.monotonic()
        with self._state_lock:
            self._temp_unlocks[skey] = TempUnlockEntry(
                scope_key=skey,
                mode="until_close",
                expires_at=None,
                seen_running=False,
                created_at=now,
            )
        self.db.log_event("APP_TEMP_UNLOCK", f"{app.get('name')} liberado até fechar.")

    # Compatibilidade com chamadas antigas por exe_path
    def unlock_for_minutes(self, exe_path: str, minutes: int = 15) -> None:
        self.unlock_app_for_minutes({"name": os.path.basename(exe_path), "exe_path": exe_path}, minutes)

    def unlock_until_close(self, exe_path: str) -> None:
        self.unlock_app_until_close({"name": os.path.basename(exe_path), "exe_path": exe_path})

    def lock_all_now(self) -> None:
        with self._state_lock:
            self._temp_unlocks.clear()
        self.refresh_rules()
        self._enforce_once(trigger_popups=False)

    def get_unlock_status_label(self, app_or_exe: dict | str) -> Optional[str]:
        if isinstance(app_or_exe, str):
            skey = "exe:" + normalize_exe_key(app_or_exe)
        else:
            skey = app_scope_key(app_or_exe)
        now = time.monotonic()
        with self._state_lock:
            entry = self._temp_unlocks.get(skey)
            if not entry:
                return None
            if entry.mode == "timed" and entry.expires_at is not None:
                remaining = int(max(0, entry.expires_at - now))
                if remaining <= 0:
                    return None
                mins = (remaining + 59) // 60
                return f"Liberado ({mins} min)"
            if entry.mode == "until_close":
                return "Liberado até fechar"
        return None

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                with self._state_lock:
                    active = self._protection_active
                    has_rules = bool(self._exact_rules or self._root_rules)
                if active and has_rules:
                    self._enforce_once(trigger_popups=True)
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval)

    def _match_exe(self, exe_lower: str, exact_rules: dict[str, dict], root_rules: list[tuple[str, dict]]) -> Optional[dict]:
        app = exact_rules.get(exe_lower)
        if app:
            return app
        for prefix, root_app in root_rules:
            if exe_lower.startswith(prefix):
                return root_app
        return None

    def _resolve_cached_exe(self, proc: psutil.Process, pid: int) -> str:
        cached = self._pid_exe_cache.get(pid)
        try:
            ctime = proc.create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return ""
        if cached and cached[0] == ctime:
            return cached[1]
        try:
            exe = proc.exe() or ""
            exe_lower = normalize_exe_key(exe) if exe else ""
            self._pid_exe_cache[pid] = (ctime, exe_lower)
            return exe_lower
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            self._pid_exe_cache[pid] = (ctime, "")
            return ""

    def _enforce_once(self, trigger_popups: bool = True) -> None:
        with self._state_lock:
            exact_rules = self._exact_rules
            root_rules = self._root_rules
            if not exact_rules and not root_rules:
                return

        running_scopes: set[str] = set()
        matched_procs: list[tuple[psutil.Process, dict, str]] = []
        alive_pids: set[int] = set()
        now = time.monotonic()

        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pid = proc.info.get("pid")
                if not pid or pid == self._own_pid:
                    continue
                alive_pids.add(pid)
                name_low = (proc.info.get("name") or "").lower()
                if name_low in PROTECTED_SYSTEM_EXES:
                    continue

                exe_lower = self._resolve_cached_exe(proc, pid)
                if not exe_lower:
                    continue

                matched_app = self._match_exe(exe_lower, exact_rules, root_rules)
                if matched_app:
                    skey = app_scope_key(matched_app)
                    running_scopes.add(skey)
                    matched_procs.append((proc, matched_app, skey))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Limpa PIDs mortos do cache para manter uso mínimo de memória
        if len(self._pid_exe_cache) > len(alive_pids) + 32:
            dead = [p for p in self._pid_exe_cache if p not in alive_pids]
            for p in dead:
                self._pid_exe_cache.pop(p, None)

        with self._state_lock:
            expired: list[str] = []
            for skey, entry in self._temp_unlocks.items():
                if entry.mode == "timed":
                    if entry.expires_at is not None and now >= entry.expires_at:
                        expired.append(skey)
                elif entry.mode == "until_close":
                    if skey in running_scopes:
                        entry.seen_running = True
                    elif entry.seen_running:
                        expired.append(skey)
                    elif now - entry.created_at > 300:
                        expired.append(skey)

            for skey in expired:
                self._temp_unlocks.pop(skey, None)

            active_unlocks = set(self._temp_unlocks.keys())

        # Encerra imediatamente em lote sem bloquear com wait() em série
        to_kill: list[psutil.Process] = []
        blocked_to_notify: dict[str, dict] = {}
        for proc, app, skey in matched_procs:
            if skey in active_unlocks:
                continue
            try:
                proc.terminate()
                to_kill.append(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            blocked_to_notify[skey] = app

        if to_kill:
            _, alive = psutil.wait_procs(to_kill, timeout=0.25)
            for proc in alive:
                try:
                    proc.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass

        if trigger_popups and self.on_app_blocked and blocked_to_notify:
            for skey, app in blocked_to_notify.items():
                with self._state_lock:
                    last = self._last_popup_at.get(skey, 0.0)
                    if now - last < self._popup_cooldown_sec:
                        continue
                    self._last_popup_at[skey] = now
                self.db.log_event("APP_BLOCKED", f"Acesso bloqueado: {app['name']} ({app['exe_path']})")
                self.on_app_blocked(app)
