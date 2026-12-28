"""
Módulo de segurança, autenticação, privilégios e IPC de instância única do LojaLock.

Responsável por:
- Hash seguro de senhas, respostas de segurança e códigos de recuperação com bcrypt.
- Geração de código de recuperação de alta entropia.
- Verificação e solicitação de elevação de privilégios (UAC / Administrador) no Windows.
- Garantia de instância única via Mutex Local\\ e sinalização IPC (Named Event Local\\)
  para trazer a janela aberta imediatamente para frente quando o usuário clicar no
  atalho do LojaLock novamente.
"""

from __future__ import annotations

import ctypes
import os
import secrets
import sys
import threading
from typing import Callable, Optional

import bcrypt

# Constantes de segurança
BCRYPT_ROUNDS = 12
MIN_PASSWORD_LENGTH = 6
MUTEX_NAME = "Local\\LojaLock_SingleInstance_Mutex_v2"
SHOW_EVENT_NAME = "Local\\LojaLock_ShowWindow_Event_v2"

_mutex_handle: Optional[int] = None
_show_event_handle: Optional[int] = None
_ipc_stop_event = threading.Event()
_ipc_thread: Optional[threading.Thread] = None


def hash_secret(plain_text: str) -> str:
    """
    Gera um hash bcrypt seguro com salt aleatório para senhas ou códigos.
    """
    if not plain_text:
        raise ValueError("O segredo não pode ser vazio.")
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(plain_text.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_secret(plain_text: str, stored_hash: str) -> bool:
    """
    Verifica em tempo constante se o texto informado corresponde ao hash bcrypt salvo.
    """
    if not plain_text or not stored_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_text.encode("utf-8"),
            stored_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def normalize_security_answer(answer: str) -> str:
    """Normaliza resposta de segurança removendo espaços extras e padronizando minúsculas."""
    return " ".join(answer.strip().lower().split())


def generate_recovery_code() -> str:
    """
    Gera um código de recuperação legível e criptograficamente seguro.
    Usa alfabeto sem caracteres ambíguos (sem 0, O, 1, I, L).
    """
    alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return f"LL-{'-'.join(groups)}"


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Valida requisitos mínimos da senha mestra."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return (
            False,
            f"A senha mestra deve ter pelo menos {MIN_PASSWORD_LENGTH} caracteres.",
        )
    if password.strip() != password:
        return False, "A senha não deve começar nem terminar com espaços."
    return True, ""


def is_windows() -> bool:
    """Retorna True se o aplicativo estiver executando no Windows."""
    return os.name == "nt" and sys.platform == "win32"


def is_admin() -> bool:
    """Verifica se o processo atual possui privilégios de Administrador no Windows."""
    if not is_windows():
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def request_admin_elevation(extra_args: Optional[list[str]] = None) -> bool:
    """Relança o executável atual solicitando elevação via UAC (runas)."""
    if not is_windows():
        return False

    try:
        args = list(extra_args) if extra_args is not None else sys.argv[1:]
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = " ".join(f'"{a}"' for a in args)
        else:
            executable = sys.executable
            script = os.path.abspath(sys.argv[0])
            params = " ".join([f'"{script}"'] + [f'"{a}"' for a in args])

        result = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            executable,
            params,
            None,
            1,  # SW_SHOWNORMAL
        )
        return int(result) > 32
    except Exception:
        return False


def signal_existing_instance_to_show() -> bool:
    """
    Sinaliza para a instância já aberta do LojaLock trazer sua janela para frente.
    Retorna True se o evento foi disparado com sucesso.
    """
    if not is_windows():
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        EVENT_MODIFY_STATE = 0x0002
        handle = kernel32.OpenEventW(EVENT_MODIFY_STATE, False, SHOW_EVENT_NAME)
        if not handle:
            return False
        try:
            return bool(kernel32.SetEvent(handle))
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def start_show_window_listener(on_show_requested: Callable[[], None]) -> None:
    """
    Escuta em background pelo evento Local\\LojaLock_ShowWindow_Event_v2.
    Quando outra instância é iniciada (ex.: usuário clica no ícone da Área de Trabalho),
    chama on_show_requested() imediatamente.
    """
    global _show_event_handle, _ipc_thread
    if not is_windows():
        return
    if _ipc_thread and _ipc_thread.is_alive():
        return

    try:
        kernel32 = ctypes.windll.kernel32
        # Auto-reset event, inicialmente não sinalizado
        handle = kernel32.CreateEventW(None, False, False, SHOW_EVENT_NAME)
        if not handle:
            return
        _show_event_handle = handle
        _ipc_stop_event.clear()

        def _wait_loop() -> None:
            WAIT_OBJECT_0 = 0
            while not _ipc_stop_event.is_set() and _show_event_handle:
                res = kernel32.WaitForSingleObject(_show_event_handle, 500)
                if _ipc_stop_event.is_set():
                    break
                if res == WAIT_OBJECT_0:
                    try:
                        on_show_requested()
                    except Exception:
                        pass

        _ipc_thread = threading.Thread(
            target=_wait_loop,
            name="LojaLock-IPCShowListener",
            daemon=True,
        )
        _ipc_thread.start()
    except Exception:
        pass


def acquire_single_instance_lock() -> bool:
    """
    Garante que apenas uma instância do LojaLock rode por vez na sessão do usuário.
    Usa namespace Local\\ para evitar erros de acesso entre níveis de integridade.
    """
    global _mutex_handle
    if not is_windows():
        return True

    try:
        kernel32 = ctypes.windll.kernel32
        ERROR_ALREADY_EXISTS = 183
        handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        last_error = kernel32.GetLastError()
        if not handle or last_error == ERROR_ALREADY_EXISTS:
            if handle:
                kernel32.CloseHandle(handle)
            return False
        _mutex_handle = handle
        return True
    except Exception:
        return True


def release_single_instance_lock() -> None:
    """Libera o Mutex e o evento IPC ao encerrar o aplicativo."""
    global _mutex_handle, _show_event_handle
    _ipc_stop_event.set()
    if is_windows():
        try:
            if _show_event_handle:
                ctypes.windll.kernel32.SetEvent(_show_event_handle)
                ctypes.windll.kernel32.CloseHandle(_show_event_handle)
        except Exception:
            pass
        finally:
            _show_event_handle = None

        try:
            if _mutex_handle:
                ctypes.windll.kernel32.CloseHandle(_mutex_handle)
        except Exception:
            pass
        finally:
            _mutex_handle = None


def bring_tk_window_to_front(win) -> None:
    """Garante que uma janela Tkinter/CustomTkinter apareça na frente no Windows."""
    try:
        win.update_idletasks()
        win.deiconify()
        win.lift()
        win.attributes("-topmost", True)
        win.focus_force()
        win.after(180, lambda: _safe_untopmost(win))
    except Exception:
        pass


def _safe_untopmost(win) -> None:
    try:
        if win.winfo_exists():
            win.attributes("-topmost", False)
    except Exception:
        pass
