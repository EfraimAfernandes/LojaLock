"""
Gerenciamento de inicialização automática com o Windows.

Como o LojaLock exige privilégios de Administrador (--uac-admin), entradas em
HKCU\\...\\Run são bloqueadas pelo Windows no login. Por isso, utilizamos o
Agendador de Tarefas do Windows (schtasks) com /SC ONLOGON /RL HIGHEST, que
inicia o aplicativo elevado e discretamente na bandeja sem popup UAC.
"""

from __future__ import annotations

import os
import subprocess
import sys

from security import is_windows

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_VALUE_NAME = "LojaLock"
TASK_NAME = "LojaLock_AutoStart"


def _get_launch_command() -> str:
    """
    Constrói o comando exato a ser registrado na tarefa agendada.
    Inclui --minimized para iniciar discretamente na bandeja do sistema.
    """
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'

    exe = sys.executable
    if exe.lower().endswith("python.exe"):
        pythonw = exe[:-10] + "pythonw.exe"
        if os.path.exists(pythonw):
            exe = pythonw
    script = os.path.abspath(sys.argv[0])
    return f'"{exe}" "{script}" --minimized'


def _run_schtasks(args: list[str]) -> tuple[bool, str]:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["schtasks", *args],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            creationflags=creation_flags,
            timeout=15,
        )
        out = (proc.stdout or "").strip() or (proc.stderr or "").strip()
        return proc.returncode == 0, out
    except Exception as exc:
        return False, str(exc)


def _remove_legacy_run_key() -> None:
    """Remove entrada antiga em HKCU\\...\\Run caso exista."""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.DeleteValue(key, APP_VALUE_NAME)
    except OSError:
        pass


def is_startup_enabled() -> bool:
    """Verifica se o LojaLock está configurado para iniciar com o Windows."""
    if not is_windows():
        return False
    ok, _ = _run_schtasks(["/Query", "/TN", TASK_NAME])
    return ok


def set_startup_enabled(enabled: bool) -> tuple[bool, str]:
    """
    Ativa ou desativa a inicialização automática com privilégios elevados
    via Agendador de Tarefas do Windows (schtasks).
    """
    if not is_windows():
        return False, "Inicialização automática disponível apenas no Windows."

    _remove_legacy_run_key()

    if enabled:
        cmd = _get_launch_command()
        ok, out = _run_schtasks(
            [
                "/Create",
                "/TN",
                TASK_NAME,
                "/TR",
                cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ]
        )
        if ok:
            return True, "Inicialização automática com o Windows ativada."
        return False, f"Não foi possível agendar a inicialização automática: {out}"

    ok, out = _run_schtasks(["/Delete", "/TN", TASK_NAME, "/F"])
    if ok or not is_startup_enabled():
        return True, "Inicialização automática com o Windows desativada."
    return False, f"Não foi possível remover a inicialização automática: {out}"
