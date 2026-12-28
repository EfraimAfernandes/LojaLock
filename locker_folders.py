"""
Módulo de bloqueio de pastas via NTFS ACLs (icacls) no Windows.

Estratégia segura (Fail-safe):
- Usa o SID do usuário atual (*S-1-5-...) em cache quando disponível, evitando
  falhas com contas Microsoft/domínio (fallback automático para %USERNAME%).
- Ao bloquear: adiciona ACE de negação (DENY) com herança (OI)(CI)F para arquivos
  e subpastas sem remover permissões de SYSTEM/Administradores.
- Ao desbloquear: remove exclusivamente a ACE de negação (/remove:d).
- Impede bloqueio de pastas críticas do Windows e do próprio LojaLock.
"""

from __future__ import annotations

import getpass
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

from database import get_app_data_dir
from security import is_windows

FORBIDDEN_PATH_PREFIXES = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\system volume information",
    r"c:\$recycle.bin",
)

_SID_CACHE: Optional[str] = None
_SID_RE = re.compile(r"(S-1-\d+(?:-\d+)+)")


def _get_current_windows_user() -> str:
    return os.environ.get("USERNAME") or getpass.getuser()


def _get_current_user_sid() -> Optional[str]:
    """Obtém e armazena em cache o SID do usuário atual (whoami /user)."""
    global _SID_CACHE
    if _SID_CACHE is not None:
        return _SID_CACHE or None
    if not is_windows():
        _SID_CACHE = ""
        return None
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["whoami", "/user"],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            creationflags=creation_flags,
            timeout=5,
        )
        m = _SID_RE.search(proc.stdout or "")
        _SID_CACHE = m.group(1) if m else ""
    except Exception:
        _SID_CACHE = ""
    return _SID_CACHE or None


def _get_icacls_principal() -> str:
    sid = _get_current_user_sid()
    if sid:
        return f"*{sid}"
    return _get_current_windows_user()


def _run_icacls(args: list[str]) -> tuple[bool, str]:
    if not is_windows():
        return False, "O controle de permissões NTFS (icacls) só funciona no Windows."

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["icacls", *args],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            creationflags=creation_flags,
            timeout=30,
        )
        output = (proc.stdout or "").strip() or (proc.stderr or "").strip()
        if proc.returncode == 0:
            return True, output or "Operação NTFS concluída."
        return False, f"Falha no icacls (código {proc.returncode}): {output}"
    except subprocess.TimeoutExpired:
        return False, "Tempo esgotado ao aplicar permissões NTFS na pasta."
    except FileNotFoundError:
        return False, "Utilitário 'icacls' não encontrado no sistema."
    except Exception as exc:
        return False, f"Erro inesperado ao executar icacls: {exc}"


def validate_folder_for_lock(folder_path: str) -> tuple[bool, str]:
    if not folder_path:
        return False, "Caminho de pasta inválido."

    norm = os.path.normpath(os.path.abspath(folder_path))
    if not os.path.isdir(norm):
        return False, "A pasta selecionada não existe."

    lower = norm.lower().rstrip("\\/")

    if len(lower) <= 2 and lower.endswith(":"):
        return False, "Por segurança, não é permitido bloquear a raiz de um disco."

    user_home = os.path.normpath(str(Path.home())).lower().rstrip("\\/")
    if lower == user_home:
        return (
            False,
            "Não bloqueie a pasta inteira do usuário. Selecione uma subpasta específica.",
        )

    app_data = os.path.normpath(str(get_app_data_dir())).lower().rstrip("\\/")
    if lower == app_data or app_data.startswith(lower + os.sep):
        return (
            False,
            "Esta pasta contém arquivos internos do LojaLock e não pode ser bloqueada.",
        )

    for forbidden in FORBIDDEN_PATH_PREFIXES:
        if lower == forbidden or lower.startswith(forbidden + "\\"):
            return (
                False,
                "Por segurança, não é permitido bloquear pastas críticas do Windows.",
            )

    return True, ""


def lock_folder(folder_path: str) -> tuple[bool, str]:
    valid, reason = validate_folder_for_lock(folder_path)
    if not valid:
        return False, reason

    norm = os.path.normpath(folder_path)
    principal = _get_icacls_principal()
    user = _get_current_windows_user()

    try:
        # Evita duplicidade tanto por SID quanto por nome legado
        _run_icacls([norm, "/remove:d", principal])
        if principal != user:
            _run_icacls([norm, "/remove:d", user])
        ok, msg = _run_icacls([norm, "/deny", f"{principal}:(OI)(CI)F"])
        if ok:
            return True, f"Pasta bloqueada com sucesso: {norm}"
        # Fallback por nome se SID não for aceito por algum motivo
        if principal != user:
            ok2, msg2 = _run_icacls([norm, "/deny", f"{user}:(OI)(CI)F"])
            if ok2:
                return True, f"Pasta bloqueada com sucesso: {norm}"
            return False, msg2
        return False, msg
    except Exception as exc:
        return False, f"Erro ao bloquear pasta: {exc}"


def unlock_folder(folder_path: str) -> tuple[bool, str]:
    norm = os.path.normpath(folder_path)
    if not os.path.exists(norm):
        return False, "A pasta não foi encontrada no disco."

    principal = _get_icacls_principal()
    user = _get_current_windows_user()
    try:
        ok, msg = _run_icacls([norm, "/remove:d", principal])
        if principal != user:
            _run_icacls([norm, "/remove:d", user])
        if ok:
            return True, f"Pasta desbloqueada com sucesso: {norm}"

        fallback_ok, fallback_msg = _run_icacls([norm, "/grant", f"{principal}:(OI)(CI)F"])
        if fallback_ok:
            return True, f"Permissões restauradas: {norm}"
        return False, f"{msg} | Fallback: {fallback_msg}"
    except Exception as exc:
        return False, f"Erro ao desbloquear pasta: {exc}"


def open_folder_in_explorer(folder_path: str) -> tuple[bool, str]:
    norm = os.path.normpath(folder_path)
    if not os.path.isdir(norm):
        return False, "Pasta não encontrada."
    try:
        if is_windows():
            os.startfile(norm)  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", norm])
        return True, "Pasta aberta no Explorer."
    except Exception as exc:
        return False, f"Não foi possível abrir a pasta: {exc}"


def generate_emergency_restore_script(
    folder_paths: Iterable[str], output_file: str | Path
) -> tuple[bool, str]:
    folders = [os.path.normpath(p) for p in folder_paths if p]
    user = _get_current_windows_user()
    sid = _get_current_user_sid()
    timestamp = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    lines = [
        "@echo off",
        "chcp 65001 >nul",
        "title LojaLock - Script de Emergencia (Restauracao de Pastas)",
        "echo ================================================================",
        "echo   LojaLock - Restauracao de Emergencia de Permissoes NTFS",
        f"echo   Gerado em: {timestamp}",
        "echo ================================================================",
        "echo.",
        "net session >nul 2>&1",
        "if %errorLevel% neq 0 (",
        "    echo [ERRO] Execute este arquivo clicando com o botao direito e",
        "    echo        escolhendo 'Executar como Administrador'.",
        "    pause",
        "    exit /b 1",
        ")",
        "echo Restaurando permissoes das pastas protegidas...",
        "echo.",
    ]

    if not folders:
        lines.append("echo Nenhuma pasta estava cadastrada no momento da exportacao.")
    else:
        for path in folders:
            lines.append(f'echo Restaurando: "{path}"')
            if sid:
                lines.append(f'icacls "{path}" /remove:d "*{sid}" /c')
            lines.append(f'icacls "{path}" /remove:d "{user}" /c')
            lines.append(f'icacls "{path}" /remove:d "%USERNAME%" /c')
            lines.append(f'icacls "{path}" /grant "%USERNAME%":(OI)(CI)F /c')
            lines.append("echo.")

    lines.extend(
        [
            "echo ================================================================",
            "echo   Processo concluido. Verifique o acesso as suas pastas.",
            "echo ================================================================",
            "pause",
        ]
    )

    try:
        target = Path(output_file)
        target.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
        return True, f"Script de emergência salvo em:\n{target}"
    except OSError as exc:
        return False, f"Erro ao salvar script de emergência: {exc}"
