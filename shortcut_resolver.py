"""
Resolução rápida de atalhos Windows (.lnk) e descoberta segura da pasta raiz
de um aplicativo (app_root) para bloquear o programa principal e TODOS os seus
subprocessos/executáveis em subpastas sem conhecimento técnico do usuário.

Estratégia:
- Parser binário puro de arquivos .lnk (MS-SHLLINK) — instantâneo (< 1 ms/arquivo),
  sem abrir processos PowerShell nem inicializar COM na thread da interface.
- Fallback pontual para WScript.Shell em lote único somente se algum atalho não
  puder ser resolvido pelo parser binário.
- Heurística conservadora de app_root com denylist de pastas compartilhadas do Windows
  e suporte a estruturas comuns (bin, x64, x86, resources, app-x.y.z, Squirrel/Electron).
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from security import is_windows

_SHELL_LINK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_STRUCTURAL_DIRS = {
    "bin",
    "x64",
    "x86",
    "win64",
    "win32",
    "amd64",
    "app",
    "apps",
    "resources",
    "current",
    "cmd",
    "lib",
    "libexec",
}
_SQUIRREL_APP_RE = re.compile(r"^app-\d+(\.\d+)*$", re.IGNORECASE)
_IGNORED_SHORTCUT_NAMES = {
    "uninstall",
    "desinstalar",
    "lojalock",
    "desinstalar lojalock",
    "help",
    "ajuda",
    "readme",
    "leia-me",
    "website",
    "manual",
}


@dataclass
class ResolvedShortcut:
    """Representa um atalho ou arquivo resolvido em linguagem amigável."""

    name: str
    shortcut_path: str
    target_path: str
    arguments: str
    app_root: str
    kind: str  # "app", "folder" ou "unknown"
    source: str  # "Área de Trabalho", "Menu Iniciar", "Arquivo"
    scope_label: str


def _norm_lower(path: str) -> str:
    return os.path.normpath(os.path.abspath(path)).lower().rstrip("\\/")


def _get_forbidden_app_roots() -> set[str]:
    """Pastas compartilhadas que NUNCA podem ser usadas como app_root."""
    roots: set[str] = {
        r"c:",
        r"c:\windows",
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\program files\windowsapps",
        r"c:\programdata",
        r"c:\users",
    }

    for env_key in (
        "SYSTEMROOT",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "USERPROFILE",
        "PUBLIC",
        "LOCALAPPDATA",
        "APPDATA",
        "ONEDRIVE",
        "ONEDRIVECOMMERCIAL",
        "ONEDRIVECONSUMER",
    ):
        val = os.environ.get(env_key)
        if val:
            roots.add(_norm_lower(val))

    # Pastas de usuário e bibliotecas comuns
    home = str(Path.home())
    for sub in (
        "",
        "Desktop",
        "Downloads",
        "Documents",
        "Documentos",
        "Pictures",
        "Videos",
        "Music",
        "OneDrive",
        r"OneDrive\Desktop",
        r"OneDrive\Área de Trabalho",
        r"AppData\Local",
        r"AppData\Local\Programs",
        r"AppData\Roaming",
        r"AppData\LocalLow",
    ):
        roots.add(_norm_lower(os.path.join(home, sub)))

    # Pastas comuns em outros drives (ex.: D:\, D:\Program Files, D:\Projetos)
    for drive in "DEFGHIJ":
        if os.path.exists(f"{drive}:\\"):
            roots.add(f"{drive.lower()}:")
            for sub in ("Program Files", "Program Files (x86)", "Programs", "Jogos", "Games", "Projetos", "Downloads", "Desktop"):
                roots.add(_norm_lower(f"{drive}:\\{sub}"))

    # Windows Desktop real (pode apontar para OneDrive\Desktop)
    for d in get_desktop_dirs():
        roots.add(_norm_lower(d))

    return roots


def _is_forbidden_root(path: str, forbidden: Optional[set[str]] = None) -> bool:
    if not path:
        return True
    norm = _norm_lower(path)
    if len(norm) <= 2 and norm.endswith(":"):
        return True
    if "windowsapps" in norm.split("\\"):
        return True
    denylist = forbidden if forbidden is not None else _get_forbidden_app_roots()
    if norm in denylist:
        return True
    # Bloqueia qualquer subpasta direta do Windows (System32, SysWOW64, etc.)
    win_dir = _norm_lower(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    if norm == win_dir or norm.startswith(win_dir + "\\"):
        return True
    return False


def _is_valid_app_root_candidate(candidate: str, forbidden: set[str]) -> bool:
    if not candidate or not os.path.isdir(candidate):
        return False
    if _is_forbidden_root(candidate, forbidden):
        return False
    # Evita pastas absurdamente genéricas com dezenas de subprojetos
    parent = os.path.dirname(candidate)
    if parent == candidate:
        return False
    return True


def infer_app_root(exe_path: str, arguments: str = "") -> str:
    """
    Infere com segurança a pasta raiz do aplicativo (app_root) a partir do
    caminho do executável principal.

    Retorna string vazia ("") se o executável estiver em pasta compartilhada
    (ex.: System32, Desktop, Downloads, WindowsApps), indicando que apenas o
    executável exato deve ser bloqueado.
    """
    if not exe_path:
        return ""

    norm_exe = os.path.normpath(os.path.abspath(exe_path))
    lower_exe = norm_exe.lower()
    if "\\windowsapps\\" in lower_exe:
        return ""

    forbidden = _get_forbidden_app_roots()
    win_dir = _norm_lower(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    if lower_exe.startswith(win_dir + "\\"):
        return ""

    # Se for atalho Squirrel (Update.exe --processStart App.exe), tenta resolver a pasta
    current = os.path.dirname(norm_exe)
    if _is_forbidden_root(current, forbidden):
        return ""

    # Sobe somente através de pastas estruturais conhecidas (bin, x64, app-1.2.3, etc.)
    # enquanto o pai continuar sendo uma pasta dedicada de aplicativo.
    for _ in range(4):
        base_name = os.path.basename(current).lower()
        parent = os.path.dirname(current)
        if not parent or parent == current:
            break
        if base_name in _STRUCTURAL_DIRS or _SQUIRREL_APP_RE.match(base_name):
            if _is_valid_app_root_candidate(parent, forbidden):
                current = parent
                continue
        break

    if not _is_valid_app_root_candidate(current, forbidden):
        return ""

    # Proteção extra para pastas "Nova pasta" ou diretórios soltos diretamente em Downloads/Desktop
    return os.path.normpath(current)


def _extract_squirrel_target(target_path: str, arguments: str) -> str:
    """Se o atalho aponta para Update.exe --processStart Foo.exe, localiza o Foo.exe real."""
    if os.path.basename(target_path).lower() != "update.exe":
        return target_path
    match = re.search(r"--processStart\s+\"?([^\"\s]+)\"?", arguments, re.IGNORECASE)
    if not match:
        return target_path
    exe_name = match.group(1)
    base_dir = os.path.dirname(target_path)
    # Procura em app-* mais recente
    candidates: list[str] = []
    try:
        for entry in os.scandir(base_dir):
            if entry.is_dir() and _SQUIRREL_APP_RE.match(entry.name):
                cand = os.path.join(entry.path, exe_name)
                if os.path.isfile(cand):
                    candidates.append(cand)
    except OSError:
        return target_path
    if candidates:
        candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return os.path.normpath(candidates[0])
    return target_path


def _read_counted_utf16(data: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    if offset + 2 > len(data):
        return "", offset
    count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if is_unicode:
        end = offset + count * 2
        return data[offset:end].decode("utf-16le", errors="ignore"), end
    end = offset + count
    return data[offset:end].decode("cp1252", errors="ignore"), end


def _read_c_string(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("cp1252", errors="ignore")


def _read_c_wstring(data: bytes, offset: int) -> str:
    raw = data[offset:]
    chars = []
    for i in range(0, len(raw) - 1, 2):
        code = struct.unpack_from("<H", raw, i)[0]
        if code == 0:
            break
        chars.append(chr(code))
    return "".join(chars)


def parse_lnk_fast(lnk_path: str) -> tuple[str, str]:
    """
    Parser binário leve do formato Windows Shell Link (.lnk / MS-SHLLINK).
    Retorna (target_path, arguments). Se falhar, retorna ("", "").
    """
    try:
        data = Path(lnk_path).read_bytes()
        if len(data) < 76:
            return "", ""
        header_size = struct.unpack_from("<I", data, 0)[0]
        if header_size != 0x4C or data[4:20] != _SHELL_LINK_CLSID:
            return "", ""

        link_flags = struct.unpack_from("<I", data, 20)[0]
        has_id_list = bool(link_flags & 0x01)
        has_link_info = bool(link_flags & 0x02)
        has_name = bool(link_flags & 0x04)
        has_rel_path = bool(link_flags & 0x08)
        has_work_dir = bool(link_flags & 0x10)
        has_args = bool(link_flags & 0x20)
        is_unicode = bool(link_flags & 0x80)

        pos = 76
        if has_id_list:
            if pos + 2 > len(data):
                return "", ""
            id_list_size = struct.unpack_from("<H", data, pos)[0]
            pos += 2 + id_list_size

        target = ""
        if has_link_info:
            if pos + 4 > len(data):
                return "", ""
            info_size = struct.unpack_from("<I", data, pos)[0]
            info_header_size = struct.unpack_from("<I", data, pos + 4)[0]
            info_flags = struct.unpack_from("<I", data, pos + 8)[0]
            info_end = pos + info_size
            if info_flags & 0x01:  # VolumeIDAndLocalBasePath
                if info_header_size >= 0x24 and pos + 32 <= info_end:
                    local_base_u = struct.unpack_from("<I", data, pos + 28)[0]
                    common_u = struct.unpack_from("<I", data, pos + 32)[0] if info_header_size >= 0x24 and pos + 36 <= info_end else 0
                    if local_base_u:
                        base = _read_c_wstring(data, pos + local_base_u)
                        suffix = _read_c_wstring(data, pos + common_u) if common_u else ""
                        target = base + suffix
                if not target and pos + 28 <= info_end:
                    local_base = struct.unpack_from("<I", data, pos + 16)[0]
                    common = struct.unpack_from("<I", data, pos + 24)[0]
                    if local_base:
                        base = _read_c_string(data, pos + local_base)
                        suffix = _read_c_string(data, pos + common) if common else ""
                        target = base + suffix
            pos = info_end

        if has_name:
            _, pos = _read_counted_utf16(data, pos, is_unicode)
        rel_path = ""
        if has_rel_path:
            rel_path, pos = _read_counted_utf16(data, pos, is_unicode)
        if has_work_dir:
            _, pos = _read_counted_utf16(data, pos, is_unicode)
        arguments = ""
        if has_args:
            arguments, pos = _read_counted_utf16(data, pos, is_unicode)

        if not target and rel_path:
            cand = os.path.normpath(os.path.join(os.path.dirname(lnk_path), rel_path))
            if os.path.exists(cand):
                target = cand

        if target:
            target = os.path.expandvars(target.strip().strip('"'))
        return target, arguments.strip()
    except Exception:
        return "", ""


def _resolve_lnks_with_powershell(lnk_paths: list[str]) -> dict[str, tuple[str, str]]:
    """Fallback em lote único via WScript.Shell para atalhos que o parser binário não leu."""
    if not lnk_paths or not is_windows():
        return {}
    try:
        paths_json = json.dumps(lnk_paths)
        script = (
            "$sh = New-Object -ComObject WScript.Shell; "
            f"$list = ConvertFrom-Json '{paths_json.replace(chr(39), chr(39)*2)}'; "
            "$out = @(); "
            "foreach($p in $list){ try { $s=$sh.CreateShortcut($p); "
            "$out += [PSCustomObject]@{p=$p; t=$s.TargetPath; a=$s.Arguments} } catch {} }; "
            "$out | ConvertTo-Json -Compress"
        )
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creation_flags,
            timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {}
        parsed = json.loads(proc.stdout.strip())
        if isinstance(parsed, dict):
            parsed = [parsed]
        return {
            item["p"]: (str(item.get("t") or ""), str(item.get("a") or ""))
            for item in parsed
            if item.get("p")
        }
    except Exception:
        return {}


def resolve_shortcut(lnk_path: str, source: str = "Arquivo") -> Optional[ResolvedShortcut]:
    """Resolve um único arquivo .lnk, retornando destino real e app_root seguro."""
    norm_lnk = os.path.normpath(lnk_path)
    name = os.path.splitext(os.path.basename(norm_lnk))[0].strip()
    target, args = parse_lnk_fast(norm_lnk)
    if not target:
        fallback = _resolve_lnks_with_powershell([norm_lnk])
        target, args = fallback.get(norm_lnk, ("", ""))

    if not target:
        return None

    target = _extract_squirrel_target(os.path.normpath(target), args)
    if os.path.isdir(target):
        return ResolvedShortcut(
            name=name,
            shortcut_path=norm_lnk,
            target_path=target,
            arguments=args,
            app_root=target,
            kind="folder",
            source=source,
            scope_label="Pasta inteira (arquivos e subpastas)",
        )

    if os.path.isfile(target) and target.lower().endswith(".exe"):
        app_root = infer_app_root(target, args)
        scope = (
            "App + todos os subprocessos na pasta"
            if app_root
            else "Somente este programa"
        )
        return ResolvedShortcut(
            name=name,
            shortcut_path=norm_lnk,
            target_path=target,
            arguments=args,
            app_root=app_root,
            kind="app",
            source=source,
            scope_label=scope,
        )

    return None


def resolve_any_selection(path: str) -> Optional[ResolvedShortcut]:
    """Resolve qualquer item escolhido pelo usuário (.lnk, .exe ou pasta)."""
    if not path:
        return None
    norm = os.path.normpath(path)
    lower = norm.lower()
    if lower.endswith(".lnk") and os.path.isfile(norm):
        return resolve_shortcut(norm, source="Arquivo")
    if lower.endswith(".exe") and os.path.isfile(norm):
        name = os.path.splitext(os.path.basename(norm))[0].replace("_", " ").title()
        app_root = infer_app_root(norm)
        return ResolvedShortcut(
            name=name,
            shortcut_path="",
            target_path=norm,
            arguments="",
            app_root=app_root,
            kind="app",
            source="Arquivo",
            scope_label=(
                "App + todos os subprocessos na pasta"
                if app_root
                else "Somente este programa"
            ),
        )
    if os.path.isdir(norm):
        name = os.path.basename(norm) or norm
        return ResolvedShortcut(
            name=name,
            shortcut_path="",
            target_path=norm,
            arguments="",
            app_root=norm,
            kind="folder",
            source="Arquivo",
            scope_label="Pasta inteira (arquivos e subpastas)",
        )
    return None


def get_desktop_dirs() -> list[str]:
    """Retorna todas as pastas de Área de Trabalho relevantes (OneDrive, local e pública)."""
    dirs: list[str] = []
    if is_windows():
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "Desktop")
                if val:
                    dirs.append(os.path.expandvars(str(val)))
        except OSError:
            pass

    home = str(Path.home())
    candidates = [
        os.path.join(home, "OneDrive", "Desktop"),
        os.path.join(home, "OneDrive", "Área de Trabalho"),
        os.path.join(home, "Desktop"),
        os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop"),
    ]
    dirs.extend(candidates)

    seen: set[str] = set()
    result: list[str] = []
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        k = _norm_lower(d)
        if k not in seen:
            seen.add(k)
            result.append(os.path.normpath(d))
    return result


def get_start_menu_dirs() -> list[str]:
    """Retorna pastas de Programas do Menu Iniciar (usuário e global)."""
    dirs = []
    appdata = os.environ.get("APPDATA")
    progdata = os.environ.get("PROGRAMDATA")
    if appdata:
        dirs.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs"))
    if progdata:
        dirs.append(os.path.join(progdata, r"Microsoft\Windows\Start Menu\Programs"))
    return [os.path.normpath(d) for d in dirs if d and os.path.isdir(d)]


def _should_skip_shortcut_name(name: str) -> bool:
    low = name.lower().strip()
    if any(tok in low for tok in _IGNORED_SHORTCUT_NAMES):
        return True
    return False


def discover_desktop_and_start_shortcuts() -> list[ResolvedShortcut]:
    """
    Descobre todos os ícones/atalhos da Área de Trabalho e Menu Iniciar.
    Usa parser binário direto (rápido) e um único fallback PowerShell apenas
    para eventuais atalhos da Área de Trabalho sem caminho local direto.
    """
    raw_entries: list[tuple[str, str]] = []  # (lnk_path, source)
    for d in get_desktop_dirs():
        try:
            for entry in os.scandir(d):
                if entry.is_file() and entry.name.lower().endswith(".lnk"):
                    raw_entries.append((entry.path, "Área de Trabalho"))
        except OSError:
            continue

    for d in get_start_menu_dirs():
        for root, _dirs, files in os.walk(d):
            for fname in files:
                if fname.lower().endswith(".lnk"):
                    raw_entries.append((os.path.join(root, fname), "Menu Iniciar"))

    resolved: list[ResolvedShortcut] = []
    unresolved_desktop: list[str] = []
    seen_targets: set[str] = set()

    for lnk_path, source in raw_entries:
        name = os.path.splitext(os.path.basename(lnk_path))[0].strip()
        if _should_skip_shortcut_name(name):
            continue
        target, args = parse_lnk_fast(lnk_path)
        if not target:
            if source == "Área de Trabalho":
                unresolved_desktop.append(lnk_path)
            continue
        item = _build_resolved_item(name, lnk_path, target, args, source)
        if item:
            dedup_key = _norm_lower(item.app_root or item.target_path) + "|" + item.kind
            if dedup_key not in seen_targets:
                seen_targets.add(dedup_key)
                resolved.append(item)

    if unresolved_desktop:
        fallback_map = _resolve_lnks_with_powershell(unresolved_desktop)
        for lnk_path in unresolved_desktop:
            target, args = fallback_map.get(lnk_path, ("", ""))
            if not target:
                continue
            name = os.path.splitext(os.path.basename(lnk_path))[0].strip()
            item = _build_resolved_item(name, lnk_path, target, args, "Área de Trabalho")
            if item:
                dedup_key = _norm_lower(item.app_root or item.target_path) + "|" + item.kind
                if dedup_key not in seen_targets:
                    seen_targets.add(dedup_key)
                    resolved.append(item)

    resolved.sort(key=lambda r: (r.source != "Área de Trabalho", r.kind != "app", r.name.lower()))
    return resolved


def _build_resolved_item(
    name: str, lnk_path: str, target: str, args: str, source: str
) -> Optional[ResolvedShortcut]:
    target = _extract_squirrel_target(os.path.normpath(target), args)
    if os.path.isdir(target):
        return ResolvedShortcut(
            name=name,
            shortcut_path=os.path.normpath(lnk_path),
            target_path=target,
            arguments=args,
            app_root=target,
            kind="folder",
            source=source,
            scope_label="Pasta inteira (arquivos e subpastas)",
        )
    if os.path.isfile(target) and target.lower().endswith(".exe"):
        low = target.lower()
        if any(bad in os.path.basename(low) for bad in ("unins000", "uninstall", "setup")):
            return None
        app_root = infer_app_root(target, args)
        return ResolvedShortcut(
            name=name,
            shortcut_path=os.path.normpath(lnk_path),
            target_path=target,
            arguments=args,
            app_root=app_root,
            kind="app",
            source=source,
            scope_label=(
                "App + todos os subprocessos na pasta"
                if app_root
                else "Somente este programa"
            ),
        )
    return None
