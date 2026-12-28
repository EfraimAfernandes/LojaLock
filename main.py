"""
Ponto de entrada principal do LojaLock.

Fluxo de inicialização:
1. Verifica privilégios de Administrador no Windows e solicita elevação UAC se necessário.
2. Garante instância única via Mutex Local\\; se já estiver rodando, envia sinal IPC
   para trazer a janela aberta imediatamente para frente e encerra em poucos ms.
3. Inicializa o banco SQLite local (%APPDATA%\\LojaLock\\lojalock.db).
4. Inicia o monitor ultraleve de aplicativos (cache em memória, zero SQLite no loop).
5. Reaplica bloqueio NTFS em pastas marcadas como bloqueadas em background.
6. Inicia o listener IPC, o ícone da Bandeja do Sistema e a interface CustomTkinter.
"""

from __future__ import annotations

import argparse
import sys
import threading
import tkinter as tk
from tkinter import messagebox

from database import Database
from locker_apps import AppLockerMonitor
from locker_folders import lock_folder
from security import (
    acquire_single_instance_lock,
    is_admin,
    is_windows,
    release_single_instance_lock,
    request_admin_elevation,
    signal_existing_instance_to_show,
    start_show_window_listener,
)
from tray import TrayController
from ui import LojaLockApp


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="LojaLock — Controle de Acesso Local")
    parser.add_argument(
        "--minimized",
        action="store_true",
        help="Inicia o LojaLock minimizado na bandeja do sistema.",
    )
    parser.add_argument(
        "--no-uac",
        action="store_true",
        help="Desativa a tentativa automática de elevação UAC (uso em testes/desenvolvimento).",
    )
    return parser.parse_args()


def _show_early_message(title: str, text: str, is_error: bool = False) -> None:
    root = tk.Tk()
    root.withdraw()
    if is_error:
        messagebox.showerror(title, text)
    else:
        messagebox.showinfo(title, text)
    root.destroy()


def _enforce_locked_folders_on_boot(db: Database) -> None:
    """Reaplica ACLs NTFS em thread daemon para não atrasar a abertura da janela."""
    if not db.is_protection_active() or not is_windows():
        return
    for folder in db.list_folders():
        if folder["is_locked"]:
            lock_folder(folder["folder_path"])


def main() -> int:
    args = _parse_args()

    # 1. Elevação automática de Administrador (UAC) no Windows
    if is_windows() and not args.no_uac and not is_admin():
        elevated = request_admin_elevation(sys.argv[1:])
        if elevated:
            return 0
        _show_early_message(
            "LojaLock — Permissão Necessária",
            "O LojaLock precisa ser executado como Administrador para bloquear pastas "
            "e encerrar aplicativos protegidos.",
            is_error=True,
        )
        return 1

    # 2. Instância única: se já estiver aberto, traz a janela para frente via IPC
    if not acquire_single_instance_lock():
        if not args.minimized and signal_existing_instance_to_show():
            return 0
        _show_early_message(
            "LojaLock",
            "O LojaLock já está aberto. Clique no ícone do cadeado na barra inferior "
            "direita (perto do relógio) ou abra novamente pelo atalho.",
        )
        return 0

    try:
        db = Database()
        monitor = AppLockerMonitor(db=db, poll_interval=0.75)
        app = LojaLockApp(
            db=db,
            monitor=monitor,
            start_minimized=args.minimized,
            on_exit_cleanup=release_single_instance_lock,
        )
        monitor.on_app_blocked = app.notify_app_blocked_from_monitor

        tray = TrayController(
            is_protection_active=lambda: monitor._protection_active,
            on_open_panel=app.request_open_panel_from_tray,
            on_lock_all_now=app.request_lock_all_from_tray,
            on_toggle_protection=app.request_toggle_protection_from_tray,
            on_request_exit=app.request_exit_from_tray,
        )
        app.attach_tray(tray)

        # Escuta cliques futuros no atalho da Área de Trabalho para reabrir a janela na hora
        start_show_window_listener(app.request_open_panel_from_tray)

        # Fluxo inicial (setup obrigatório na 1ª vez ou login)
        if not app.run_startup_flow():
            release_single_instance_lock()
            return 0

        threading.Thread(
            target=_enforce_locked_folders_on_boot,
            args=(db,),
            name="LojaLock-BootFolders",
            daemon=True,
        ).start()
        monitor.start()
        tray.start()
        app.mainloop()
        return 0
    finally:
        release_single_instance_lock()


if __name__ == "__main__":
    sys.exit(main())
