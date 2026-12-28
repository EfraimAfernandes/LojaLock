"""
Interface Gráfica (GUI) do LojaLock em CustomTkinter — rápida, simples e amigável.

Principais melhorias de UX e fluidez:
- Zero travamentos na thread da UI: bcrypt, schtasks, icacls e varredura de atalhos/
  processos rodam em threads daemon com fila queue.Queue + drain leve via after(60).
- Atualização incremental de listas (sem destruir e recriar widgets a cada 5 s).
- Bloqueio por ícone da Área de Trabalho (IconPickerDialog): usuário leigo escolhe
  visualmente um ícone (ex.: Codex, R 4.6.1, Notion) e o LojaLock bloqueia o programa
  e TODOS os seus subprocessos/executáveis em subpastas automaticamente (ou a pasta
  inteira, se o atalho apontar para uma pasta).
- Pós-configuração inicial: a janela principal permanece aberta e em primeiro plano.
- Fechar no X nunca "some" misteriosamente: oferece esconder em segundo plano com
  explicação clara (basta abrir o atalho LojaLock na Área de Trabalho para voltar).
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Any, Callable, Optional

import customtkinter as ctk

from database import Database
from locker_apps import (
    AppLockerMonitor,
    discover_running_apps,
    is_protected_system_app,
    launch_application,
)
from locker_folders import (
    generate_emergency_restore_script,
    lock_folder,
    open_folder_in_explorer,
    unlock_folder,
    validate_folder_for_lock,
)
from security import (
    bring_tk_window_to_front,
    generate_recovery_code,
    validate_password_strength,
)
from shortcut_resolver import (
    ResolvedShortcut,
    discover_desktop_and_start_shortcuts,
    infer_app_root,
    resolve_any_selection,
)
from startup import is_startup_enabled, set_startup_enabled
from tray import TrayController

PALETTE = {
    "bg": "#111317",
    "surface": "#1A1D24",
    "surface_alt": "#222731",
    "border": "#2D3342",
    "text": "#F1F5F9",
    "text_muted": "#94A3B8",
    "accent": "#F97316",
    "accent_hover": "#EA580C",
    "blue": "#3B82F6",
    "blue_hover": "#2563EB",
    "success": "#10B981",
    "success_bg": "#064E3B",
    "danger": "#EF4444",
    "danger_hover": "#DC2626",
    "paused": "#64748B",
    "paused_bg": "#1E293B",
}

SECURITY_QUESTIONS = [
    "Qual o nome da primeira rua onde você morou?",
    "Qual o nome do seu primeiro animal de estimação?",
    "Qual o nome de solteira da sua mãe?",
    "Qual a cidade onde sua loja foi inaugurada?",
    "Qual o nome da sua escola primária?",
]


def _get_resource_path(relative_path: str) -> str:
    base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, relative_path)


def _apply_window_icon(win: tk.Misc) -> None:
    ico_path = _get_resource_path(os.path.join("assets", "lojalock.ico"))
    if os.path.isfile(ico_path):
        try:
            win.iconbitmap(ico_path)
        except Exception:
            pass


def _center_window(win: tk.Misc, width: int, height: int) -> None:
    win.update_idletasks()
    screen_w = win.winfo_screenwidth()
    screen_h = win.winfo_screenheight()
    x = max(0, (screen_w - width) // 2)
    y = max(0, (screen_h - height) // 2)
    win.geometry(f"{width}x{height}+{x}+{y}")


def _fit_and_center_dialog(win: tk.Misc, min_width: int, min_height: int) -> None:
    win.update_idletasks()
    screen_w = win.winfo_screenwidth()
    screen_h = win.winfo_screenheight()
    w = min(max(min_width, win.winfo_reqwidth() + 8), max(min_width, screen_w - 40))
    h = min(max(min_height, win.winfo_reqheight() + 12), max(min_height, screen_h - 60))
    x = max(0, (screen_w - w) // 2)
    y = max(0, (screen_h - h) // 2)
    win.geometry(f"{w}x{h}+{x}+{y}")


def _run_in_bg(
    win: tk.Misc,
    work_fn: Callable[[], Any],
    on_done: Callable[[Any, Optional[Exception]], None],
    poll_ms: int = 25,
) -> None:
    """
    Executa work_fn em uma thread daemon e entrega (resultado, erro) para on_done
    EXCLUSIVAMENTE na thread principal do Tkinter via queue.Queue + polling seguro.
    Evita 'RuntimeError: main thread is not in main loop' antes/durante mainloop().
    """
    result_q: queue.Queue[tuple[Any, Optional[Exception]]] = queue.Queue(maxsize=1)

    def _runner() -> None:
        try:
            result_q.put((work_fn(), None))
        except Exception as exc:
            result_q.put((None, exc))

    def _poll() -> None:
        try:
            if not win.winfo_exists():
                return
        except tk.TclError:
            return
        try:
            value, err = result_q.get_nowait()
        except queue.Empty:
            win.after(poll_ms, _poll)
            return
        on_done(value, err)

    threading.Thread(target=_runner, daemon=True).start()
    win.after(poll_ms, _poll)


def _friendly_scope_text(app: dict[str, Any]) -> str:
    root = (app.get("app_root") or "").strip()
    if root:
        folder_name = os.path.basename(root) or root
        return f"Bloqueia o app e tudo dentro da pasta '{folder_name}'"
    return "Bloqueia somente este programa"


# ==============================================================================
# Diálogo de Configuração Inicial (Primeira Execução)
# ==============================================================================
class SetupDialog(ctk.CTkToplevel):
    """Configuração inicial obrigatória com hashing bcrypt em thread separada."""

    def __init__(self, parent: ctk.CTk, db: Database) -> None:
        super().__init__(parent)
        self.db = db
        self.completed = False
        self._busy = False
        self.recovery_code = generate_recovery_code()

        self.title("LojaLock — Configuração Inicial")
        self.configure(fg_color=PALETTE["bg"])
        self.resizable(False, False)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))
        self.attributes("-topmost", True)
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        self._build_ui()
        _fit_and_center_dialog(self, 520, 640)
        self.grab_set()
        self.focus_force()

    def _build_ui(self) -> None:
        container = ctk.CTkFrame(
            self,
            fg_color=PALETTE["surface"],
            corner_radius=12,
            border_width=1,
            border_color=PALETTE["border"],
        )
        container.pack(fill="both", expand=True, padx=20, pady=20)

        ctk.CTkLabel(
            container,
            text="Bem-vindo ao LojaLock",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(anchor="w", padx=24, pady=(16, 2))

        ctk.CTkLabel(
            container,
            text="Crie sua Senha Mestra. Depois disso, o painel ficará aberto para você bloquear apps e pastas.",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            wraplength=430,
            justify="left",
        ).pack(anchor="w", padx=24, pady=(0, 10))

        ctk.CTkLabel(container, text="Senha Mestra (mín. 6 caracteres)", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=24)
        self.pwd_entry = ctk.CTkEntry(container, show="•", height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"])
        self.pwd_entry.pack(fill="x", padx=24, pady=(3, 8))

        ctk.CTkLabel(container, text="Confirmar Senha Mestra", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=24)
        self.confirm_entry = ctk.CTkEntry(container, show="•", height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"])
        self.confirm_entry.pack(fill="x", padx=24, pady=(3, 10))

        ctk.CTkLabel(container, text="Pergunta de Segurança (caso esqueça a senha)", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=24)
        self.question_combo = ctk.CTkComboBox(
            container,
            values=SECURITY_QUESTIONS,
            height=34,
            fg_color=PALETTE["bg"],
            border_color=PALETTE["border"],
            button_color=PALETTE["surface_alt"],
        )
        self.question_combo.set(SECURITY_QUESTIONS[0])
        self.question_combo.pack(fill="x", padx=24, pady=(3, 8))

        ctk.CTkLabel(container, text="Resposta de Segurança", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=24)
        self.answer_entry = ctk.CTkEntry(container, height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"], placeholder_text="Digite sua resposta")
        self.answer_entry.pack(fill="x", padx=24, pady=(3, 10))

        code_box = ctk.CTkFrame(container, fg_color=PALETTE["bg"], corner_radius=8, border_width=1, border_color=PALETTE["accent"])
        code_box.pack(fill="x", padx=24, pady=(2, 10))

        ctk.CTkLabel(
            code_box,
            text="CÓDIGO DE RECUPERAÇÃO (ANOTE EM LOCAL SEGURO)",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["accent"],
        ).pack(anchor="w", padx=12, pady=(8, 2))

        code_row = ctk.CTkFrame(code_box, fg_color="transparent")
        code_row.pack(fill="x", padx=12, pady=(0, 8))

        ctk.CTkLabel(
            code_row,
            text=self.recovery_code,
            font=ctk.CTkFont(family="Consolas", size=16, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(side="left")

        ctk.CTkButton(
            code_row,
            text="Copiar",
            width=72,
            height=28,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self._copy_code,
        ).pack(side="right")

        self.saved_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            container,
            text="Anotei o código de recuperação em um local seguro.",
            variable=self.saved_var,
            text_color=PALETTE["text_muted"],
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
        ).pack(anchor="w", padx=24, pady=(4, 6))

        self.error_label = ctk.CTkLabel(container, text="", text_color=PALETTE["danger"], font=ctk.CTkFont(size=12))
        self.error_label.pack(anchor="w", padx=24, pady=(0, 4))

        self.submit_btn = ctk.CTkButton(
            container,
            text="Salvar e Abrir o LojaLock",
            height=40,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._on_submit,
        )
        self.submit_btn.pack(fill="x", padx=24, pady=(2, 16))

    def _copy_code(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.recovery_code)
        self.error_label.configure(text="Código copiado para a área de transferência.", text_color=PALETTE["success"])

    def _on_submit(self) -> None:
        if self._busy:
            return
        pwd = self.pwd_entry.get()
        confirm = self.confirm_entry.get()
        question = self.question_combo.get().strip()
        answer = self.answer_entry.get().strip()

        ok, msg = validate_password_strength(pwd)
        if not ok:
            self.error_label.configure(text=msg, text_color=PALETTE["danger"])
            return
        if pwd != confirm:
            self.error_label.configure(text="As senhas informadas não coincidem.", text_color=PALETTE["danger"])
            return
        if not question or len(answer) < 2:
            self.error_label.configure(text="Informe uma pergunta e resposta de segurança válidas.", text_color=PALETTE["danger"])
            return
        if not self.saved_var.get():
            self.error_label.configure(text="Marque a caixa confirmando que anotou o código.", text_color=PALETTE["danger"])
            return

        self._busy = True
        self.submit_btn.configure(state="disabled", text="Salvando e abrindo...")
        self.error_label.configure(text="Protegendo sua senha com criptografia segura...", text_color=PALETTE["text_muted"])

        def _work() -> None:
            self.db.setup_master_credentials(pwd, question, answer, self.recovery_code)

        def _finish(_res: Any, err: Optional[Exception]) -> None:
            if not self.winfo_exists():
                return
            if err is not None:
                self._busy = False
                self.submit_btn.configure(state="normal", text="Salvar e Abrir o LojaLock")
                self.error_label.configure(text=f"Erro ao salvar: {err}", text_color=PALETTE["danger"])
                return
            self.completed = True
            self.destroy()

        _run_in_bg(self, _work, _finish)

    def _on_cancel(self) -> None:
        if self._busy:
            return
        self.completed = False
        self.destroy()


# ==============================================================================
# Diálogo de Recuperação de Senha Mestra
# ==============================================================================
class RecoveryDialog(ctk.CTkToplevel):
    def __init__(self, parent: tk.Misc, db: Database) -> None:
        super().__init__(parent)
        self.db = db
        self.recovered = False
        self._busy = False

        self.title("LojaLock — Recuperar Senha Mestra")
        self.configure(fg_color=PALETTE["bg"])
        self.resizable(False, False)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))
        self.attributes("-topmost", True)

        self._build_ui()
        _fit_and_center_dialog(self, 460, 460)
        self.grab_set()
        self.focus_force()

    def _build_ui(self) -> None:
        card = ctk.CTkFrame(self, fg_color=PALETTE["surface"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        card.pack(fill="both", expand=True, padx=18, pady=18)

        ctk.CTkLabel(card, text="Recuperação de Acesso", font=ctk.CTkFont(size=18, weight="bold"), text_color=PALETTE["text"]).pack(anchor="w", padx=20, pady=(18, 8))

        self.mode_var = ctk.StringVar(value="Código de Recuperação")
        ctk.CTkSegmentedButton(
            card,
            values=["Código de Recuperação", "Pergunta de Segurança"],
            variable=self.mode_var,
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            command=self._on_mode_change,
        ).pack(fill="x", padx=20, pady=(0, 12))

        self.prompt_label = ctk.CTkLabel(
            card,
            text="Digite o código de recuperação (ex.: LL-XXXX-XXXX-XXXX):",
            text_color=PALETTE["text_muted"],
            wraplength=390,
            justify="left",
        )
        self.prompt_label.pack(anchor="w", padx=20)

        self.proof_entry = ctk.CTkEntry(card, height=36, fg_color=PALETTE["bg"], border_color=PALETTE["border"])
        self.proof_entry.pack(fill="x", padx=20, pady=(4, 12))

        ctk.CTkLabel(card, text="Nova Senha Mestra", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=20)
        self.new_pwd_entry = ctk.CTkEntry(card, show="•", height=36, fg_color=PALETTE["bg"], border_color=PALETTE["border"])
        self.new_pwd_entry.pack(fill="x", padx=20, pady=(4, 10))

        ctk.CTkLabel(card, text="Confirmar Nova Senha", text_color=PALETTE["text"], font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=20)
        self.confirm_pwd_entry = ctk.CTkEntry(card, show="•", height=36, fg_color=PALETTE["bg"], border_color=PALETTE["border"])
        self.confirm_pwd_entry.pack(fill="x", padx=20, pady=(4, 8))

        self.error_label = ctk.CTkLabel(card, text="", text_color=PALETTE["danger"], font=ctk.CTkFont(size=12))
        self.error_label.pack(anchor="w", padx=20, pady=(0, 8))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 18))

        ctk.CTkButton(btn_row, text="Cancelar", fg_color=PALETTE["surface_alt"], hover_color=PALETTE["border"], command=self.destroy).pack(side="left", expand=True, fill="x", padx=(0, 6))
        self.reset_btn = ctk.CTkButton(btn_row, text="Redefinir Senha", fg_color=PALETTE["accent"], hover_color=PALETTE["accent_hover"], font=ctk.CTkFont(weight="bold"), command=self._on_reset)
        self.reset_btn.pack(side="right", expand=True, fill="x", padx=(6, 0))

    def _on_mode_change(self, value: str) -> None:
        self.proof_entry.delete(0, "end")
        self.error_label.configure(text="")
        if value == "Código de Recuperação":
            self.prompt_label.configure(text="Digite o código de recuperação (ex.: LL-XXXX-XXXX-XXXX):")
        else:
            q = self.db.get_security_question() or "Pergunta de segurança não cadastrada."
            self.prompt_label.configure(text=f"Pergunta: {q}")

    def _on_reset(self) -> None:
        if self._busy:
            return
        proof = self.proof_entry.get().strip()
        new_pwd = self.new_pwd_entry.get()
        confirm = self.confirm_pwd_entry.get()
        mode = self.mode_var.get()

        ok_pwd, msg = validate_password_strength(new_pwd)
        if not ok_pwd:
            self.error_label.configure(text=msg)
            return
        if new_pwd != confirm:
            self.error_label.configure(text="As senhas não coincidem.")
            return

        self._busy = True
        self.reset_btn.configure(state="disabled", text="Verificando...")

        def _work() -> bool:
            valid = (
                self.db.verify_recovery_code(proof)
                if mode == "Código de Recuperação"
                else self.db.verify_security_answer(proof)
            )
            if valid:
                self.db.update_master_password(new_pwd)
            return valid

        def _done(valid: Any, err: Optional[Exception]) -> None:
            if not self.winfo_exists():
                return
            self._busy = False
            if err is not None:
                self.reset_btn.configure(state="normal", text="Redefinir Senha")
                self.error_label.configure(text=f"Erro ao verificar: {err}")
                return
            if not valid:
                self.reset_btn.configure(state="normal", text="Redefinir Senha")
                self.error_label.configure(
                    text="Código de recuperação inválido." if mode == "Código de Recuperação" else "Resposta incorreta."
                )
                return
            self.recovered = True
            messagebox.showinfo("LojaLock", "Senha mestra redefinida com sucesso!", parent=self)
            self.destroy()

        _run_in_bg(self, _work, _done)


# ==============================================================================
# Diálogo de Senha Mestra
# ==============================================================================
class PasswordPromptDialog(ctk.CTkToplevel):
    """Solicita a Senha Mestra sem congelar a tela durante verificação bcrypt."""

    def __init__(
        self,
        parent: tk.Misc,
        db: Database,
        title: str = "Autenticação Necessária",
        subtitle: str = "Digite a Senha Mestra para continuar:",
    ) -> None:
        super().__init__(parent)
        self.db = db
        self.authenticated = False
        self._busy = False

        self.title(f"LojaLock — {title}")
        self.configure(fg_color=PALETTE["bg"])
        self.resizable(False, False)
        _center_window(self, 410, 290)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))
        self.attributes("-topmost", True)

        card = ctk.CTkFrame(self, fg_color=PALETTE["surface"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        card.pack(fill="both", expand=True, padx=16, pady=16)

        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=16, weight="bold"), text_color=PALETTE["text"]).pack(anchor="w", padx=18, pady=(16, 4))
        ctk.CTkLabel(card, text=subtitle, font=ctk.CTkFont(size=12), text_color=PALETTE["text_muted"], wraplength=340, justify="left").pack(anchor="w", padx=18, pady=(0, 10))

        self.pwd_entry = ctk.CTkEntry(card, show="•", height=36, fg_color=PALETTE["bg"], border_color=PALETTE["border"], placeholder_text="Senha Mestra")
        self.pwd_entry.pack(fill="x", padx=18, pady=(0, 6))
        self.pwd_entry.bind("<Return>", lambda _e: self._verify())

        self.error_label = ctk.CTkLabel(card, text="", text_color=PALETTE["danger"], font=ctk.CTkFont(size=12))
        self.error_label.pack(anchor="w", padx=18, pady=(0, 6))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(0, 8))

        ctk.CTkButton(btn_row, text="Cancelar", fg_color=PALETTE["surface_alt"], hover_color=PALETTE["border"], command=self.destroy).pack(side="left", expand=True, fill="x", padx=(0, 6))
        self.ok_btn = ctk.CTkButton(btn_row, text="Confirmar", fg_color=PALETTE["accent"], hover_color=PALETTE["accent_hover"], font=ctk.CTkFont(weight="bold"), command=self._verify)
        self.ok_btn.pack(side="right", expand=True, fill="x", padx=(6, 0))

        ctk.CTkButton(
            card,
            text="Esqueci a senha",
            height=24,
            fg_color="transparent",
            hover_color=PALETTE["surface_alt"],
            text_color=PALETTE["blue"],
            font=ctk.CTkFont(size=12, underline=True),
            command=self._open_recovery,
        ).pack(pady=(0, 10))

        self.grab_set()
        self.after(50, self.pwd_entry.focus_force)

    def _verify(self) -> None:
        if self._busy:
            return
        pwd = self.pwd_entry.get()
        if not pwd:
            self.error_label.configure(text="Digite sua senha mestra.")
            return

        self._busy = True
        self.ok_btn.configure(state="disabled", text="Verificando...")
        self.error_label.configure(text="")

        def _work() -> bool:
            return self.db.verify_master_password(pwd)

        def _done(ok: Any, err: Optional[Exception]) -> None:
            if not self.winfo_exists():
                return
            self._busy = False
            if err is not None:
                self.ok_btn.configure(state="normal", text="Confirmar")
                self.error_label.configure(text=f"Erro ao verificar senha: {err}")
                return
            if ok:
                self.authenticated = True
                self.destroy()
            else:
                self.ok_btn.configure(state="normal", text="Confirmar")
                self.error_label.configure(text="Senha mestra incorreta.")
                self.pwd_entry.delete(0, "end")
                self.pwd_entry.focus_force()

        _run_in_bg(self, _work, _done)

    def _open_recovery(self) -> None:
        rec = RecoveryDialog(self, self.db)
        self.wait_window(rec)
        if rec.recovered:
            self.authenticated = True
            self.destroy()


# ==============================================================================
# Pop-up imediato de Aplicativo Bloqueado
# ==============================================================================
class BlockedAppPopup(ctk.CTkToplevel):
    """Exibido em primeiro plano quando um app bloqueado (ou subprocesso) é aberto."""

    def __init__(
        self,
        parent: tk.Misc,
        db: Database,
        monitor: AppLockerMonitor,
        app_info: dict[str, str],
        on_unlocked: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent)
        self.db = db
        self.monitor = monitor
        self.app_info = app_info
        self.on_unlocked = on_unlocked
        self._busy = False

        self.title("LojaLock — Aplicativo Bloqueado")
        self.configure(fg_color=PALETTE["bg"])
        self.resizable(False, False)
        _center_window(self, 450, 340)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))
        self.attributes("-topmost", True)

        card = ctk.CTkFrame(self, fg_color=PALETTE["surface"], corner_radius=12, border_width=2, border_color=PALETTE["accent"])
        card.pack(fill="both", expand=True, padx=16, pady=16)

        ctk.CTkLabel(
            card,
            text="ACESSO BLOQUEADO",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PALETTE["accent"],
        ).pack(anchor="w", padx=20, pady=(16, 2))

        ctk.CTkLabel(
            card,
            text=app_info.get("name", "Aplicativo Protegido"),
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(anchor="w", padx=20)

        ctk.CTkLabel(
            card,
            text="Este programa está protegido. Digite a Senha Mestra para liberar o uso:",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            wraplength=380,
            justify="left",
        ).pack(anchor="w", padx=20, pady=(4, 12))

        self.pwd_entry = ctk.CTkEntry(
            card,
            show="•",
            height=38,
            fg_color=PALETTE["bg"],
            border_color=PALETTE["border"],
            placeholder_text="Senha Mestra",
        )
        self.pwd_entry.pack(fill="x", padx=20, pady=(0, 6))
        self.pwd_entry.bind("<Return>", lambda _e: self._unlock("until_close"))

        self.error_label = ctk.CTkLabel(card, text="", text_color=PALETTE["danger"], font=ctk.CTkFont(size=12))
        self.error_label.pack(anchor="w", padx=20, pady=(0, 8))

        row1 = ctk.CTkFrame(card, fg_color="transparent")
        row1.pack(fill="x", padx=20, pady=(0, 8))

        self.btn_15 = ctk.CTkButton(
            row1,
            text="Liberar por 15 min",
            height=36,
            fg_color=PALETTE["blue"],
            hover_color=PALETTE["blue_hover"],
            font=ctk.CTkFont(weight="bold"),
            command=lambda: self._unlock("timed"),
        )
        self.btn_15.pack(side="left", expand=True, fill="x", padx=(0, 6))

        self.btn_close = ctk.CTkButton(
            row1,
            text="Liberar até fechar",
            height=36,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(weight="bold"),
            command=lambda: self._unlock("until_close"),
        )
        self.btn_close.pack(side="right", expand=True, fill="x", padx=(6, 0))

        ctk.CTkButton(
            card,
            text="Cancelar",
            height=30,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self.destroy,
        ).pack(fill="x", padx=20, pady=(0, 14))

        self.lift()
        self.after(60, self.pwd_entry.focus_force)

    def _unlock(self, mode: str) -> None:
        if self._busy:
            return
        pwd = self.pwd_entry.get()
        if not pwd:
            self.error_label.configure(text="Digite a senha mestra.")
            return

        self._busy = True
        self.btn_15.configure(state="disabled")
        self.btn_close.configure(state="disabled")

        def _work() -> bool:
            return self.db.verify_master_password(pwd)

        def _done(ok: Any, err: Optional[Exception]) -> None:
            if not self.winfo_exists():
                return
            self._busy = False
            if err is not None:
                self.btn_15.configure(state="normal")
                self.btn_close.configure(state="normal")
                self.error_label.configure(text=f"Erro ao verificar senha: {err}")
                return
            if not ok:
                self.btn_15.configure(state="normal")
                self.btn_close.configure(state="normal")
                self.error_label.configure(text="Senha mestra incorreta.")
                self.pwd_entry.delete(0, "end")
                self.pwd_entry.focus_force()
                return

            if mode == "timed":
                self.monitor.unlock_app_for_minutes(self.app_info, minutes=15)
            else:
                self.monitor.unlock_app_until_close(self.app_info)

            if self.on_unlocked:
                self.on_unlocked()

            launch_application(
                self.app_info["exe_path"],
                self.app_info.get("shortcut_path", ""),
            )
            self.destroy()

        _run_in_bg(self, _work, _done)


# ==============================================================================
# Seletor Simples por Ícone (Área de Trabalho, Menu Iniciar, Abertos Agora)
# ==============================================================================
class IconPickerDialog(ctk.CTkToplevel):
    """
    Permite ao usuário leigo escolher um aplicativo pelo próprio ÍCONE da Área de
    Trabalho ou Menu Iniciar, sem precisar saber onde o .exe ou subprocessos ficam.
    Toda a varredura acontece em thread daemon para a janela abrir instantaneamente.
    """

    def __init__(
        self,
        parent: tk.Misc,
        on_select: Callable[[ResolvedShortcut], None],
    ) -> None:
        super().__init__(parent)
        self.on_select = on_select
        self._shortcuts: list[ResolvedShortcut] = []
        self._running: list[dict[str, str]] = []
        self._loading = True

        self.title("LojaLock — Escolher Ícone ou Aplicativo")
        self.configure(fg_color=PALETTE["bg"])
        _center_window(self, 680, 520)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))
        self.attributes("-topmost", True)

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=18, pady=(16, 8))

        title_row = ctk.CTkFrame(top, fg_color="transparent")
        title_row.pack(fill="x")

        ctk.CTkLabel(
            title_row,
            text="Escolha o ícone que você quer bloquear",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(side="left")

        ctk.CTkButton(
            title_row,
            text="Procurar arquivo...",
            height=30,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self._browse_file,
        ).pack(side="right")

        ctk.CTkLabel(
            top,
            text="Ao selecionar um app, o LojaLock bloqueia o ícone e todos os seus subprocessos/arquivos associados automaticamente.",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            wraplength=630,
            justify="left",
        ).pack(anchor="w", pady=(3, 10))

        self.filter_var = ctk.StringVar(value="Área de Trabalho")
        self.filter_bar = ctk.CTkSegmentedButton(
            top,
            values=["Área de Trabalho", "Menu Iniciar", "Abertos Agora"],
            variable=self.filter_var,
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            command=lambda _v: self._render_list(),
        )
        self.filter_bar.pack(fill="x", pady=(0, 8))

        self.search_entry = ctk.CTkEntry(
            top,
            height=34,
            fg_color=PALETTE["surface"],
            border_color=PALETTE["border"],
            placeholder_text="Buscar pelo nome (ex.: Codex, Chrome, WhatsApp, R)...",
        )
        self.search_entry.pack(fill="x")
        self.search_entry.bind("<KeyRelease>", lambda _e: self._render_list())

        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color=PALETTE["surface"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.scroll.pack(fill="both", expand=True, padx=18, pady=(6, 16))

        self._render_loading()
        self.grab_set()
        self.focus_force()

        def _work() -> tuple[list[ResolvedShortcut], list[dict[str, str]]]:
            return discover_desktop_and_start_shortcuts(), discover_running_apps()

        def _apply(res: Any, _err: Optional[Exception]) -> None:
            if not self.winfo_exists():
                return
            if res is not None:
                self._shortcuts, self._running = res
            self._loading = False
            self._render_list()

        _run_in_bg(self, _work, _apply)

    def _render_loading(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()
        ctk.CTkLabel(
            self.scroll,
            text="Procurando os ícones da sua Área de Trabalho...",
            text_color=PALETTE["text_muted"],
            font=ctk.CTkFont(size=13),
        ).pack(pady=40)

    def _render_list(self) -> None:
        if self._loading:
            self._render_loading()
            return
        for child in self.scroll.winfo_children():
            child.destroy()

        query = self.search_entry.get().strip().lower()
        tab = self.filter_var.get()

        items: list[ResolvedShortcut] = []
        if tab in ("Área de Trabalho", "Menu Iniciar"):
            for sc in self._shortcuts:
                if sc.source != tab:
                    continue
                if query and query not in sc.name.lower() and query not in sc.target_path.lower():
                    continue
                items.append(sc)
        else:
            for r in self._running:
                if query and query not in r["name"].lower() and query not in r["exe_path"].lower():
                    continue
                app_root = infer_app_root(r["exe_path"])
                items.append(
                    ResolvedShortcut(
                        name=r["name"],
                        shortcut_path="",
                        target_path=r["exe_path"],
                        arguments="",
                        app_root=app_root,
                        kind="app",
                        source="Abertos Agora",
                        scope_label=(
                            "App + todos os subprocessos na pasta"
                            if app_root
                            else "Somente este programa"
                        ),
                    )
                )

        if not items:
            empty_msg = (
                "Nenhum ícone encontrado com esse nome."
                if query
                else f"Nenhum item encontrado em '{tab}'. Use 'Procurar arquivo...' acima."
            )
            ctk.CTkLabel(self.scroll, text=empty_msg, text_color=PALETTE["text_muted"]).pack(pady=36)
            return

        # Limita renderização simultânea para manter scroll super leve
        for sc in items[:80]:
            row = ctk.CTkFrame(self.scroll, fg_color=PALETTE["surface_alt"], corner_radius=8)
            row.pack(fill="x", padx=6, pady=4)

            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True, padx=12, pady=8)

            badge = "📁 Pasta" if sc.kind == "folder" else "🧩 App"
            ctk.CTkLabel(
                info,
                text=f"{badge}  ·  {sc.name}",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=PALETTE["text"],
                anchor="w",
            ).pack(fill="x")

            ctk.CTkLabel(
                info,
                text=sc.scope_label,
                font=ctk.CTkFont(size=11),
                text_color=PALETTE["success"] if sc.kind == "folder" or sc.app_root else PALETTE["text_muted"],
                anchor="w",
            ).pack(fill="x")

            ctk.CTkButton(
                row,
                text="Bloquear",
                width=92,
                height=30,
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                font=ctk.CTkFont(weight="bold"),
                command=lambda item=sc: self._pick(item),
            ).pack(side="right", padx=10)

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Selecionar Ícone (.lnk) ou Programa (.exe)",
            filetypes=[
                ("Ícones e Programas", "*.lnk *.exe"),
                ("Atalhos da Área de Trabalho", "*.lnk"),
                ("Aplicativos Windows", "*.exe"),
                ("Todos os arquivos", "*.*"),
            ],
        )
        if not path:
            return
        resolved = resolve_any_selection(path)
        if not resolved:
            messagebox.showwarning(
                "LojaLock",
                "Não foi possível identificar um programa ou pasta a partir desse arquivo.",
                parent=self,
            )
            return
        self._pick(resolved)

    def _pick(self, item: ResolvedShortcut) -> None:
        self.on_select(item)
        self.destroy()


# ==============================================================================
# Janela Principal (Cleanroom Dark Mode, ultraleve)
# ==============================================================================
class LojaLockApp(ctk.CTk):
    """Painel principal do LojaLock com zero travamentos na UI."""

    def __init__(
        self,
        db: Database,
        monitor: AppLockerMonitor,
        start_minimized: bool = False,
        on_exit_cleanup: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")

        self.db = db
        self.monitor = monitor
        self.start_minimized = start_minimized
        self.on_exit_cleanup = on_exit_cleanup
        self.tray: Optional[TrayController] = None

        self._active_popups: set[str] = set()
        self._is_panel_visible = False
        self._ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()

        # Mapas de widgets para atualização incremental (zero destroy/rebuild em loop)
        self._app_rows: dict[int, dict[str, Any]] = {}
        self._app_empty_label: Optional[ctk.CTkLabel] = None
        self._folder_rows: dict[int, dict[str, Any]] = {}
        self._folder_empty_label: Optional[ctk.CTkLabel] = None

        self.title("LojaLock — Painel de Controle")
        self.configure(fg_color=PALETTE["bg"])
        self.minsize(820, 560)
        _center_window(self, 920, 620)
        _apply_window_icon(self)
        self.after(250, lambda: _apply_window_icon(self))

        # Ao clicar no X, explica claramente em vez de sumir silenciosamente
        self.protocol("WM_DELETE_WINDOW", self._on_close_button)

        self._build_layout()
        self._refresh_all_views()

        # Processa callbacks de background threads e atualiza apenas status de desbloqueio
        self.after(60, self._drain_ui_queue)
        self.after(4000, self._periodic_status_tick)

        # Carrega status do agendamento de inicialização em background (sem travar abertura)
        self._load_startup_state_async()

    def attach_tray(self, tray: TrayController) -> None:
        self.tray = tray

    def _post_ui(self, fn: Callable[[], None]) -> None:
        self._ui_queue.put(fn)

    def _drain_ui_queue(self) -> None:
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                pass
        if self.winfo_exists():
            self.after(60, self._drain_ui_queue)

    # ------------------------------------------------------------------
    # Ciclo de inicialização e visibilidade
    # ------------------------------------------------------------------
    def run_startup_flow(self) -> bool:
        self.withdraw()
        if not self.db.is_initialized():
            setup = SetupDialog(self, self.db)
            self.wait_window(setup)
            if not setup.completed:
                return False
            self._show_panel_direct()
            self.hint_label.configure(
                text="✓ Senha salva! Clique em '+ Bloquear Ícone / App' para escolher um programa da Área de Trabalho."
            )
            return True

        if self.start_minimized:
            self._is_panel_visible = False
            return True

        if self._require_password("Acesso ao Painel", "Informe a Senha Mestra para abrir o LojaLock:"):
            self._show_panel_direct()
            return True
        return False

    def request_open_panel_from_tray(self) -> None:
        self._post_ui(self._open_panel_authenticated)

    def request_lock_all_from_tray(self) -> None:
        self._post_ui(self._lock_all_now)

    def request_toggle_protection_from_tray(self) -> None:
        self._post_ui(self._toggle_protection)

    def request_exit_from_tray(self) -> None:
        self._post_ui(self._exit_authenticated)

    def notify_app_blocked_from_monitor(self, app_info: dict[str, str]) -> None:
        self._post_ui(lambda: self._show_blocked_popup(app_info))

    def _show_blocked_popup(self, app_info: dict[str, str]) -> None:
        key = (app_info.get("app_root") or app_info.get("exe_path", "")).lower()
        if key in self._active_popups:
            return
        self._active_popups.add(key)

        popup = BlockedAppPopup(
            self,
            self.db,
            self.monitor,
            app_info,
            on_unlocked=self._update_app_statuses_only,
        )

        def _on_close(_event=None) -> None:
            self._active_popups.discard(key)

        popup.bind("<Destroy>", _on_close)

    def _require_password(self, title: str, subtitle: str) -> bool:
        dlg = PasswordPromptDialog(self, self.db, title=title, subtitle=subtitle)
        self.wait_window(dlg)
        return dlg.authenticated

    def _open_panel_authenticated(self) -> None:
        if self._is_panel_visible:
            bring_tk_window_to_front(self)
            return
        if self._require_password("Abrir Painel", "Digite a Senha Mestra para acessar o LojaLock:"):
            self._show_panel_direct()

    def _show_panel_direct(self) -> None:
        self._refresh_all_views()
        self._is_panel_visible = True
        bring_tk_window_to_front(self)

    def _on_close_button(self) -> None:
        keep_bg = messagebox.askyesno(
            "LojaLock — Manter Proteção Ativa?",
            "Se você fechar esta janela, o LojaLock continuará protegendo seus apps e pastas em segundo plano.\n\n"
            "Para abrir novamente, basta dar dois cliques no atalho 'LojaLock' na Área de Trabalho.\n\n"
            "Deseja continuar protegendo em segundo plano?",
            parent=self,
        )
        if keep_bg:
            self._hide_to_tray()

    def _hide_to_tray(self) -> None:
        if self.db.get_relock_on_minimize() and self.db.is_protection_active():
            self._relock_all_unlocked_folders_async(silent=True)
        self.withdraw()
        self._is_panel_visible = False

    def _exit_authenticated(self) -> None:
        if not self._require_password(
            "Encerrar LojaLock",
            "Digite a Senha Mestra para encerrar completamente o aplicativo e parar o bloqueio:",
        ):
            return
        self.monitor.stop()
        if self.tray:
            self.tray.stop()
        if self.on_exit_cleanup:
            self.on_exit_cleanup()
        self.destroy()

    # ------------------------------------------------------------------
    # Layout Principal
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        topbar = ctk.CTkFrame(
            self,
            fg_color=PALETTE["surface"],
            height=68,
            corner_radius=0,
            border_width=1,
            border_color=PALETTE["border"],
        )
        topbar.pack(fill="x", side="top")
        topbar.pack_propagate(False)

        brand_frame = ctk.CTkFrame(topbar, fg_color="transparent")
        brand_frame.pack(side="left", padx=20)

        ctk.CTkLabel(
            brand_frame,
            text="LOJALOCK",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(side="left")

        ctk.CTkLabel(
            brand_frame,
            text="  |  Proteção Simples",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
        ).pack(side="left")

        controls = ctk.CTkFrame(topbar, fg_color="transparent")
        controls.pack(side="right", padx=20)

        self.status_badge = ctk.CTkLabel(
            controls,
            text="● PROTEÇÃO ATIVA",
            font=ctk.CTkFont(size=12, weight="bold"),
            corner_radius=6,
            padx=12,
            pady=6,
        )
        self.status_badge.pack(side="left", padx=(0, 8))

        self.toggle_prot_btn = ctk.CTkButton(
            controls,
            text="Pausar",
            width=82,
            height=34,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self._toggle_protection,
        )
        self.toggle_prot_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            controls,
            text="Bloquear Tudo",
            width=116,
            height=34,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._lock_all_now,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            controls,
            text="Esconder",
            width=86,
            height=34,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self._hide_to_tray,
        ).pack(side="left")

        self.hint_label = ctk.CTkLabel(
            self,
            text="Dica: você pode escolher qualquer ícone da Área de Trabalho sem precisar procurar subpastas.",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            anchor="w",
        )
        self.hint_label.pack(fill="x", padx=22, pady=(10, 0))

        self.tabview = ctk.CTkTabview(
            self,
            fg_color=PALETTE["bg"],
            segmented_button_fg_color=PALETTE["surface"],
            segmented_button_selected_color=PALETTE["accent"],
            segmented_button_selected_hover_color=PALETTE["accent_hover"],
            segmented_button_unselected_color=PALETTE["surface"],
            segmented_button_unselected_hover_color=PALETTE["surface_alt"],
            border_width=0,
        )
        self.tabview.pack(fill="both", expand=True, padx=20, pady=(4, 16))

        self.tab_apps = self.tabview.add("Aplicativos")
        self.tab_folders = self.tabview.add("Pastas")
        self.tab_settings = self.tabview.add("Configurações")

        self._build_apps_tab()
        self._build_folders_tab()
        self._build_settings_tab()

    # ------------------------------------------------------------------
    # Aba 1: Aplicativos (incremental, sem piscar)
    # ------------------------------------------------------------------
    def _build_apps_tab(self) -> None:
        header = ctk.CTkFrame(self.tab_apps, fg_color="transparent")
        header.pack(fill="x", pady=(6, 10))

        ctk.CTkLabel(
            header,
            text="Aplicativos Bloqueados",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(side="left")

        ctk.CTkButton(
            header,
            text="+ Bloquear Ícone / App",
            height=36,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._open_icon_picker,
        ).pack(side="right", padx=(8, 0))

        self.apps_scroll = ctk.CTkScrollableFrame(
            self.tab_apps,
            fg_color=PALETTE["surface"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.apps_scroll.pack(fill="both", expand=True)

    def _refresh_apps_list(self) -> None:
        apps = self.db.list_apps()
        current_ids = {a["id"] for a in apps}

        # Remove apenas linhas que não existem mais
        for old_id in list(self._app_rows.keys()):
            if old_id not in current_ids:
                self._app_rows.pop(old_id)["row"].destroy()

        if not apps:
            if self._app_empty_label is None:
                self._app_empty_label = ctk.CTkLabel(
                    self.apps_scroll,
                    text="Nenhum aplicativo bloqueado ainda.\nClique em '+ Bloquear Ícone / App' para selecionar um ícone da Área de Trabalho.",
                    text_color=PALETTE["text_muted"],
                    justify="center",
                    font=ctk.CTkFont(size=13),
                )
                self._app_empty_label.pack(pady=48)
            return

        if self._app_empty_label is not None:
            self._app_empty_label.destroy()
            self._app_empty_label = None

        for app in apps:
            app_id = app["id"]
            if app_id in self._app_rows:
                self._update_single_app_row(self._app_rows[app_id], app)
            else:
                self._app_rows[app_id] = self._create_app_row(app)

    def _create_app_row(self, app: dict[str, Any]) -> dict[str, Any]:
        row = ctk.CTkFrame(self.apps_scroll, fg_color=PALETTE["surface_alt"], corner_radius=8)
        row.pack(fill="x", padx=8, pady=5)

        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True, padx=12, pady=10)

        name_lbl = ctk.CTkLabel(
            info,
            text=app["name"],
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=PALETTE["text"],
            anchor="w",
        )
        name_lbl.pack(fill="x")

        scope_lbl = ctk.CTkLabel(
            info,
            text=_friendly_scope_text(app),
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            anchor="w",
        )
        scope_lbl.pack(fill="x")

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.pack(side="right", padx=12)

        status_lbl = ctk.CTkLabel(right, text="", font=ctk.CTkFont(size=11, weight="bold"), width=130)
        status_lbl.pack(side="left", padx=(0, 10))

        var = ctk.BooleanVar(value=bool(app["enabled"]))
        sw = ctk.CTkSwitch(
            right,
            text="",
            variable=var,
            width=44,
            progress_color=PALETTE["accent"],
            command=lambda a_id=app["id"], v=var: self._toggle_app(a_id, v.get()),
        )
        sw.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            right,
            text="Remover",
            width=76,
            height=28,
            fg_color=PALETTE["surface"],
            hover_color=PALETTE["danger"],
            command=lambda a_id=app["id"]: self._remove_app(a_id),
        ).pack(side="left")

        entry = {
            "row": row,
            "name_lbl": name_lbl,
            "scope_lbl": scope_lbl,
            "status_lbl": status_lbl,
            "var": var,
            "app": app,
            "last_status": None,
        }
        self._update_single_app_row(entry, app)
        return entry

    def _update_single_app_row(self, entry: dict[str, Any], app: dict[str, Any]) -> None:
        entry["app"] = app
        temp_label = self.monitor.get_unlock_status_label(app)
        if not app["enabled"]:
            st_text, st_color = "Pausado", PALETTE["paused"]
        elif temp_label:
            st_text, st_color = temp_label, PALETTE["success"]
        else:
            st_text, st_color = "🔒 Bloqueado", PALETTE["accent"]

        if entry["last_status"] != (st_text, st_color):
            entry["status_lbl"].configure(text=st_text, text_color=st_color)
            entry["last_status"] = (st_text, st_color)
        if bool(entry["var"].get()) != bool(app["enabled"]):
            entry["var"].set(bool(app["enabled"]))

    def _update_app_statuses_only(self) -> None:
        """Atualiza somente os rótulos de status (zero destruição de widgets)."""
        for entry in self._app_rows.values():
            self._update_single_app_row(entry, entry["app"])

    def _open_icon_picker(self) -> None:
        IconPickerDialog(self, on_select=self._on_shortcut_selected)

    def _on_shortcut_selected(self, item: ResolvedShortcut) -> None:
        if item.kind == "folder":
            self.tabview.set("Pastas")
            self._lock_and_add_folder_async(item.target_path)
            return

        if is_protected_system_app(item.target_path):
            messagebox.showwarning(
                "LojaLock",
                "Por segurança, não é permitido bloquear programas essenciais do Windows ou o próprio LojaLock.",
                parent=self,
            )
            return

        ok, msg = self.db.add_app(
            name=item.name,
            exe_path=item.target_path,
            app_root=item.app_root,
            shortcut_path=item.shortcut_path,
        )
        self.monitor.refresh_rules()
        self._refresh_apps_list()
        if not ok:
            messagebox.showinfo("LojaLock", msg, parent=self)
        else:
            scope = _friendly_scope_text({"app_root": item.app_root})
            self.hint_label.configure(text=f"✓ '{item.name}' bloqueado ({scope}).")

    def _toggle_app(self, app_id: int, enabled: bool) -> None:
        self.db.set_app_enabled(app_id, enabled)
        self.monitor.refresh_rules()
        self._refresh_apps_list()

    def _remove_app(self, app_id: int) -> None:
        self.db.remove_app(app_id)
        self.monitor.refresh_rules()
        self._refresh_apps_list()

    # ------------------------------------------------------------------
    # Aba 2: Pastas (icacls sempre em background + UI incremental)
    # ------------------------------------------------------------------
    def _build_folders_tab(self) -> None:
        header = ctk.CTkFrame(self.tab_folders, fg_color="transparent")
        header.pack(fill="x", pady=(6, 10))

        ctk.CTkLabel(
            header,
            text="Pastas Protegidas",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=PALETTE["text"],
        ).pack(side="left")

        ctk.CTkButton(
            header,
            text="+ Bloquear Pasta",
            height=36,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._add_folder,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            header,
            text="Bloquear Todas",
            height=34,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=lambda: self._relock_all_unlocked_folders_async(silent=False),
        ).pack(side="right")

        self.folders_scroll = ctk.CTkScrollableFrame(
            self.tab_folders,
            fg_color=PALETTE["surface"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.folders_scroll.pack(fill="both", expand=True)

    def _refresh_folders_list(self) -> None:
        folders = self.db.list_folders()
        current_ids = {f["id"] for f in folders}

        for old_id in list(self._folder_rows.keys()):
            if old_id not in current_ids:
                self._folder_rows.pop(old_id)["row"].destroy()

        if not folders:
            if self._folder_empty_label is None:
                self._folder_empty_label = ctk.CTkLabel(
                    self.folders_scroll,
                    text="Nenhuma pasta protegida ainda.\nClique em '+ Bloquear Pasta' para impedir a abertura de qualquer pasta e seu conteúdo.",
                    text_color=PALETTE["text_muted"],
                    justify="center",
                    font=ctk.CTkFont(size=13),
                )
                self._folder_empty_label.pack(pady=48)
            return

        if self._folder_empty_label is not None:
            self._folder_empty_label.destroy()
            self._folder_empty_label = None

        for folder in folders:
            fid = folder["id"]
            if fid in self._folder_rows:
                self._update_folder_row(self._folder_rows[fid], folder)
            else:
                self._folder_rows[fid] = self._create_folder_row(folder)

    def _create_folder_row(self, folder: dict[str, Any]) -> dict[str, Any]:
        row = ctk.CTkFrame(self.folders_scroll, fg_color=PALETTE["surface_alt"], corner_radius=8)
        row.pack(fill="x", padx=8, pady=5)

        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True, padx=12, pady=10)

        ctk.CTkLabel(
            info,
            text=f"📁  {folder['name']}",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=PALETTE["text"],
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            info,
            text=folder["folder_path"],
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            anchor="w",
        ).pack(fill="x")

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.pack(side="right", padx=12)

        st_lbl = ctk.CTkLabel(right, text="", font=ctk.CTkFont(size=12, weight="bold"), width=98)
        st_lbl.pack(side="left", padx=(0, 8))

        action_btn = ctk.CTkButton(right, text="", width=136, height=30)
        action_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            right,
            text="Remover",
            width=76,
            height=30,
            fg_color=PALETTE["surface"],
            hover_color=PALETTE["danger"],
            command=lambda f=folder: self._remove_folder(f),
        ).pack(side="left")

        entry = {"row": row, "st_lbl": st_lbl, "action_btn": action_btn, "folder": folder}
        self._update_folder_row(entry, folder)
        return entry

    def _update_folder_row(self, entry: dict[str, Any], folder: dict[str, Any]) -> None:
        entry["folder"] = folder
        is_locked = bool(folder["is_locked"])
        if is_locked:
            entry["st_lbl"].configure(text="🔒 Bloqueada", text_color=PALETTE["accent"])
            entry["action_btn"].configure(
                text="Abrir com Senha",
                fg_color=PALETTE["blue"],
                hover_color=PALETTE["blue_hover"],
                command=lambda f=folder: self._unlock_and_open_folder(f),
            )
        else:
            entry["st_lbl"].configure(text="🔓 Liberada", text_color=PALETTE["success"])
            entry["action_btn"].configure(
                text="Bloquear Novamente",
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                command=lambda f=folder: self._lock_single_folder(f),
            )

    def _add_folder(self) -> None:
        path = filedialog.askdirectory(parent=self, title="Selecionar Pasta para Bloquear")
        if not path:
            return
        self._lock_and_add_folder_async(path)

    def _lock_and_add_folder_async(self, path: str) -> None:
        valid, reason = validate_folder_for_lock(path)
        if not valid:
            messagebox.showwarning("LojaLock", reason, parent=self)
            return

        self.hint_label.configure(text=f"Bloqueando pasta '{os.path.basename(path)}'...")

        def _worker() -> None:
            ok_lock, lock_msg = lock_folder(path)
            if ok_lock:
                ok_db, db_msg = self.db.add_folder(path, is_locked=True)
            else:
                ok_db, db_msg = False, ""

            def _done() -> None:
                if not ok_lock:
                    self.hint_label.configure(text="Não foi possível bloquear a pasta.")
                    messagebox.showerror("LojaLock — Erro de Permissão", lock_msg, parent=self)
                    return
                if not ok_db:
                    messagebox.showinfo("LojaLock", db_msg, parent=self)
                else:
                    self.hint_label.configure(text=f"✓ Pasta '{os.path.basename(path)}' bloqueada com sucesso.")
                self._refresh_folders_list()

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _unlock_and_open_folder(self, folder: dict[str, Any]) -> None:
        if not self._require_password(
            "Desbloquear Pasta",
            f"Digite a Senha Mestra para abrir '{folder['name']}':",
        ):
            return

        self.hint_label.configure(text=f"Liberando pasta '{folder['name']}'...")

        def _worker() -> None:
            ok, msg = unlock_folder(folder["folder_path"])
            if ok:
                self.db.set_folder_locked(folder["id"], False)

            def _done() -> None:
                if not ok:
                    messagebox.showerror("LojaLock — Erro de Permissão", msg, parent=self)
                    return
                self._refresh_folders_list()
                self.hint_label.configure(text=f"✓ Pasta '{folder['name']}' liberada.")
                open_folder_in_explorer(folder["folder_path"])

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _lock_single_folder(self, folder: dict[str, Any]) -> None:
        def _worker() -> None:
            ok, msg = lock_folder(folder["folder_path"])
            if ok:
                self.db.set_folder_locked(folder["id"], True)

            def _done() -> None:
                if not ok:
                    messagebox.showerror("LojaLock — Erro de Permissão", msg, parent=self)
                    return
                self._refresh_folders_list()

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _remove_folder(self, folder: dict[str, Any]) -> None:
        if not messagebox.askyesno(
            "Remover Pasta",
            f"Deseja desbloquear e remover '{folder['name']}' da lista de proteção?",
            parent=self,
        ):
            return

        def _worker() -> None:
            if folder["is_locked"]:
                ok, msg = unlock_folder(folder["folder_path"])
                if not ok:
                    self._post_ui(
                        lambda: messagebox.showerror(
                            "LojaLock — Falha ao Desbloquear",
                            f"Não foi possível restaurar as permissões da pasta:\n{msg}",
                            parent=self,
                        )
                    )
                    return
            self.db.remove_folder(folder["id"])
            self._post_ui(self._refresh_folders_list)

        threading.Thread(target=_worker, daemon=True).start()

    def _relock_all_unlocked_folders_async(self, silent: bool = True) -> None:
        def _worker() -> None:
            errors: list[str] = []
            for folder in self.db.list_folders():
                if not folder["is_locked"]:
                    ok, msg = lock_folder(folder["folder_path"])
                    if ok:
                        self.db.set_folder_locked(folder["id"], True)
                    else:
                        errors.append(f"{folder['name']}: {msg}")

            def _done() -> None:
                self._refresh_folders_list()
                if errors and not silent:
                    messagebox.showwarning(
                        "LojaLock",
                        "Algumas pastas não puderam ser bloqueadas:\n" + "\n".join(errors),
                        parent=self,
                    )

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Aba 3: Configurações
    # ------------------------------------------------------------------
    def _build_settings_tab(self) -> None:
        scroll = ctk.CTkScrollableFrame(self.tab_settings, fg_color="transparent")
        scroll.pack(fill="both", expand=True, pady=(4, 0))

        pwd_card = ctk.CTkFrame(scroll, fg_color=PALETTE["surface"], corner_radius=10, border_width=1, border_color=PALETTE["border"])
        pwd_card.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(pwd_card, text="Alterar Senha Mestra", font=ctk.CTkFont(size=15, weight="bold"), text_color=PALETTE["text"]).pack(anchor="w", padx=18, pady=(14, 10))

        grid = ctk.CTkFrame(pwd_card, fg_color="transparent")
        grid.pack(fill="x", padx=18, pady=(0, 14))

        self.cur_pwd_entry = ctk.CTkEntry(grid, show="•", height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"], placeholder_text="Senha atual")
        self.cur_pwd_entry.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self.new_pwd_entry = ctk.CTkEntry(grid, show="•", height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"], placeholder_text="Nova senha (mín. 6)")
        self.new_pwd_entry.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self.cfm_pwd_entry = ctk.CTkEntry(grid, show="•", height=34, fg_color=PALETTE["bg"], border_color=PALETTE["border"], placeholder_text="Confirmar nova senha")
        self.cfm_pwd_entry.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self.change_pwd_btn = ctk.CTkButton(
            grid,
            text="Atualizar",
            width=110,
            height=34,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self._change_password,
        )
        self.change_pwd_btn.pack(side="right")

        sys_card = ctk.CTkFrame(scroll, fg_color=PALETTE["surface"], corner_radius=10, border_width=1, border_color=PALETTE["border"])
        sys_card.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(sys_card, text="Sistema e Comportamento", font=ctk.CTkFont(size=15, weight="bold"), text_color=PALETTE["text"]).pack(anchor="w", padx=18, pady=(14, 10))

        self.startup_var = ctk.BooleanVar(value=False)
        self.startup_switch = ctk.CTkSwitch(
            sys_card,
            text="Iniciar automaticamente com o Windows (minimizado)",
            variable=self.startup_var,
            progress_color=PALETTE["accent"],
            command=self._on_toggle_startup,
        )
        self.startup_switch.pack(anchor="w", padx=18, pady=(0, 10))

        self.relock_var = ctk.BooleanVar(value=self.db.get_relock_on_minimize())
        ctk.CTkSwitch(
            sys_card,
            text="Rebloquear pastas liberadas ao esconder o painel",
            variable=self.relock_var,
            progress_color=PALETTE["accent"],
            command=lambda: self.db.set_relock_on_minimize(self.relock_var.get()),
        ).pack(anchor="w", padx=18, pady=(0, 12))

        btn_row = ctk.CTkFrame(sys_card, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(0, 16))

        ctk.CTkButton(
            btn_row,
            text="Gerar Novo Código de Recuperação",
            height=34,
            fg_color=PALETTE["surface_alt"],
            hover_color=PALETTE["border"],
            command=self._rotate_recovery_code,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Encerrar LojaLock",
            height=34,
            fg_color=PALETTE["danger"],
            hover_color=PALETTE["danger_hover"],
            command=self._exit_authenticated,
        ).pack(side="left")

        emg_card = ctk.CTkFrame(scroll, fg_color=PALETTE["surface"], corner_radius=10, border_width=1, border_color=PALETTE["border"])
        emg_card.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(emg_card, text="Recuperação de Emergência (Pastas)", font=ctk.CTkFont(size=15, weight="bold"), text_color=PALETTE["text"]).pack(anchor="w", padx=18, pady=(14, 4))
        ctk.CTkLabel(
            emg_card,
            text="Salva um arquivo .bat em um pen drive para restaurar o acesso às suas pastas caso você desinstale o programa manualmente.",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            wraplength=760,
            justify="left",
        ).pack(anchor="w", padx=18, pady=(0, 12))

        ctk.CTkButton(
            emg_card,
            text="Exportar Script de Emergência (.bat)",
            height=36,
            fg_color=PALETTE["blue"],
            hover_color=PALETTE["blue_hover"],
            font=ctk.CTkFont(weight="bold"),
            command=self._export_emergency_script,
        ).pack(anchor="w", padx=18, pady=(0, 16))

    def _load_startup_state_async(self) -> None:
        def _worker() -> None:
            enabled = is_startup_enabled()
            self._post_ui(lambda: self.startup_var.set(enabled))

        threading.Thread(target=_worker, daemon=True).start()

    def _change_password(self) -> None:
        cur = self.cur_pwd_entry.get()
        new = self.new_pwd_entry.get()
        cfm = self.cfm_pwd_entry.get()

        ok, msg = validate_password_strength(new)
        if not ok:
            messagebox.showwarning("LojaLock", msg, parent=self)
            return
        if new != cfm:
            messagebox.showwarning("LojaLock", "A confirmação da nova senha não coincide.", parent=self)
            return

        self.change_pwd_btn.configure(state="disabled", text="Salvando...")

        def _worker() -> None:
            valid = self.db.verify_master_password(cur)
            if valid:
                self.db.update_master_password(new)

            def _done() -> None:
                self.change_pwd_btn.configure(state="normal", text="Atualizar")
                if not valid:
                    messagebox.showerror("LojaLock", "Senha atual incorreta.", parent=self)
                    return
                self.cur_pwd_entry.delete(0, "end")
                self.new_pwd_entry.delete(0, "end")
                self.cfm_pwd_entry.delete(0, "end")
                messagebox.showinfo("LojaLock", "Senha mestra atualizada com sucesso.", parent=self)

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_toggle_startup(self) -> None:
        desired = self.startup_var.get()
        self.startup_switch.configure(state="disabled")

        def _worker() -> None:
            ok, msg = set_startup_enabled(desired)
            actual = desired if ok else is_startup_enabled()

            def _done() -> None:
                self.startup_switch.configure(state="normal")
                self.startup_var.set(actual)
                if not ok:
                    messagebox.showerror("LojaLock", msg, parent=self)

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _rotate_recovery_code(self) -> None:
        if not self._require_password("Gerar Novo Código", "Digite a Senha Mestra para substituir o código de recuperação atual:"):
            return
        new_code = generate_recovery_code()

        def _worker() -> None:
            self.db.update_recovery_code(new_code)

            def _done() -> None:
                self.clipboard_clear()
                self.clipboard_append(new_code)
                messagebox.showinfo(
                    "Novo Código de Recuperação",
                    f"Seu novo código de recuperação é:\n\n{new_code}\n\nEle foi copiado para a área de transferência. Anote em local seguro.",
                    parent=self,
                )

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _export_emergency_script(self) -> None:
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Salvar Script de Emergência",
            defaultextension=".bat",
            initialfile="LojaLock_Restaurar_Pastas.bat",
            filetypes=[("Script Batch Windows", "*.bat")],
        )
        if not target:
            return
        folder_paths = [f["folder_path"] for f in self.db.list_folders()]
        ok, msg = generate_emergency_restore_script(folder_paths, target)
        if ok:
            messagebox.showinfo("LojaLock", msg, parent=self)
        else:
            messagebox.showerror("LojaLock", msg, parent=self)

    # ------------------------------------------------------------------
    # Topbar e sincronização
    # ------------------------------------------------------------------
    def _toggle_protection(self) -> None:
        currently_active = self.db.is_protection_active()
        if currently_active:
            if not self._require_password("Pausar Proteção", "Digite a Senha Mestra para pausar a proteção:"):
                return
            self.db.set_protection_active(False)
        else:
            self.db.set_protection_active(True)
            self._relock_all_unlocked_folders_async(silent=True)

        self.monitor.refresh_rules()
        self._refresh_status_widgets()
        if self.tray:
            self.tray.refresh_status()

    def _lock_all_now(self) -> None:
        self.db.set_protection_active(True)
        self.monitor.refresh_rules()
        threading.Thread(target=self.monitor.lock_all_now, daemon=True).start()
        self._relock_all_unlocked_folders_async(silent=True)
        self._refresh_status_widgets()
        self._update_app_statuses_only()
        if self.tray:
            self.tray.refresh_status()

    def _refresh_status_widgets(self) -> None:
        active = self.db.is_protection_active()
        if active:
            self.status_badge.configure(
                text="● PROTEÇÃO ATIVA",
                text_color=PALETTE["success"],
                fg_color=PALETTE["success_bg"],
            )
            self.toggle_prot_btn.configure(text="Pausar")
        else:
            self.status_badge.configure(
                text="● PAUSADA",
                text_color=PALETTE["text_muted"],
                fg_color=PALETTE["paused_bg"],
            )
            self.toggle_prot_btn.configure(text="Ativar")

    def _refresh_all_views(self) -> None:
        self._refresh_status_widgets()
        self._refresh_apps_list()
        self._refresh_folders_list()

    def _periodic_status_tick(self) -> None:
        if self._is_panel_visible:
            self._update_app_statuses_only()
        if self.winfo_exists():
            self.after(4000, self._periodic_status_tick)
