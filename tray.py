"""
Controlador do ícone na Bandeja do Sistema (System Tray) usando pystray e Pillow.

Todas as ações sensíveis (abrir painel, pausar proteção, sair) disparam callbacks
que exigem a Senha Mestra na interface principal.
"""

from __future__ import annotations

import threading
from typing import Callable, Optional

import pystray
from PIL import Image, ImageDraw


def _create_tray_icon_image(protection_active: bool) -> Image.Image:
    """
    Gera programaticamente um ícone de cadeado 64x64 limpo e de alto contraste
    para a bandeja do sistema (laranja/verde quando ativo, cinza quando pausado).
    """
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    bg_color = (24, 28, 36, 255)
    accent = (249, 115, 22, 255) if protection_active else (100, 116, 139, 255)
    status_dot = (16, 185, 129, 255) if protection_active else (148, 163, 184, 255)

    # Fundo circular escuro
    draw.rounded_rectangle((4, 4, 60, 60), radius=14, fill=bg_color, outline=accent, width=3)

    # Arco do cadeado
    draw.arc((21, 13, 43, 35), start=180, end=0, fill=(241, 245, 249, 255), width=4)

    # Corpo do cadeado
    draw.rounded_rectangle((17, 27, 47, 49), radius=5, fill=accent)

    # Fechadura central
    draw.ellipse((29, 34, 35, 40), fill=bg_color)
    draw.rectangle((31, 38, 33, 44), fill=bg_color)

    # Indicador de status no canto superior direito
    draw.ellipse((46, 8, 56, 18), fill=status_dot, outline=bg_color, width=2)

    return img


class TrayController:
    """Gerencia o ícone e o menu de contexto na Bandeja do Sistema."""

    def __init__(
        self,
        is_protection_active: Callable[[], bool],
        on_open_panel: Callable[[], None],
        on_lock_all_now: Callable[[], None],
        on_toggle_protection: Callable[[], None],
        on_request_exit: Callable[[], None],
    ) -> None:
        self._is_protection_active = is_protection_active
        self._on_open_panel = on_open_panel
        self._on_lock_all_now = on_lock_all_now
        self._on_toggle_protection = on_toggle_protection
        self._on_request_exit = on_request_exit

        self._icon: Optional[pystray.Icon] = None
        self._thread: Optional[threading.Thread] = None

    def _build_menu(self) -> pystray.Menu:
        return pystray.Menu(
            pystray.MenuItem(
                "Abrir Painel (Requer Senha)",
                lambda icon, item: self._on_open_panel(),
                default=True,
            ),
            pystray.MenuItem(
                "Bloquear Tudo Agora",
                lambda icon, item: self._on_lock_all_now(),
            ),
            pystray.MenuItem(
                lambda item: (
                    "Pausar Proteção (Requer Senha)"
                    if self._is_protection_active()
                    else "Retomar Proteção"
                ),
                lambda icon, item: self._on_toggle_protection(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Sair do LojaLock (Requer Senha)",
                lambda icon, item: self._on_request_exit(),
            ),
        )

    def start(self) -> None:
        """Inicia o ícone da bandeja em uma thread daemon dedicada."""
        if self._icon is not None:
            return

        active = self._is_protection_active()
        self._icon = pystray.Icon(
            name="LojaLock",
            icon=_create_tray_icon_image(active),
            title="LojaLock — Proteção Ativa" if active else "LojaLock — Pausado",
            menu=self._build_menu(),
        )
        self._thread = threading.Thread(
            target=self._icon.run,
            name="LojaLock-SystemTray",
            daemon=True,
        )
        self._thread.start()

    def refresh_status(self) -> None:
        """Atualiza cor do ícone, tooltip e rótulo do menu conforme status atual."""
        if not self._icon:
            return
        try:
            active = self._is_protection_active()
            self._icon.icon = _create_tray_icon_image(active)
            self._icon.title = (
                "LojaLock — Proteção Ativa" if active else "LojaLock — Pausado"
            )
            self._icon.update_menu()
        except Exception:
            pass

    def stop(self) -> None:
        """Remove o ícone da bandeja de forma limpa."""
        if self._icon:
            try:
                self._icon.stop()
            except Exception:
                pass
            finally:
                self._icon = None
