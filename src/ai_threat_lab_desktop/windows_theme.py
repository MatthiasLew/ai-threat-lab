"""Use the application palette in native Windows title bars."""

import ctypes
from ctypes import wintypes

from PySide6.QtCore import QEvent, QObject
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QMainWindow

USE_IMMERSIVE_DARK_MODE = 20
CAPTION_COLOR = 35
TEXT_COLOR = 36


def colorref(color: str) -> wintypes.DWORD:
    rgb = QColor(color)
    return wintypes.DWORD(rgb.red() | (rgb.green() << 8) | (rgb.blue() << 16))


class WindowsTitleBars(QObject):
    def __init__(self, app, background: str, foreground: str) -> None:
        super().__init__(app)
        self.set_attribute = ctypes.WinDLL("dwmapi").DwmSetWindowAttribute
        self.set_attribute.argtypes = (
            wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        )
        self.set_attribute.restype = ctypes.c_long
        self.dark = wintypes.BOOL(True)
        self.background = colorref(background)
        self.foreground = colorref(foreground)
        app.installEventFilter(self)

    def eventFilter(self, widget, event) -> bool:
        if event.type() in (QEvent.Type.Show, QEvent.Type.WinIdChange) and isinstance(
            widget, (QMainWindow, QDialog),
        ) and widget.isWindow():
            window = widget.windowHandle()
            if window is not None:
                hwnd = int(window.winId())
                for attribute, value in (
                    (USE_IMMERSIVE_DARK_MODE, self.dark),
                    (CAPTION_COLOR, self.background),
                    (TEXT_COLOR, self.foreground),
                ):
                    self.set_attribute(hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value))
        return False
