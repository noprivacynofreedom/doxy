"""A Windows notification-area (tray) icon, using only the standard library.

It runs its own hidden window and message loop on a second thread. It never
touches the Doxy window itself: it only puts "show" or "exit" into a queue
that the window reads on its own thread.
"""
from __future__ import annotations

import ctypes
import queue
import sys
import threading

WM_DESTROY, WM_CLOSE, WM_NULL = 0x0002, 0x0010, 0x0000
WM_QUERYENDSESSION, WM_ENDSESSION = 0x0011, 0x0016
WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_CONTEXTMENU = 0x0202, 0x0203, 0x0205, 0x007B
WM_APP = 0x8000
WM_TRAY, WM_NEW_ICON, WM_NOTICE = WM_APP + 1, WM_APP + 2, WM_APP + 3
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_STATE, NIF_INFO = 0x01, 0x02, 0x04, 0x08, 0x10
NIS_HIDDEN = 0x01
IMAGE_ICON, LR_LOADFROMFILE = 1, 0x10
MF_STRING, MF_SEPARATOR = 0x0, 0x800
TPM_RIGHTBUTTON, TPM_RETURNCMD = 0x0002, 0x0100
MENU_OPEN, MENU_EXIT = 1, 2
CLASS_NAME = "DoxyTrayWindow"


def action_for(message: int) -> str:
    """What a mouse message on the tray icon means. Pure."""
    if message in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
        return "show"
    if message in (WM_RBUTTONUP, WM_CONTEXTMENU):
        return "menu"
    return ""


class Tray(threading.Thread):
    def __init__(self, icon_path: str, events: queue.Queue, on_session_end=None, hidden: bool = False):
        super().__init__(daemon=True)
        self.icon_path, self.events, self.hidden = str(icon_path), events, hidden
        self.on_session_end = on_session_end
        self.hwnd = None
        self.ok = False               # True only once Windows accepted the icon
        self.ready = threading.Event()
        self._notice = ("", "")
        self._icon = None

    # ----- called from the window's thread -----
    def start_and_wait(self, timeout: float = 5.0) -> bool:
        if sys.platform != "win32":
            return False
        self.start()
        self.ready.wait(timeout)
        return self.ok

    def set_icon(self, icon_path: str) -> None:
        self.icon_path = str(icon_path)
        self._post(WM_NEW_ICON)

    def notice(self, title: str, text: str) -> None:
        self._notice = (title, text)
        self._post(WM_NOTICE)

    def stop(self) -> None:
        self._post(WM_CLOSE)
        if self.is_alive():
            self.join(3)

    def _post(self, message: int) -> None:
        if self.hwnd:
            self._user.PostMessageW(self.hwnd, message, 0, 0)

    # ----- the tray thread -----
    def run(self) -> None:
        try:
            self._run()
        except (OSError, ValueError, ctypes.ArgumentError):
            self.ok = False
        finally:
            self.ready.set()

    def _run(self) -> None:
        from ctypes import wintypes as w

        LRESULT = w.LPARAM
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [("style", w.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HICON),
                        ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH), ("lpszMenuName", w.LPCWSTR),
                        ("lpszClassName", w.LPCWSTR)]

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", w.DWORD), ("Data2", w.WORD), ("Data3", w.WORD), ("Data4", w.BYTE * 8)]

        class NOTIFYICONDATA(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                        ("uCallbackMessage", w.UINT), ("hIcon", w.HICON), ("szTip", w.WCHAR * 128),
                        ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                        ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                        ("guidItem", GUID), ("hBalloonIcon", w.HICON)]

        user = self._user = ctypes.WinDLL("user32", use_last_error=True)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)

        def declare(function, restype, *argtypes):
            function.restype, function.argtypes = restype, list(argtypes)

        declare(kernel.GetModuleHandleW, w.HMODULE, w.LPCWSTR)
        declare(user.DefWindowProcW, LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
        declare(user.RegisterClassW, w.ATOM, ctypes.POINTER(WNDCLASS))
        declare(user.UnregisterClassW, w.BOOL, w.LPCWSTR, w.HINSTANCE)
        declare(user.CreateWindowExW, w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
        declare(user.DestroyWindow, w.BOOL, w.HWND)
        declare(user.PostMessageW, w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
        declare(user.PostQuitMessage, None, ctypes.c_int)
        declare(user.GetMessageW, w.BOOL, ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT)
        declare(user.TranslateMessage, w.BOOL, ctypes.POINTER(w.MSG))
        declare(user.DispatchMessageW, LRESULT, ctypes.POINTER(w.MSG))
        declare(user.RegisterWindowMessageW, w.UINT, w.LPCWSTR)
        declare(user.LoadImageW, w.HANDLE, w.HINSTANCE, w.LPCWSTR, w.UINT, ctypes.c_int, ctypes.c_int, w.UINT)
        declare(user.DestroyIcon, w.BOOL, w.HICON)
        declare(user.GetSystemMetrics, ctypes.c_int, ctypes.c_int)
        declare(user.CreatePopupMenu, w.HMENU)
        declare(user.AppendMenuW, w.BOOL, w.HMENU, w.UINT, ctypes.c_size_t, w.LPCWSTR)
        declare(user.SetMenuDefaultItem, w.BOOL, w.HMENU, w.UINT, w.UINT)
        declare(user.DestroyMenu, w.BOOL, w.HMENU)
        declare(user.GetCursorPos, w.BOOL, ctypes.POINTER(w.POINT))
        declare(user.SetForegroundWindow, w.BOOL, w.HWND)
        declare(user.TrackPopupMenu, ctypes.c_int, w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int,
                ctypes.c_int, w.HWND, ctypes.c_void_p)
        declare(shell.Shell_NotifyIconW, w.BOOL, w.DWORD, ctypes.POINTER(NOTIFYICONDATA))

        def load_icon():
            size = user.GetSystemMetrics(49)  # small icon width at the current scaling
            old, self._icon = self._icon, user.LoadImageW(None, self.icon_path, IMAGE_ICON, size, size,
                                                          LR_LOADFROMFILE)
            if old:
                user.DestroyIcon(old)
            return self._icon

        def data(flags: int) -> NOTIFYICONDATA:
            info = NOTIFYICONDATA()
            info.cbSize, info.hWnd, info.uID, info.uFlags = ctypes.sizeof(NOTIFYICONDATA), self.hwnd, 1, flags
            info.uCallbackMessage, info.hIcon, info.szTip = WM_TRAY, self._icon, "Doxy"
            return info

        def add() -> bool:
            info = data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
            if self.hidden:  # used by tests: registered with Windows but never shown
                info.uFlags |= NIF_STATE
                info.dwState = info.dwStateMask = NIS_HIDDEN
            return bool(shell.Shell_NotifyIconW(NIM_ADD, ctypes.byref(info)))

        def menu():
            handle = user.CreatePopupMenu()
            user.AppendMenuW(handle, MF_STRING, MENU_OPEN, "Open Doxy")
            user.AppendMenuW(handle, MF_SEPARATOR, 0, None)
            user.AppendMenuW(handle, MF_STRING, MENU_EXIT, "Quit Doxy (stops everything)")
            user.SetMenuDefaultItem(handle, MENU_OPEN, 0)
            point = w.POINT()
            user.GetCursorPos(ctypes.byref(point))
            user.SetForegroundWindow(self.hwnd)  # so the menu closes when you click elsewhere
            chosen = user.TrackPopupMenu(handle, TPM_RIGHTBUTTON | TPM_RETURNCMD, point.x, point.y,
                                         0, self.hwnd, None)
            user.PostMessageW(self.hwnd, WM_NULL, 0, 0)
            user.DestroyMenu(handle)
            if chosen:
                self.events.put("show" if chosen == MENU_OPEN else "exit")

        taskbar_restarted = user.RegisterWindowMessageW("TaskbarCreated")

        def handle_message(hwnd, message, wparam, lparam):
            if message == WM_TRAY:
                action = action_for(lparam & 0xFFFF)
                if action == "show":
                    self.events.put("show")
                elif action == "menu":
                    menu()
                return 0
            if message == taskbar_restarted:
                add()  # Explorer restarted and forgot every tray icon
                return 0
            if message == WM_NEW_ICON:
                load_icon()
                shell.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data(NIF_ICON)))
                return 0
            if message == WM_NOTICE:
                info = data(NIF_INFO)
                info.szInfoTitle, info.szInfo = self._notice[0][:63], self._notice[1][:255]
                shell.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(info))
                return 0
            if message == WM_QUERYENDSESSION:
                return 1
            if message == WM_ENDSESSION:
                if wparam and self.on_session_end:
                    self.on_session_end()  # sign-out or shutdown: tidy up right now
                return 0
            if message == WM_CLOSE:
                shell.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data(0)))
                user.DestroyWindow(hwnd)
                return 0
            if message == WM_DESTROY:
                user.PostQuitMessage(0)
                return 0
            return user.DefWindowProcW(hwnd, message, wparam, lparam)

        procedure = WNDPROC(handle_message)  # kept alive for as long as the loop runs
        instance = kernel.GetModuleHandleW(None)
        name = f"{CLASS_NAME}-{id(self)}"
        window_class = WNDCLASS(lpfnWndProc=procedure, hInstance=instance, lpszClassName=name)
        if not user.RegisterClassW(ctypes.byref(window_class)):
            return
        # A real top-level window that is never shown, so it receives broadcasts.
        self.hwnd = user.CreateWindowExW(0, name, "Doxy tray", 0, 0, 0, 0, 0, None, None, instance, None)
        if not self.hwnd:
            return
        self.ok = bool(load_icon()) and add()
        self.ready.set()
        message = w.MSG()
        if not self.ok:
            user.DestroyWindow(self.hwnd)
        while user.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user.TranslateMessage(ctypes.byref(message))
            user.DispatchMessageW(ctypes.byref(message))
        self.hwnd = None
        if self._icon:
            user.DestroyIcon(self._icon)
        user.UnregisterClassW(name, instance)
