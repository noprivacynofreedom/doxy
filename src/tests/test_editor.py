"""Fill in the Setup tab's forms the way a person would. Temporary folder, fake PC facts."""
import tkinter as tk
import unittest
from tkinter import ttk
from unittest import mock

from proxy_gui import editor, routing
from tests import test_startup


def walk(root, cls):
    for child in root.winfo_children():
        if isinstance(child, cls):
            yield child
        yield from walk(child, cls)


class SetupFormTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.said = []
        for name, answer in (("askokcancel", True), ("showwarning", None)):
            patch = mock.patch.object(editor.messagebox, name,
                                      lambda *a, answer=answer: (self.said.append(a[1]), answer)[1])
            patch.start()
            self.addCleanup(patch.stop)
        self.win.show_tab("setup")
        self.press(self.win.inner, "Create my setup")

    def data(self):
        return routing.load(routing.setup_path(self.win.cfg))

    def press(self, root, text):
        next(b for b in walk(root, tk.Button) if b.cget("text") == text).invoke()
        self.win.update()

    def dialog(self):
        return [d for d in self.win.winfo_children() if isinstance(d, tk.Toplevel) and d.title()][-1]

    def fill(self, dialog, values):
        boxes = [w for w in walk(dialog, tk.Widget) if isinstance(w, (tk.Entry, ttk.Combobox))]
        for box, value in zip(boxes, values):
            if value is None:
                continue
            if isinstance(box, ttk.Combobox):
                box.set(value)
            else:
                box.delete(0, "end")
                box.insert(0, value)

    def add_server(self, port):
        self.press(self.win.inner, "Add server")
        dialog = self.dialog()
        self.fill(dialog, ["Test", "http", "proxy.example.com", port])
        self.press(dialog, "Save")
        return dialog

    def test_bad_port_is_explained_and_nothing_saved(self):
        dialog = self.add_server("abc")
        self.assertTrue(dialog.winfo_exists())
        self.assertIn("Port", self.said[-1])
        self.assertEqual(len(self.data()["servers"]), 2)

    def test_add_server_chain_rule_then_pick_the_chain(self):
        self.add_server("8080")
        self.press(self.win.inner, "Add chain")
        dialog = self.dialog()
        self.fill(dialog, ["Double"])
        picker = next(walk(dialog, ttk.Combobox))
        for hop in ("HOME-DIRECT", "Test"):
            picker.set(hop)
            self.press(dialog, "Add hop")
        self.press(dialog, "Save")
        self.press(self.win.inner, "Add rule")
        dialog = self.dialog()
        self.fill(dialog, [None, "game.exe"])
        self.press(dialog, "Save")
        next(r for r in walk(self.win.inner, tk.Radiobutton) if r.cget("text") == "Double").invoke()
        saved = self.data()
        self.assertEqual(saved["chains"], [{"name": "Double", "hops": ["HOME-DIRECT", "Test"]}])
        self.assertIn("PROCESS-NAME,game.exe", saved["direct_rules"])
        self.assertEqual(saved["active"], "Double")


if __name__ == "__main__":
    unittest.main()
