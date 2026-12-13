#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
密碼記錄器（本機版）

用途：記錄描述、帳號、密碼、登入位置與備註，全部存在這台電腦上，不連網。
保存：資料用主密碼加密（scrypt + AES-256-GCM）後寫入程式旁邊的「密碼資料.vault」。
      內容完全照輸入保存，區分大小寫，不會修剪空白或改掉 0 開頭。
匯出：可匯出排版好的完整表格成 Excel（.xlsx）或 CSV，一筆一列，打開就能直接看。

需要：Python 3.8 以上，以及 cryptography 套件
執行：Windows 請雙擊同資料夾的「密碼記錄器.bat」，第一次會自動安裝 cryptography。
      其他系統：  pip install cryptography   之後執行   python password_book.py
"""

import base64
import csv
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import unicodedata
import time
import zipfile
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # 啟動時會用視窗提示安裝方式
    AESGCM = None
    InvalidTag = Exception

if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
else:
    APP_DIR = Path(__file__).resolve().parent
DATA_FILE = APP_DIR / "密碼資料.vault"

AAD = b"pwbook-local-v1"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
IDLE_LOCK_MS = 5 * 60 * 1000       # 閒置 5 分鐘自動上鎖
CLIPBOARD_CLEAR_MS = 30 * 1000     # 複製密碼 30 秒後清除剪貼簿
MASK = "••••••••"

COLUMNS = [  # (欄位代號, 標題, 寬度)
    ("desc", "描述", 190),
    ("account", "帳號", 200),
    ("password", "密碼", 170),
    ("url", "登入位置", 220),
    ("note", "備註", 200),
    ("updated", "更新時間", 130),
]
EXPORT_HEAD = ["編號", "描述", "帳號", "密碼", "登入位置", "備註", "建立時間", "更新時間"]


# ───────────────────────── 資料與加密 ─────────────────────────

def _b64e(b):
    return base64.b64encode(b).decode("ascii")


def _b64d(s):
    return base64.b64decode(s.encode("ascii"))


def fmt_time(ts):
    if not ts:
        return ""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


class VaultError(Exception):
    pass


class Vault:
    """整份資料加密成一個檔案；每次存檔會保留上一版為 .bak。"""

    def __init__(self, path):
        self.path = Path(path)
        self.key = None
        self.salt = None
        self.entries = []

    def exists(self):
        return self.path.exists()

    @staticmethod
    def _derive(password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                              maxmem=256 * 1024 * 1024, dklen=32)

    def create(self, password):
        self.salt = secrets.token_bytes(16)
        self.key = self._derive(password, self.salt)
        self.entries = []
        self.save()

    def unlock(self, password):
        """主密碼正確回傳 True，錯誤回傳 False；檔案損毀則丟出 VaultError。"""
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            salt = _b64d(doc["salt"])
            nonce = _b64d(doc["nonce"])
            data = _b64d(doc["data"])
            n, r, p = int(doc.get("n", SCRYPT_N)), int(doc.get("r", SCRYPT_R)), int(doc.get("p", SCRYPT_P))
        except Exception as exc:
            raise VaultError("資料檔讀不出來或格式不對。") from exc
        if (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
            raise VaultError("資料檔的加密參數和這個版本不相容。")
        key = self._derive(password, salt, n, r, p)
        try:
            plain = AESGCM(key).decrypt(nonce, data, AAD)
        except InvalidTag:
            return False
        try:
            entries = json.loads(plain.decode("utf-8"))
        except Exception as exc:
            raise VaultError("資料檔內容損毀。") from exc
        self.entries = [e for e in entries if isinstance(e, dict)]
        self.salt, self.key = salt, key
        return True

    def save(self):
        if self.key is None:
            raise VaultError("尚未解鎖，無法存檔。")
        nonce = secrets.token_bytes(12)
        plain = json.dumps(self.entries, ensure_ascii=False).encode("utf-8")
        data = AESGCM(self.key).encrypt(nonce, plain, AAD)
        doc = {
            "format": "pwbook-local", "version": 1,
            "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": _b64e(self.salt), "nonce": _b64e(nonce), "data": _b64e(data),
        }
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        if self.path.exists():
            try:
                shutil.copy2(self.path, self.path.with_name(self.path.name + ".bak"))
            except OSError:
                pass
        os.replace(tmp, self.path)

    def check_password(self, password):
        return self.key is not None and hmac.compare_digest(self._derive(password, self.salt), self.key)

    def change_password(self, new_password):
        old = (self.salt, self.key)
        self.salt = secrets.token_bytes(16)
        self.key = self._derive(new_password, self.salt)
        try:
            self.save()
        except Exception:
            self.salt, self.key = old
            raise

    def lock(self):
        self.key = None
        self.salt = None
        self.entries = []


def sort_key(col):
    """文字欄位：不分大小寫排序，相同時大寫在前。時間欄位：依時間。"""
    if col == "updated":
        return lambda e: e.get("updated") or 0
    return lambda e: ((e.get(col) or "").casefold(), e.get(col) or "")


def export_rows(entries):
    rows = [EXPORT_HEAD]
    for i, e in enumerate(entries, start=1):
        rows.append([str(i), e.get("desc", ""), e.get("account", ""), e.get("password", ""),
                     e.get("url", ""), e.get("note", ""),
                     fmt_time(e.get("created")), fmt_time(e.get("updated"))])
    return rows


def write_csv(path, rows):
    # utf-8-sig 讓 Excel 正確顯示中文
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        csv.writer(f, quoting=csv.QUOTE_ALL).writerows(rows)


_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")


def _disp_width(text):
    """顯示寬度：中日韓全形字算 2，其餘算 1。"""
    return sum(2 if unicodedata.east_asian_width(ch) in "WFA" else 1 for ch in text)


def write_xlsx(path, rows, mono_cols=(2, 3), caps=(10, 28, 42, 42, 36, 36, 20, 20)):
    """不靠外部套件寫出排版好的 .xlsx，打開就能直接看完整內容：
    - 欄寬依內容自動調整，太長的內容自動換行並加高該列
    - 一筆資料一列，有框線、深色標題列、凍結首列、可篩選
    - 所有儲存格都是文字格式，0 開頭、全數字或像科學記號的密碼不會被 Excel 改掉
    - 帳號與密碼用等寬字型，方便分辨 0 和 O、1 和 l
    - 列印時自動縮成一頁寬（橫向）"""
    ncols = len(rows[0])

    def factor(c):  # 等寬字型比較窄，中文字型比較寬
        return 1.05 if c in mono_cols else 1.2

    widths = []
    for c in range(ncols):
        longest = 0
        for r, row in enumerate(rows):
            for line in str(row[c]).split("\n"):
                longest = max(longest, _disp_width(line) + (4 if r == 0 else 0))  # 標題列留篩選鈕的位置
        cap = caps[c] if c < len(caps) else 36  # 欄寬上限：整張表在一般螢幕上不用左右捲動
        widths.append(min(max(longest * factor(c) + 3, 8), cap))

    def lines_needed(text, c):
        usable = max(widths[c] - 3, 1)
        return sum(max(1, math.ceil(_disp_width(line) * factor(c) / usable)) for line in str(text).split("\n"))

    def cell(r, c, text, style):
        t = escape(_XML_BAD.sub("", str(text)))
        return '<c r="%s%d" t="inlineStr" s="%d"><is><t xml:space="preserve">%s</t></is></c>' % (
            chr(65 + c), r, style, t)

    last = "%s%d" % (chr(64 + ncols), len(rows))
    body = []
    for r, row in enumerate(rows, start=1):
        if r == 1:
            attrs = ' ht="26" customHeight="1"'
            cells = "".join(cell(r, c, v, 2) for c, v in enumerate(row))
        else:
            n = max(lines_needed(v, c) for c, v in enumerate(row))
            attrs = ' ht="%d" customHeight="1"' % (n * 18 + 4)
            cells = "".join(cell(r, c, v, 3 if c in mono_cols else 1) for c, v in enumerate(row))
        body.append('<row r="%d"%s>%s</row>' % (r, attrs, cells))
    cols = "".join('<col min="%d" max="%d" width="%.1f" customWidth="1"/>' % (i + 1, i + 1, w)
                   for i, w in enumerate(widths))
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    sheet = (head + '<worksheet %s><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>'
             '<dimension ref="A1:%s"/><sheetViews><sheetView workbookViewId="0">'
             '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
             '</sheetView></sheetViews><cols>%s</cols><sheetData>%s</sheetData>'
             '<autoFilter ref="A1:%s"/>'
             '<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>'
             '<pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/>'
             '</worksheet>') % (ns, last, cols, "".join(body), last)
    edge = '<%s style="thin"><color rgb="FFB8C1CC"/></%s>'
    border = "<border>" + "".join(edge % (s, s) for s in ("left", "right", "top", "bottom")) + "<diagonal/></border>"
    styles = (head + '<styleSheet %s>'
              '<fonts count="3">'
              '<font><sz val="11"/><name val="Microsoft JhengHei"/></font>'
              '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Microsoft JhengHei"/></font>'
              '<font><sz val="11"/><name val="Consolas"/></font></fonts>'
              '<fills count="3"><fill><patternFill patternType="none"/></fill>'
              '<fill><patternFill patternType="gray125"/></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FF24415F"/><bgColor indexed="64"/></patternFill></fill></fills>'
              '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>%s</borders>'
              '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
              '<cellXfs count="4">'
              '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
              '<xf numFmtId="49" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1">'
              '<alignment vertical="center" wrapText="1"/></xf>'
              '<xf numFmtId="49" fontId="1" fillId="2" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
              '<alignment horizontal="center" vertical="center"/></xf>'
              '<xf numFmtId="49" fontId="2" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1">'
              '<alignment vertical="center" wrapText="1"/></xf>'
              '</cellXfs>'
              '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
              '</styleSheet>') % (ns, border)
    workbook = (head + '<workbook %s xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<bookViews><workbookView/></bookViews>'
                '<sheets><sheet name="帳號密碼" sheetId="1" r:id="rId1"/></sheets></workbook>') % ns
    rel_ns = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
    rel_base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    wb_rels = (head + '<Relationships %s>'
               '<Relationship Id="rId1" Type="%sworksheet" Target="worksheets/sheet1.xml"/>'
               '<Relationship Id="rId2" Type="%sstyles" Target="styles.xml"/>'
               '</Relationships>') % (rel_ns, rel_base, rel_base)
    root_rels = (head + '<Relationships %s>'
                 '<Relationship Id="rId1" Type="%sofficeDocument" Target="xl/workbook.xml"/>'
                 '</Relationships>') % (rel_ns, rel_base)
    ct = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    types = (head + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="%ssheet.main+xml"/>'
             '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="%sworksheet+xml"/>'
             '<Override PartName="/xl/styles.xml" ContentType="%sstyles+xml"/>'
             '</Types>') % (ct, ct, ct)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        z.writestr("xl/styles.xml", styles)
        z.writestr("xl/worksheets/sheet1.xml", sheet)


def generate_password(length=18):
    """隨機密碼：含大寫、小寫、數字、符號，避開 0/O、1/l/I 這類容易看錯的字。"""
    sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*-_=+?"]
    chars = [secrets.choice(s) for s in sets]
    pool = "".join(sets)
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ───────────────────────── 視窗介面 ─────────────────────────

def run_gui():
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk

    if sys.platform == "win32":  # 高解析度螢幕不模糊
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    if sys.platform == "win32":
        mono_family = "Consolas"
    elif sys.platform == "darwin":
        mono_family = "Menlo"
    else:
        mono_family = "DejaVu Sans Mono"

    class EntryDialog(tk.Toplevel):
        """新增或編輯一筆。"""

        def __init__(self, parent, entry=None):
            super().__init__(parent)
            self.result = None
            self.title("編輯" if entry else "新增一筆")
            self.transient(parent)
            self.resizable(False, False)
            entry = entry or {}
            mono = (mono_family, 11)
            frm = ttk.Frame(self, padding=16)
            frm.grid(sticky="nsew")

            ttk.Label(frm, text="描述").grid(row=0, column=0, sticky="w", pady=4)
            self.desc = ttk.Entry(frm, width=44)
            self.desc.grid(row=0, column=1, columnspan=3, sticky="we", pady=4)

            ttk.Label(frm, text="帳號").grid(row=1, column=0, sticky="w", pady=4)
            self.account = ttk.Entry(frm, width=44, font=mono)
            self.account.grid(row=1, column=1, columnspan=3, sticky="we", pady=4)

            ttk.Label(frm, text="密碼").grid(row=2, column=0, sticky="w", pady=4)
            self.password = ttk.Entry(frm, width=28, font=mono, show="•")
            self.password.grid(row=2, column=1, sticky="we", pady=4)
            self.show_var = tk.BooleanVar(value=False)
            ttk.Checkbutton(frm, text="顯示", variable=self.show_var,
                            command=self._toggle).grid(row=2, column=2, padx=(8, 0))
            ttk.Button(frm, text="產生", width=6, command=self._generate).grid(row=2, column=3, padx=(8, 0))

            ttk.Label(frm, text="登入位置").grid(row=3, column=0, sticky="w", pady=4)
            self.url = ttk.Entry(frm, width=44)
            self.url.grid(row=3, column=1, columnspan=3, sticky="we", pady=4)

            ttk.Label(frm, text="備註").grid(row=4, column=0, sticky="nw", pady=4)
            self.note = tk.Text(frm, width=44, height=4, wrap="word",
                                font=tkfont.nametofont("TkDefaultFont"))
            self.note.grid(row=4, column=1, columnspan=3, sticky="we", pady=4)

            ttk.Label(frm, text="帳號和密碼會照輸入的原樣保存，區分大小寫。",
                      foreground="#666").grid(row=5, column=1, columnspan=3, sticky="w", pady=(2, 10))

            btns = ttk.Frame(frm)
            btns.grid(row=6, column=0, columnspan=4, sticky="e")
            ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
            ttk.Button(btns, text="儲存", command=self._ok).pack(side="right")

            self.desc.insert(0, entry.get("desc", ""))
            self.account.insert(0, entry.get("account", ""))
            self.password.insert(0, entry.get("password", ""))
            self.url.insert(0, entry.get("url", ""))
            self.note.insert("1.0", entry.get("note", ""))

            self.bind("<Escape>", lambda _e: self.destroy())
            for w in (self.desc, self.account, self.password, self.url):
                w.bind("<Return>", lambda _e: self._ok())
            self.desc.focus_set()
            self.grab_set()
            self.update_idletasks()
            x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 3
            self.geometry("+%d+%d" % (max(x, 0), max(y, 0)))

        def _toggle(self):
            self.password.configure(show="" if self.show_var.get() else "•")

        def _generate(self):
            self.password.delete(0, "end")
            self.password.insert(0, generate_password())
            self.show_var.set(True)
            self._toggle()

        def _ok(self):
            desc = self.desc.get().strip()
            if not desc:
                messagebox.showwarning("還缺描述", "請填寫描述，之後才找得到這一筆。", parent=self)
                self.desc.focus_set()
                return
            self.result = {
                "desc": desc,
                "account": self.account.get(),       # 不修剪、不轉換
                "password": self.password.get(),     # 不修剪、不轉換
                "url": self.url.get().strip(),
                "note": self.note.get("1.0", "end-1c").strip(),
            }
            self.destroy()

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("密碼記錄器")
            self.geometry("1120x620")
            self.minsize(820, 460)
            self.vault = Vault(DATA_FILE)
            self.sort_col = "desc"
            self.sort_rev = False
            self.idle_job = None
            self.clip_job = None
            self.clip_value = None

            for name in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont"):
                try:
                    tkfont.nametofont(name).configure(size=11)
                except tk.TclError:
                    pass
            style = ttk.Style(self)
            row_h = tkfont.nametofont("TkDefaultFont").metrics("linespace") + 12
            style.configure("Treeview", rowheight=row_h)
            style.configure("Title.TLabel", font=(tkfont.nametofont("TkDefaultFont").actual("family"), 18, "bold"))
            style.configure("Err.TLabel", foreground="#b3261e")
            style.configure("Dim.TLabel", foreground="#666666")

            self.query = tk.StringVar()
            self.show_pw = tk.BooleanVar(value=False)
            self.status = tk.StringVar()
            self.lock_err = tk.StringVar()

            self._build_lock()
            self._build_main()
            self.show_lock()

            self.bind_all("<Any-KeyPress>", self._activity, add="+")
            self.bind_all("<Any-Button>", self._activity, add="+")
            self.bind_all("<Motion>", self._activity, add="+")
            self.protocol("WM_DELETE_WINDOW", self._quit)

        # ── 上鎖畫面 ──
        def _build_lock(self):
            self.lock_frame = ttk.Frame(self, padding=40)
            box = ttk.Frame(self.lock_frame)
            box.place(relx=0.5, rely=0.42, anchor="center")
            self.lock_title = ttk.Label(box, style="Title.TLabel")
            self.lock_title.grid(row=0, column=0, columnspan=2, sticky="w")
            self.lock_lead = ttk.Label(box, style="Dim.TLabel", wraplength=420, justify="left")
            self.lock_lead.grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 16))
            ttk.Label(box, text="主密碼").grid(row=2, column=0, sticky="w", pady=4)
            self.mp1 = ttk.Entry(box, width=32, show="•", font=(mono_family, 11))
            self.mp1.grid(row=2, column=1, sticky="we", pady=4, padx=(12, 0))
            self.mp2_label = ttk.Label(box, text="再輸入一次")
            self.mp2 = ttk.Entry(box, width=32, show="•", font=(mono_family, 11))
            ttk.Label(box, textvariable=self.lock_err, style="Err.TLabel", wraplength=420,
                      justify="left").grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 6))
            self.lock_btn = ttk.Button(box, command=self._lock_submit)
            self.lock_btn.grid(row=5, column=0, columnspan=2, sticky="we", ipady=4)
            ttk.Label(box, style="Dim.TLabel", wraplength=420, justify="left",
                      text="資料只存在這台電腦，並用主密碼加密。主密碼區分大小寫，"
                           "不會被儲存，忘記就無法救回，請務必記牢。\n資料檔：%s" % DATA_FILE
                      ).grid(row=6, column=0, columnspan=2, sticky="w", pady=(18, 0))
            self.mp1.bind("<Return>", lambda _e: self._lock_submit())
            self.mp2.bind("<Return>", lambda _e: self._lock_submit())

        def show_lock(self, message=""):
            self.main_frame.pack_forget()
            first = not self.vault.exists()
            self.lock_title.configure(text="先設定一組主密碼" if first else "輸入主密碼解鎖")
            self.lock_lead.configure(
                text="主密碼用來加密你記下的每一筆帳號密碼，至少 8 個字元。" if first
                else "內容已加密保存，解鎖後才看得到。")
            self.lock_btn.configure(text="建立" if first else "解鎖")
            if first:
                self.mp2_label.grid(row=3, column=0, sticky="w", pady=4)
                self.mp2.grid(row=3, column=1, sticky="we", pady=4, padx=(12, 0))
            else:
                self.mp2_label.grid_remove()
                self.mp2.grid_remove()
            self.mp1.delete(0, "end")
            self.mp2.delete(0, "end")
            self.lock_err.set(message)
            self.lock_frame.pack(fill="both", expand=True)
            self.mp1.focus_set()

        def _lock_submit(self):
            pw = self.mp1.get()
            self.lock_err.set("")
            if not self.vault.exists():
                if len(pw) < 8:
                    self.lock_err.set("主密碼至少要 8 個字元。")
                    return
                if pw != self.mp2.get():
                    self.lock_err.set("兩次輸入的主密碼不一樣，請再確認（注意大小寫）。")
                    return
                try:
                    self.vault.create(pw)
                except Exception as exc:
                    self.lock_err.set("無法建立資料檔：%s" % exc)
                    return
            else:
                self.configure(cursor="watch")
                self.update_idletasks()
                try:
                    ok = self.vault.unlock(pw)
                except VaultError as exc:
                    self.lock_err.set("%s 可以改用同資料夾的「%s.bak」（上一次存檔的版本）還原。"
                                      % (exc, DATA_FILE.name))
                    return
                finally:
                    self.configure(cursor="")
                if not ok:
                    self.lock_err.set("主密碼不正確。請注意大小寫和輸入法。")
                    self.mp1.select_range(0, "end")
                    return
            self.mp1.delete(0, "end")
            self.mp2.delete(0, "end")
            self.show_main()

        # ── 主畫面 ──
        def _build_main(self):
            self.main_frame = ttk.Frame(self, padding=12)
            top = ttk.Frame(self.main_frame)
            top.pack(fill="x")
            ttk.Label(top, text="搜尋").pack(side="left")
            search = ttk.Entry(top, textvariable=self.query, width=32)
            search.pack(side="left", padx=(8, 16))
            self.query.trace_add("write", lambda *_a: self.refresh())
            ttk.Checkbutton(top, text="顯示密碼", variable=self.show_pw,
                            command=self.refresh).pack(side="left")
            ttk.Button(top, text="上鎖", command=lambda: self.lock_now("")).pack(side="right")
            ttk.Button(top, text="變更主密碼", command=self.change_password).pack(side="right", padx=8)
            ttk.Button(top, text="匯出表格", command=self.export).pack(side="right")

            mid = ttk.Frame(self.main_frame)
            mid.pack(fill="both", expand=True, pady=10)
            self.tree = ttk.Treeview(mid, columns=[c[0] for c in COLUMNS], show="headings",
                                     selectmode="browse")
            for col, _title, width in COLUMNS:
                self.tree.column(col, width=width, minwidth=80, anchor="w", stretch=True)
                if col == "password":
                    self.tree.heading(col, text="密碼")
                else:
                    self.tree.heading(col, command=lambda c=col: self.sort_by(c))
            ybar = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=ybar.set)
            self.tree.pack(side="left", fill="both", expand=True)
            ybar.pack(side="right", fill="y")
            self.tree.bind("<Double-1>", lambda _e: self.edit())
            self.tree.bind("<Return>", lambda _e: self.edit())
            self.tree.bind("<Delete>", lambda _e: self.delete())

            bottom = ttk.Frame(self.main_frame)
            bottom.pack(fill="x")
            ttk.Button(bottom, text="新增", command=self.add).pack(side="left")
            ttk.Button(bottom, text="編輯", command=self.edit).pack(side="left", padx=8)
            ttk.Button(bottom, text="刪除", command=self.delete).pack(side="left")
            ttk.Button(bottom, text="複製帳號", command=lambda: self.copy("account")).pack(side="left", padx=(24, 8))
            ttk.Button(bottom, text="複製密碼", command=lambda: self.copy("password")).pack(side="left")
            ttk.Label(bottom, textvariable=self.status, style="Dim.TLabel").pack(side="right")

        def show_main(self):
            self.lock_frame.pack_forget()
            self.query.set("")
            self.show_pw.set(False)
            self.main_frame.pack(fill="both", expand=True)
            self.refresh()
            self._activity()

        def _headings(self):
            for col, title, _w in COLUMNS:
                if col == "password":
                    continue
                arrow = ""
                if col == self.sort_col:
                    arrow = "  ▼" if self.sort_rev else "  ▲"
                self.tree.heading(col, text=title + arrow)

        def sorted_entries(self, entries=None):
            items = list(self.vault.entries if entries is None else entries)
            items.sort(key=sort_key("desc"))
            items.sort(key=sort_key(self.sort_col), reverse=self.sort_rev)
            return items

        def refresh(self):
            if self.vault.key is None:
                return
            selected = self.tree.selection()
            self.tree.delete(*self.tree.get_children())
            q = self.query.get().strip().casefold()
            rows = [e for e in self.vault.entries
                    if not q or any(q in (e.get(k) or "").casefold() for k in ("desc", "account", "url", "note"))]
            for e in self.sorted_entries(rows):
                pw = e.get("password", "")
                shown = (pw if self.show_pw.get() else MASK) if pw else ""
                self.tree.insert("", "end", iid=e["id"], values=(
                    e.get("desc", ""), e.get("account", ""), shown, e.get("url", ""),
                    (e.get("note") or "").replace("\n", "  "), fmt_time(e.get("updated"))))
            if selected and self.tree.exists(selected[0]):
                self.tree.selection_set(selected[0])
            self._headings()
            total = len(self.vault.entries)
            self.status.set("符合 %d 筆，共 %d 筆" % (len(rows), total) if q else "共 %d 筆" % total)

        def sort_by(self, col):
            if self.sort_col == col:
                self.sort_rev = not self.sort_rev
            else:
                self.sort_col, self.sort_rev = col, (col == "updated")
            self.refresh()

        def _selected(self):
            sel = self.tree.selection()
            if not sel:
                self.status.set("請先在表格中選一筆")
                return None
            for e in self.vault.entries:
                if e.get("id") == sel[0]:
                    return e
            return None

        def _save(self):
            try:
                self.vault.save()
                return True
            except Exception as exc:
                messagebox.showerror("存檔失敗", "資料沒有寫入磁碟：%s" % exc, parent=self)
                return False

        def add(self):
            dlg = EntryDialog(self)
            self.wait_window(dlg)
            if not dlg.result or self.vault.key is None:
                return
            now = time.time()
            entry = dict(dlg.result, id=secrets.token_hex(8), created=now, updated=now)
            self.vault.entries.append(entry)
            if not self._save():
                self.vault.entries.remove(entry)
                return
            self.refresh()
            if self.tree.exists(entry["id"]):
                self.tree.selection_set(entry["id"])
                self.tree.see(entry["id"])
            self.status.set("已新增「%s」" % entry["desc"])

        def edit(self):
            entry = self._selected()
            if not entry:
                return
            dlg = EntryDialog(self, entry)
            self.wait_window(dlg)
            if not dlg.result or self.vault.key is None:
                return
            before = dict(entry)
            entry.update(dlg.result)
            entry["updated"] = time.time()
            if not self._save():
                entry.clear()
                entry.update(before)
                return
            self.refresh()
            self.status.set("已更新「%s」" % entry["desc"])

        def delete(self):
            entry = self._selected()
            if not entry:
                return
            if not messagebox.askyesno("刪除這一筆？", "「%s」刪除後無法復原。" % entry.get("desc", ""),
                                       icon="warning", default="no", parent=self):
                return
            index = self.vault.entries.index(entry)
            self.vault.entries.pop(index)
            if not self._save():
                self.vault.entries.insert(index, entry)
                return
            self.refresh()
            self.status.set("已刪除")

        def copy(self, field):
            entry = self._selected()
            if not entry:
                return
            value = entry.get(field, "")
            if not value:
                self.status.set("這一筆沒有填%s" % ("帳號" if field == "account" else "密碼"))
                return
            self.clipboard_clear()
            self.clipboard_append(value)
            self.update()
            if self.clip_job:
                self.after_cancel(self.clip_job)
                self.clip_job = None
            if field == "password":
                self.clip_value = value
                self.clip_job = self.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard)
                self.status.set("密碼已複製，30 秒後會清除剪貼簿")
            else:
                self.status.set("帳號已複製")

        def _clear_clipboard(self):
            self.clip_job = None
            try:
                if self.clip_value is not None and self.clipboard_get() == self.clip_value:
                    self.clipboard_clear()
                    self.clipboard_append("")
                    self.update()
            except tk.TclError:
                pass
            self.clip_value = None

        def export(self):
            if not self.vault.entries:
                self.status.set("目前沒有可以匯出的內容")
                return
            if not messagebox.askokcancel(
                    "匯出完整表格",
                    "匯出的檔案沒有加密，任何人打開都看得到所有帳號密碼。\n請存放在安全的地方，用完建議刪除。\n\n要繼續嗎？",
                    icon="warning", parent=self):
                return
            path = filedialog.asksaveasfilename(
                parent=self, title="匯出完整表格", defaultextension=".xlsx",
                initialfile="密碼表_%s.xlsx" % datetime.now().strftime("%Y-%m-%d"),
                filetypes=[("Excel 活頁簿", "*.xlsx"), ("CSV（逗號分隔）", "*.csv")])
            if not path or self.vault.key is None:
                return
            rows = export_rows(self.sorted_entries())
            try:
                if path.lower().endswith(".csv"):
                    write_csv(path, rows)
                else:
                    if not path.lower().endswith(".xlsx"):
                        path += ".xlsx"
                    write_xlsx(path, rows)
            except Exception as exc:
                messagebox.showerror("匯出失敗", "檔案沒有寫入：%s" % exc, parent=self)
                return
            self.status.set("已匯出 %d 筆到 %s" % (len(rows) - 1, path))
            if messagebox.askyesno("匯出完成", "已匯出 %d 筆。\n要現在開啟這個檔案嗎？" % (len(rows) - 1), parent=self):
                try:
                    if sys.platform == "win32":
                        os.startfile(path)
                    elif sys.platform == "darwin":
                        subprocess.Popen(["open", path])
                    else:
                        subprocess.Popen(["xdg-open", path])
                except Exception as exc:
                    messagebox.showinfo("無法自動開啟", "請自行到這個位置開啟：\n%s\n\n（%s）" % (path, exc), parent=self)

        def change_password(self):
            dlg = tk.Toplevel(self)
            dlg.title("變更主密碼")
            dlg.transient(self)
            dlg.resizable(False, False)
            frm = ttk.Frame(dlg, padding=16)
            frm.grid()
            fields = []
            for i, label in enumerate(("目前的主密碼", "新的主密碼", "再輸入一次新的")):
                ttk.Label(frm, text=label).grid(row=i, column=0, sticky="w", pady=4)
                ent = ttk.Entry(frm, width=30, show="•", font=(mono_family, 11))
                ent.grid(row=i, column=1, pady=4, padx=(12, 0))
                fields.append(ent)
            err = tk.StringVar()
            ttk.Label(frm, textvariable=err, style="Err.TLabel", wraplength=360).grid(
                row=3, column=0, columnspan=2, sticky="w", pady=4)

            def submit(_e=None):
                cur, new, again = (f.get() for f in fields)
                if self.vault.key is None:
                    dlg.destroy()
                    return
                if not self.vault.check_password(cur):
                    err.set("目前的主密碼不正確。")
                    return
                if len(new) < 8:
                    err.set("新的主密碼至少要 8 個字元。")
                    return
                if new != again:
                    err.set("兩次輸入的新主密碼不一樣。")
                    return
                try:
                    self.vault.change_password(new)
                except Exception as exc:
                    err.set("沒有變更成功：%s" % exc)
                    return
                dlg.destroy()
                self.status.set("主密碼已變更")

            btns = ttk.Frame(frm)
            btns.grid(row=4, column=0, columnspan=2, sticky="e", pady=(8, 0))
            ttk.Button(btns, text="取消", command=dlg.destroy).pack(side="right", padx=(8, 0))
            ttk.Button(btns, text="變更", command=submit).pack(side="right")
            dlg.bind("<Return>", submit)
            dlg.bind("<Escape>", lambda _e: dlg.destroy())
            fields[0].focus_set()
            dlg.grab_set()

        # ── 上鎖與閒置 ──
        def lock_now(self, message):
            for w in self.winfo_children():
                if isinstance(w, tk.Toplevel):
                    w.destroy()
            if self.idle_job:
                self.after_cancel(self.idle_job)
                self.idle_job = None
            self.vault.lock()
            self.tree.delete(*self.tree.get_children())
            self.status.set("")
            self.show_lock(message)

        def _activity(self, _event=None):
            if self.idle_job:
                self.after_cancel(self.idle_job)
                self.idle_job = None
            if self.vault.key is not None:
                self.idle_job = self.after(IDLE_LOCK_MS, lambda: self.lock_now("閒置超過 5 分鐘，已自動上鎖。"))

        def _quit(self):
            if self.clip_value is not None:
                self._clear_clipboard()
            self.destroy()

    if AESGCM is None:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "還缺一個套件",
            "密碼記錄器需要 cryptography 套件來加密資料。\n\n"
            "請開啟命令提示字元（或終端機）執行：\n\n"
            "    pip install cryptography\n\n"
            "Windows 也可以用：  py -m pip install cryptography\n\n"
            "安裝完成後再開啟這個程式。")
        root.destroy()
        return

    App().mainloop()


if __name__ == "__main__":
    run_gui()
