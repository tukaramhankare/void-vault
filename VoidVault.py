"""
VoidVault v3.0 — Liquid State Cipher
======================================
PyInstaller: pyinstaller --onefile --windowed --name VoidVault VoidVault.py

Changes in v3.0
---------------
* Drive / path scanning FIXED — C:\, D:\, /media/usb all work correctly.
  collect_files() now handles PermissionError per-file so one denied file
  never aborts the entire walk.
* Light / Dark theme toggle (button in header, persists for session).
* ALL bad-screen-distance bugs eliminated:
  - No tuple (a,b) in any widget constructor (Frame/Label/Button/Entry/etc.).
  - Tuples only appear inside .pack() / .grid() / .place() calls.
  - Every padx/pady in constructors is a plain integer.
* All colors sourced from theme dict — switching theme re-colors everything.
* PyInstaller hardened:
  - asset_path() helper using sys._MEIPASS
  - multiprocessing.freeze_support() called before anything else
  - __name__ == '__main__' guard
* Zero external dependencies. Pure Python Standard Library.

Modules: tkinter, tkinter.ttk, tkinter.filedialog, tkinter.font,
         hashlib, hmac, secrets, base64, os, sys, threading, queue,
         pathlib, time, multiprocessing
"""

# ── PyInstaller / multiprocessing freeze guard (MUST be first) ───────────────
import multiprocessing
multiprocessing.freeze_support()

import sys
import os
import threading
import queue
import time
import hashlib
import hmac
import secrets
import base64
from pathlib import Path
import tkinter as tk
import tkinter.ttk as ttk
from tkinter import filedialog, font as tkfont


# ─────────────────────────────────────────────────────────────────────────────
#  PYINSTALLER ASSET PATH
# ─────────────────────────────────────────────────────────────────────────────

def asset_path(relative: str) -> str:
    """Return absolute path to a bundled asset (works both frozen and dev)."""
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative)


# ─────────────────────────────────────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

SALT_SIZE    = 16
KEY_SIZE     = 64        # 32 key_stream + 32 tweak_stream
PBKDF2_ITERS = 200_000
HMAC_SIZE    = 32
FILE_VERSION = 0x02      # binary file format
TEXT_VERSION = 0x01      # text / Base64 format (v1 compat)
VV_EXT       = '.vv'
CHUNK        = 65536     # 64 KiB I/O chunks
MAX_WORKERS  = min(6, (os.cpu_count() or 2))


# ─────────────────────────────────────────────────────────────────────────────
#  LIQUID STATE CIPHER ENGINE
# ─────────────────────────────────────────────────────────────────────────────

class LiquidStateCipher:
    """
    Non-linear autokey stream cipher — pure Python standard library.

    Binary file layout (.vv):
        VERSION   1 B   0x02
        SALT     16 B   random per file
        CTEXT     n B   same length as plaintext
        HMAC     32 B   SHA-256 of ciphertext, keyed on key_stream

    Per-byte transform:
        nl_idx  = tweak[i%32] XOR (prev_ct AND 0x1F)
        shift   = NL_TABLE[nl_idx]
        rotated = ROT8(key_stream[i%32], shift)
        ct_byte = pt_byte XOR rotated XOR (prev_ct AND 0xFF)
        prev_ct = ct_byte   ← autokey feedback, starts at key_stream[0]

    HMAC verified BEFORE any decryption — no partial output on bad password.
    """

    _NL_TABLE = bytes([
        5,3,7,1,6,2,4,0,7,3,5,1,6,2,4,0, 3,7,1,5,0,6,2,4,1,5,3,7,4,0,6,2,
        6,2,4,0,7,3,5,1,0,4,2,6,1,5,3,7, 4,0,6,2,3,7,1,5,2,6,0,4,5,1,7,3,
        7,1,5,3,4,0,6,2,3,7,1,5,2,6,0,4, 1,5,3,7,6,2,4,0,5,1,7,3,0,4,2,6,
        2,6,0,4,5,1,7,3,4,0,6,2,7,3,5,1, 0,4,2,6,1,5,3,7,6,2,4,0,3,7,1,5,
        3,5,1,7,2,4,0,6,7,1,5,3,0,6,2,4, 5,1,7,3,4,0,6,2,1,7,3,5,6,2,4,0,
        4,2,6,0,7,5,1,3,0,6,4,2,3,1,7,5, 6,0,4,2,5,3,7,1,2,4,0,6,7,1,3,5,
        1,7,3,5,0,6,2,4,5,3,7,1,2,0,4,6, 7,1,5,3,6,4,0,2,3,5,1,7,4,2,6,0,
        0,6,2,4,3,5,7,1,4,2,6,0,7,5,3,1, 2,4,0,6,1,7,5,3,6,0,4,2,5,3,1,7,
    ])

    @staticmethod
    def _rot8(v, s):
        s &= 7
        return ((v << s) | (v >> (8 - s))) & 0xFF

    @classmethod
    def _derive(cls, password, salt):
        mat = hashlib.pbkdf2_hmac(
            'sha256', password.encode('utf-8'), salt,
            PBKDF2_ITERS, dklen=KEY_SIZE)
        return mat[:32], mat[32:]

    # ── Binary file ───────────────────────────────────────────────────────

    @classmethod
    def encrypt_file(cls, src, dst, password, progress_cb=None):
        salt = secrets.token_bytes(SALT_SIZE)
        ks, tw = cls._derive(password, salt)
        file_size = src.stat().st_size
        mac_ctx = hmac.new(ks, digestmod='sha256')
        nl_t = cls._NL_TABLE
        try:
            with open(src, 'rb') as fin, open(dst, 'wb') as fout:
                fout.write(bytes([FILE_VERSION]))
                fout.write(salt)
                prev = ks[0]
                done = 0
                while True:
                    chunk = fin.read(CHUNK)
                    if not chunk:
                        break
                    ct = bytearray(len(chunk))
                    for i, pb in enumerate(chunk):
                        nl    = tw[(done + i) % 32] ^ (prev & 0x1F)
                        sh    = nl_t[nl & 0xFF]
                        rk    = cls._rot8(ks[(done + i) % 32], sh)
                        cb    = pb ^ rk ^ (prev & 0xFF)
                        ct[i] = cb
                        prev  = cb
                    cb_bytes = bytes(ct)
                    mac_ctx.update(cb_bytes)
                    fout.write(cb_bytes)
                    done += len(chunk)
                    if progress_cb:
                        progress_cb(done, file_size)
                fout.write(mac_ctx.digest())
        except Exception:
            try: dst.unlink(missing_ok=True)
            except Exception: pass
            raise

    @classmethod
    def decrypt_file(cls, src, dst, password, progress_cb=None):
        file_size = src.stat().st_size
        if file_size < 49:
            raise ValueError("File too small — not a valid .vv file.")
        with open(src, 'rb') as f:
            ver = f.read(1)[0]
            if ver != FILE_VERSION:
                raise ValueError(
                    f"Version 0x{ver:02X} not supported here. "
                    "Use the TEXT tab for Base64 blobs.")
            salt       = f.read(SALT_SIZE)
            ct_size    = file_size - 1 - SALT_SIZE - HMAC_SIZE
            if ct_size <= 0:
                raise ValueError("No ciphertext body in file.")
            ct_data    = f.read(ct_size)
            mac_stored = f.read(HMAC_SIZE)
        ks, tw = cls._derive(password, salt)
        if not hmac.compare_digest(mac_stored,
                                    hmac.new(ks, ct_data, 'sha256').digest()):
            raise ValueError("Incorrect password or corrupted file.")
        try:
            with open(dst, 'wb') as fout:
                prev  = ks[0]
                nl_t  = cls._NL_TABLE
                done  = 0
                total = len(ct_data)
                while done < total:
                    end   = min(done + CHUNK, total)
                    chunk = ct_data[done:end]
                    pt    = bytearray(len(chunk))
                    for i, cb in enumerate(chunk):
                        nl     = tw[(done + i) % 32] ^ (prev & 0x1F)
                        sh     = nl_t[nl & 0xFF]
                        rk     = cls._rot8(ks[(done + i) % 32], sh)
                        pt[i]  = cb ^ rk ^ (prev & 0xFF)
                        prev   = cb
                    fout.write(bytes(pt))
                    done += len(chunk)
                    if progress_cb:
                        progress_cb(done, total)
        except Exception:
            try: dst.unlink(missing_ok=True)
            except Exception: pass
            raise

    # ── Text / Base64 ─────────────────────────────────────────────────────

    @classmethod
    def encrypt_text(cls, plaintext, password):
        if not plaintext:
            raise ValueError("Plaintext cannot be empty.")
        pt   = plaintext.encode('utf-8')
        salt = secrets.token_bytes(SALT_SIZE)
        ks, tw = cls._derive(password, salt)
        ct = bytearray(len(pt))
        prev = ks[0]
        nl_t = cls._NL_TABLE
        for i, pb in enumerate(pt):
            nl    = tw[i % 32] ^ (prev & 0x1F)
            sh    = nl_t[nl & 0xFF]
            rk    = cls._rot8(ks[i % 32], sh)
            cb    = pb ^ rk ^ (prev & 0xFF)
            ct[i] = cb
            prev  = cb
        mac  = hmac.new(ks, bytes(ct), 'sha256').digest()
        blob = bytes([TEXT_VERSION]) + salt + bytes(ct) + mac
        return base64.b64encode(blob).decode('ascii')

    @classmethod
    def decrypt_text(cls, ciphertext_b64, password):
        try:
            blob = base64.b64decode(ciphertext_b64.strip())
        except Exception:
            raise ValueError("Invalid input: not valid Base64.")
        if len(blob) < 50:
            raise ValueError("Payload too short — corrupted?")
        if blob[0] != TEXT_VERSION:
            raise ValueError(
                f"Binary vault (v0x{blob[0]:02X}) — use the FILE tab.")
        salt  = blob[1:17]
        mac_s = blob[-32:]
        ct    = blob[17:-32]
        if not ct:
            raise ValueError("Empty ciphertext body.")
        ks, tw = cls._derive(password, salt)
        if not hmac.compare_digest(mac_s,
                                    hmac.new(ks, ct, 'sha256').digest()):
            raise ValueError("Incorrect password or corrupted data.")
        pt   = bytearray(len(ct))
        prev = ks[0]
        nl_t = cls._NL_TABLE
        for i, cb in enumerate(ct):
            nl     = tw[i % 32] ^ (prev & 0x1F)
            sh     = nl_t[nl & 0xFF]
            rk     = cls._rot8(ks[i % 32], sh)
            pt[i]  = cb ^ rk ^ (prev & 0xFF)
            prev   = cb
        try:
            return bytes(pt).decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError("UTF-8 decode failed — wrong password?")


# ─────────────────────────────────────────────────────────────────────────────
#  UTILITIES
# ─────────────────────────────────────────────────────────────────────────────

def human_size(n):
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024:
            return (f"{n} B" if unit == 'B' else f"{n:.1f} {unit}")
        n /= 1024
    return f"{n:.1f} PB"


def collect_files(paths):
    """
    Expand files, folders, drive roots, UNC paths — recursively.
    PermissionError on individual files/dirs is silently skipped so one
    locked system file never aborts a whole-drive scan.
    """
    result, seen = [], set()
    for raw in paths:
        p = Path(str(raw).strip())
        # Handle drive roots like "C:" → "C:\\"
        if sys.platform == 'win32' and len(str(p)) == 2 and str(p)[1] == ':':
            p = Path(str(p) + '\\')
        if p.is_file():
            if p not in seen:
                seen.add(p)
                result.append(p)
        elif p.is_dir():
            try:
                for child in sorted(p.rglob('*')):
                    try:
                        if child.is_file() and child not in seen:
                            seen.add(child)
                            result.append(child)
                    except PermissionError:
                        continue
            except PermissionError:
                pass
        # else: path doesn't exist — silently skip
    return result


def enc_dst(src):
    return src.parent / (src.name + VV_EXT)


def dec_dst(src):
    name = src.name
    if name.endswith(VV_EXT):
        return src.parent / name[:-len(VV_EXT)]
    return src.parent / (name + '.dec')


# ─────────────────────────────────────────────────────────────────────────────
#  THEMES
# ─────────────────────────────────────────────────────────────────────────────

DARK = {
    'bg_deep'   : '#09090e',
    'bg_panel'  : '#111118',
    'bg_widget' : '#17171f',
    'bg_row0'   : '#13131b',
    'bg_row1'   : '#111118',
    'bg_hover'  : '#1e1e2e',
    'accent'    : '#7c3aed',
    'accent_lt' : '#a78bfa',
    'accent_dk' : '#3b0764',
    'danger'    : '#ef4444',
    'success'   : '#22c55e',
    'warn'      : '#f97316',
    'text_pri'  : '#e2e8f0',
    'text_sec'  : '#94a3b8',
    'text_dim'  : '#475569',
    'border'    : '#2a2a3e',
    'btn_enc'   : '#5b21b6',
    'btn_enc_h' : '#7c3aed',
    'btn_dec'   : '#1e3a5f',
    'btn_dec_h' : '#2563eb',
    'name'      : 'DARK',
}

LIGHT = {
    'bg_deep'   : '#f0f0f5',
    'bg_panel'  : '#e4e4ef',
    'bg_widget' : '#ffffff',
    'bg_row0'   : '#f8f8fc',
    'bg_row1'   : '#efeff8',
    'bg_hover'  : '#dcdcf0',
    'accent'    : '#6d28d9',
    'accent_lt' : '#5b21b6',
    'accent_dk' : '#ede9fe',
    'danger'    : '#dc2626',
    'success'   : '#16a34a',
    'warn'      : '#ea580c',
    'text_pri'  : '#1e1b2e',
    'text_sec'  : '#374151',
    'text_dim'  : '#6b7280',
    'border'    : '#c4c4da',
    'btn_enc'   : '#6d28d9',
    'btn_enc_h' : '#5b21b6',
    'btn_dec'   : '#1d4ed8',
    'btn_dec_h' : '#1e40af',
    'name'      : 'LIGHT',
}

ST_COL_DARK  = {'WAITING':'#475569','RUNNING':'#f97316',
                'DONE':'#22c55e','ERROR':'#ef4444','SKIPPED':'#64748b'}
ST_COL_LIGHT = {'WAITING':'#6b7280','RUNNING':'#ea580c',
                'DONE':'#16a34a','ERROR':'#dc2626','SKIPPED':'#9ca3af'}


# ─────────────────────────────────────────────────────────────────────────────
#  FILE JOB
# ─────────────────────────────────────────────────────────────────────────────

class FileJob:
    __slots__ = ('src','dst','mode','size','status','error','bytes_done','elapsed')

    def __init__(self, src, mode='encrypt'):
        self.src        = src
        self.dst        = enc_dst(src)
        self.mode       = mode
        self.size       = src.stat().st_size if src.exists() else 0
        self.status     = 'WAITING'
        self.error      = ''
        self.bytes_done = 0
        self.elapsed    = 0.0


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN APPLICATION
# ─────────────────────────────────────────────────────────────────────────────

class VoidVaultApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("VoidVault v3.0  ·  Liquid State Cipher")
        self.geometry("1160x800")
        self.minsize(900, 620)
        self.resizable(True, True)

        # Theme state
        self._theme     = DARK
        self._st_col    = ST_COL_DARK

        # App state
        self._jobs      = []
        self._running   = False
        self._stop_ev   = threading.Event()
        self._ui_q      = queue.Queue()
        self._sel_rows  = set()
        self._row_w     = {}        # idx -> widget dict

        self._apply_bg()
        self._build_fonts()
        self._build_ui()
        self._center()
        self.after(80, self._poll)

    # ── Theme ─────────────────────────────────────────────────────────────

    def _apply_bg(self):
        self.configure(bg=self._theme['bg_deep'])

    def C(self, key):
        """Shorthand: get color from current theme."""
        return self._theme[key]

    def _toggle_theme(self):
        self._theme  = LIGHT if self._theme['name'] == 'DARK' else DARK
        self._st_col = ST_COL_LIGHT if self._theme['name'] == 'LIGHT' else ST_COL_DARK
        self._apply_bg()
        # Rebuild entire UI with new colors
        for w in self.winfo_children():
            w.destroy()
        self._jobs     = []
        self._sel_rows = set()
        self._row_w    = {}
        self._build_ui()
        self._update_theme_btn()

    def _update_theme_btn(self):
        if hasattr(self, '_theme_btn'):
            lbl = '☀  LIGHT' if self._theme['name'] == 'DARK' else '🌙  DARK'
            self._theme_btn.configure(
                text=lbl,
                bg=self.C('bg_widget'),
                fg=self.C('accent_lt'),
                activebackground=self.C('bg_hover'),
                activeforeground=self.C('text_pri'))

    # ── Fonts ─────────────────────────────────────────────────────────────

    def _build_fonts(self):
        self.fn = {
            'title' : tkfont.Font(family='Consolas', size=16, weight='bold'),
            'sub'   : tkfont.Font(family='Consolas', size=8),
            'label' : tkfont.Font(family='Consolas', size=9,  weight='bold'),
            'mono'  : tkfont.Font(family='Consolas', size=9),
            'btn'   : tkfont.Font(family='Consolas', size=9,  weight='bold'),
            'small' : tkfont.Font(family='Consolas', size=8),
            'tag'   : tkfont.Font(family='Consolas', size=8,  weight='bold'),
        }

    # ── Root UI ───────────────────────────────────────────────────────────

    def _build_ui(self):
        self._build_header()
        tk.Frame(self, bg=self.C('border'), height=1).pack(fill='x')

        self._nb = ttk.Notebook(self)
        self._nb.pack(fill='both', expand=True)
        self._style_nb()

        t_files = tk.Frame(self._nb, bg=self.C('bg_deep'))
        t_text  = tk.Frame(self._nb, bg=self.C('bg_deep'))
        self._nb.add(t_files, text='  📁  FILE / FOLDER / DRIVE  ')
        self._nb.add(t_text,  text='  📝  TEXT / CLIPBOARD  ')

        self._build_file_tab(t_files)
        self._build_text_tab(t_text)

        tk.Frame(self, bg=self.C('border'), height=1).pack(fill='x')
        self._build_statusbar()

    def _style_nb(self):
        s = ttk.Style(self)
        s.theme_use('default')
        s.configure('TNotebook',
                    background=self.C('bg_panel'), borderwidth=0)
        s.configure('TNotebook.Tab',
                    background=self.C('bg_panel'),
                    foreground=self.C('text_dim'),
                    padding=[16, 7],
                    font=('Consolas', 9, 'bold'),
                    borderwidth=0)
        s.map('TNotebook.Tab',
              background=[('selected', self.C('bg_deep')),
                          ('active',   self.C('bg_hover'))],
              foreground=[('selected', self.C('accent_lt')),
                          ('active',   self.C('text_pri'))])
        s.configure('VV.Horizontal.TProgressbar',
                    troughcolor=self.C('bg_widget'),
                    background=self.C('accent'),
                    borderwidth=0,
                    thickness=6)

    # ── Header ────────────────────────────────────────────────────────────

    def _build_header(self):
        hdr = tk.Frame(self, bg=self.C('bg_panel'))
        hdr.pack(fill='x')
        tk.Frame(hdr, bg=self.C('accent'), width=4).pack(side='left', fill='y')

        inner = tk.Frame(hdr, bg=self.C('bg_panel'))
        inner.pack(side='left', fill='both', expand=True, padx=20, pady=11)

        tk.Label(inner, text='⬡  VOID VAULT  v3.0',
                 font=self.fn['title'],
                 fg=self.C('accent_lt'),
                 bg=self.C('bg_panel')).pack(anchor='w')
        tk.Label(inner,
                 text='LIQUID STATE CIPHER  ·  ANY FILE TYPE  ·  '
                      'DRIVE / FOLDER / BULK  ·  PBKDF2-SHA256 × 200K  ·  OFFLINE',
                 font=self.fn['sub'],
                 fg=self.C('text_dim'),
                 bg=self.C('bg_panel')).pack(anchor='w')

        # Theme toggle button (right side of header)
        lbl = '☀  LIGHT' if self._theme['name'] == 'DARK' else '🌙  DARK'
        self._theme_btn = tk.Button(
            hdr, text=lbl,
            font=self.fn['small'],
            bg=self.C('bg_widget'),
            fg=self.C('accent_lt'),
            relief='flat',
            activebackground=self.C('bg_hover'),
            activeforeground=self.C('text_pri'),
            cursor='hand2',
            command=self._toggle_theme,
            padx=12, pady=6, bd=0)
        self._theme_btn.pack(side='right', padx=16, pady=10)

    # ──────────────────────────────────────────────────────────────────────
    #  FILE TAB
    # ──────────────────────────────────────────────────────────────────────

    def _build_file_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)

        # Passphrase row
        pw_wrap = tk.Frame(parent, bg=self.C('bg_deep'))
        pw_wrap.grid(row=0, column=0, sticky='ew', padx=18, pady=10)
        self._build_pw_row(pw_wrap)

        # Toolbar
        tb = tk.Frame(parent, bg=self.C('bg_panel'))
        tb.grid(row=1, column=0, sticky='ew', pady=0)
        self._build_toolbar(tb)

        # File list
        fl = tk.Frame(parent, bg=self.C('bg_deep'))
        fl.grid(row=2, column=0, sticky='nsew')
        fl.columnconfigure(0, weight=1)
        fl.rowconfigure(1, weight=1)
        self._build_list_headers(fl)
        self._build_list_body(fl)

        # Action row
        act = tk.Frame(parent, bg=self.C('bg_panel'))
        act.grid(row=3, column=0, sticky='ew', padx=18, pady=9)
        self._build_action_row(act)

    # ── Passphrase row ────────────────────────────────────────────────────

    def _build_pw_row(self, parent):
        parent.columnconfigure(1, weight=1)

        tk.Label(parent, text='PASSPHRASE',
                 font=self.fn['label'],
                 fg=self.C('accent_lt'),
                 bg=self.C('bg_deep'),
                 width=12, anchor='w').grid(row=0, column=0, padx=0)

        self._pw_var     = tk.StringVar()
        self._pw_visible = False
        self._pw_entry   = tk.Entry(
            parent,
            textvariable=self._pw_var,
            show='●',
            font=self.fn['mono'],
            bg=self.C('bg_widget'),
            fg=self.C('text_pri'),
            insertbackground=self.C('accent_lt'),
            relief='flat',
            highlightthickness=1,
            highlightcolor=self.C('accent'),
            highlightbackground=self.C('border'))
        self._pw_entry.grid(row=0, column=1, sticky='ew', ipady=7, padx=10)

        tk.Button(parent, text='👁',
                  font=self.fn['label'],
                  bg=self.C('bg_widget'),
                  fg=self.C('text_sec'),
                  relief='flat',
                  activebackground=self.C('bg_hover'),
                  activeforeground=self.C('text_pri'),
                  cursor='hand2',
                  command=self._toggle_pw,
                  padx=6, pady=2,
                  bd=0).grid(row=0, column=2)

        self._str_var = tk.StringVar(value='')
        self._str_lbl = tk.Label(parent,
                                  textvariable=self._str_var,
                                  font=self.fn['small'],
                                  bg=self.C('bg_deep'),
                                  fg=self.C('text_dim'),
                                  width=18, anchor='w')
        self._str_lbl.grid(row=0, column=3, padx=12)
        self._pw_var.trace_add('write', self._pw_changed)

    # ── Toolbar ───────────────────────────────────────────────────────────

    def _build_toolbar(self, parent):
        top = tk.Frame(parent, bg=self.C('bg_panel'))
        top.pack(fill='x', padx=18, pady=6)

        for lbl, cmd in [('＋ Files',        self._add_files),
                          ('＋ Folder',       self._add_folder),
                          ('＋ Drive / Path', self._add_drive)]:
            self._tb_btn(top, lbl, cmd).pack(side='left', padx=2)

        # Separator — plain 1px frame, pack() with integer padx
        sep1 = tk.Frame(top, bg=self.C('border'), width=1)
        sep1.pack(side='left', fill='y', padx=8)

        for lbl, cmd in [('✕ Remove Sel', self._remove_sel),
                          ('✕ Clear All',  self._clear_list)]:
            self._tb_btn(top, lbl, cmd).pack(side='left', padx=2)

        sep2 = tk.Frame(top, bg=self.C('border'), width=1)
        sep2.pack(side='left', fill='y', padx=8)

        for lbl, cmd in [('☑ All',  self._sel_all),
                          ('☐ None', self._sel_none)]:
            self._tb_btn(top, lbl, cmd).pack(side='left', padx=2)

        self._size_var  = tk.StringVar(value='')
        self._count_var = tk.StringVar(value='0 files')
        tk.Label(top, textvariable=self._size_var,
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=self.C('bg_panel')).pack(side='right')
        tk.Label(top, textvariable=self._count_var,
                 font=self.fn['small'],
                 fg=self.C('text_sec'),
                 bg=self.C('bg_panel')).pack(side='right', padx=12)

    # ── List headers ──────────────────────────────────────────────────────

    def _build_list_headers(self, parent):
        hdr = tk.Frame(parent, bg=self.C('bg_panel'))
        hdr.grid(row=0, column=0, sticky='ew', padx=2)
        specs = [('',3),('#',4),('Filename',30),('Ext',9),
                 ('Size',10),('Mode',9),('Status',9),('Progress',12),('Output',0)]
        for name, w in specs:
            kw = {'width': w, 'anchor': 'w'} if w else {'anchor': 'w'}
            tk.Label(hdr, text=name,
                     font=self.fn['tag'],
                     fg=self.C('text_dim'),
                     bg=self.C('bg_panel'),
                     padx=4, **kw).pack(side='left')
        tk.Frame(parent, bg=self.C('border'),
                 height=1).grid(row=0, column=0, sticky='ews', padx=2)

    # ── Scrollable list body ──────────────────────────────────────────────

    def _build_list_body(self, parent):
        wrap = tk.Frame(parent, bg=self.C('bg_deep'))
        wrap.grid(row=1, column=0, sticky='nsew')
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)

        self._canvas = tk.Canvas(wrap,
                                  bg=self.C('bg_deep'),
                                  highlightthickness=0, bd=0)
        vsb = tk.Scrollbar(wrap, orient='vertical',
                            command=self._canvas.yview,
                            bg=self.C('bg_widget'),
                            troughcolor=self.C('bg_deep'),
                            activebackground=self.C('accent'),
                            relief='flat', width=8)
        self._canvas.configure(yscrollcommand=vsb.set)
        vsb.grid(row=0, column=1, sticky='ns')
        self._canvas.grid(row=0, column=0, sticky='nsew')

        self._inner = tk.Frame(self._canvas, bg=self.C('bg_deep'))
        self._cwin  = self._canvas.create_window(
            (0, 0), window=self._inner, anchor='nw')

        self._inner.bind('<Configure>',
            lambda e: self._canvas.configure(
                scrollregion=self._canvas.bbox('all')))
        self._canvas.bind('<Configure>',
            lambda e: self._canvas.itemconfig(self._cwin, width=e.width))
        self._canvas.bind_all('<MouseWheel>',
            lambda e: self._canvas.yview_scroll(
                int(-1 * (e.delta / 120)), 'units'))

    # ── Action / progress row ─────────────────────────────────────────────

    def _build_action_row(self, parent):
        # Separator line — integer pady only
        sep = tk.Frame(parent, bg=self.C('border'), height=1)
        sep.pack(fill='x')

        f = tk.Frame(parent, bg=self.C('bg_panel'))
        f.pack(fill='x', pady=8)
        f.columnconfigure(2, weight=1)

        self._btn_enc_f = self._action_btn(
            f, '  🔒  ENCRYPT ALL  ',
            self.C('btn_enc'), self.C('btn_enc_h'),
            lambda: self._start('encrypt'))
        self._btn_enc_f.grid(row=0, column=0, ipadx=10, ipady=8, padx=8)

        self._btn_dec_f = self._action_btn(
            f, '  🔓  DECRYPT ALL  ',
            self.C('btn_dec'), self.C('btn_dec_h'),
            lambda: self._start('decrypt'))
        self._btn_dec_f.grid(row=0, column=1, ipadx=10, ipady=8, padx=8)

        prog_wrap = tk.Frame(f, bg=self.C('bg_panel'))
        prog_wrap.grid(row=0, column=2, sticky='ew', padx=8)
        self._overall_var = tk.StringVar(value='')
        tk.Label(prog_wrap, textvariable=self._overall_var,
                 font=self.fn['small'],
                 fg=self.C('text_sec'),
                 bg=self.C('bg_panel')).pack(anchor='w')
        self._prog_var = tk.IntVar(value=0)
        ttk.Progressbar(prog_wrap,
                         variable=self._prog_var,
                         maximum=100,
                         mode='determinate',
                         style='VV.Horizontal.TProgressbar'
                         ).pack(fill='x', pady=2)

        self._btn_stop = self._tb_btn(f, '⏹  Stop', self._stop)
        self._btn_stop.grid(row=0, column=3, padx=8, ipadx=6, ipady=6)
        self._btn_stop.configure(state='disabled')

    # ──────────────────────────────────────────────────────────────────────
    #  TEXT TAB
    # ──────────────────────────────────────────────────────────────────────

    def _build_text_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)
        parent.rowconfigure(5, weight=1)

        # Password mirror row
        pw2 = tk.Frame(parent, bg=self.C('bg_deep'))
        pw2.grid(row=0, column=0, sticky='ew', padx=18, pady=10)
        pw2.columnconfigure(1, weight=1)
        tk.Label(pw2, text='PASSPHRASE',
                 font=self.fn['label'],
                 fg=self.C('accent_lt'),
                 bg=self.C('bg_deep'),
                 width=12, anchor='w').grid(row=0, column=0, padx=0)
        tk.Entry(pw2,
                 textvariable=self._pw_var,
                 show='●',
                 font=self.fn['mono'],
                 bg=self.C('bg_widget'),
                 fg=self.C('text_pri'),
                 insertbackground=self.C('accent_lt'),
                 relief='flat',
                 highlightthickness=1,
                 highlightcolor=self.C('accent'),
                 highlightbackground=self.C('border')
                 ).grid(row=0, column=1, sticky='ew', ipady=7, padx=10)
        tk.Label(pw2,
                 textvariable=self._str_var,
                 font=self.fn['small'],
                 bg=self.C('bg_deep'),
                 fg=self.C('text_dim'),
                 width=18, anchor='w').grid(row=0, column=2, padx=12)

        self._t_slbl(parent, 'INPUT  —  paste plaintext or Base64 ciphertext', 1)
        self.txt_in  = self._tbox(parent, 2)

        br = tk.Frame(parent, bg=self.C('bg_deep'))
        br.grid(row=3, column=0, pady=6)
        self._btn_enc_t = self._action_btn(
            br, '  🔒  ENCRYPT TEXT  ',
            self.C('btn_enc'), self.C('btn_enc_h'), self._txt_enc)
        self._btn_enc_t.pack(side='left', padx=6, ipadx=10, ipady=7)
        self._btn_dec_t = self._action_btn(
            br, '  🔓  DECRYPT TEXT  ',
            self.C('btn_dec'), self.C('btn_dec_h'), self._txt_dec)
        self._btn_dec_t.pack(side='left', padx=6, ipadx=10, ipady=7)
        self._smbtn(br, '⇅ Swap',  self._txt_swap).pack(side='left', padx=4)
        self._smbtn(br, '✕ Clear', self._txt_clear).pack(side='left', padx=4)

        self._t_slbl(parent, 'OUTPUT', 4)
        self.txt_out = self._tbox(parent, 5, ro=True)

        cp = tk.Frame(parent, bg=self.C('bg_deep'))
        cp.grid(row=6, column=0, sticky='e', padx=18, pady=4)
        self._smbtn(cp, '⎘ Copy Output', self._txt_copy).pack()

    # ── Status bar ────────────────────────────────────────────────────────

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=self.C('bg_panel'))
        bar.pack(fill='x', padx=16, pady=5)
        self._sv  = tk.StringVar(value='Ready.')
        self._slb = tk.Label(bar,
                             textvariable=self._sv,
                             font=self.fn['small'],
                             fg=self.C('text_dim'),
                             bg=self.C('bg_panel'),
                             anchor='w')
        self._slb.pack(side='left')
        tk.Label(bar,
                 text='VoidVault v3.0  ·  Offline  ·  No network',
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=self.C('bg_panel')).pack(side='right')

    # ──────────────────────────────────────────────────────────────────────
    #  WIDGET FACTORIES
    #  NOTE: ALL padx/pady in constructors are plain integers.
    #        Tuples only in .pack()/.grid() calls.
    # ──────────────────────────────────────────────────────────────────────

    def _action_btn(self, p, lbl, bg, bgh, cmd):
        b = tk.Button(p, text=lbl,
                      font=self.fn['btn'],
                      bg=bg, fg=self.C('text_pri'),
                      relief='flat',
                      activebackground=bgh,
                      activeforeground=self.C('text_pri'),
                      cursor='hand2',
                      command=cmd,
                      bd=0, highlightthickness=0)
        b.bind('<Enter>', lambda e, x=bgh: b.configure(bg=x))
        b.bind('<Leave>', lambda e, x=bg:  b.configure(bg=x))
        return b

    def _tb_btn(self, p, lbl, cmd):
        b = tk.Button(p, text=lbl,
                      font=self.fn['small'],
                      bg=self.C('bg_widget'),
                      fg=self.C('text_sec'),
                      relief='flat',
                      activebackground=self.C('bg_hover'),
                      activeforeground=self.C('text_pri'),
                      cursor='hand2',
                      command=cmd,
                      padx=8, pady=4, bd=0)
        b.bind('<Enter>', lambda e: b.configure(bg=self.C('bg_hover')))
        b.bind('<Leave>', lambda e: b.configure(bg=self.C('bg_widget')))
        return b

    def _smbtn(self, p, lbl, cmd):
        return tk.Button(p, text=lbl,
                         font=self.fn['small'],
                         bg=self.C('bg_widget'),
                         fg=self.C('text_dim'),
                         relief='flat',
                         activebackground=self.C('bg_hover'),
                         activeforeground=self.C('text_pri'),
                         cursor='hand2',
                         command=cmd,
                         padx=8, pady=3, bd=0)

    def _t_slbl(self, p, txt, row):
        """Section label for the text tab — all pads are integers."""
        f = tk.Frame(p, bg=self.C('bg_deep'))
        f.grid(row=row, column=0, sticky='ew', padx=18, pady=4)
        tk.Label(f, text=txt,
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=self.C('bg_deep')).pack(anchor='w')
        tk.Frame(f, bg=self.C('border'), height=1).pack(fill='x')

    def _tbox(self, p, row, ro=False):
        outer = tk.Frame(p, bg=self.C('bg_deep'))
        outer.grid(row=row, column=0, sticky='nsew', padx=18)
        p.rowconfigure(row, weight=1)
        wrap = tk.Frame(outer, bg=self.C('border'), padx=1, pady=1)
        wrap.pack(fill='both', expand=True)
        t = tk.Text(wrap,
                    font=self.fn['mono'],
                    bg=self.C('bg_widget'),
                    fg=self.C('text_pri'),
                    insertbackground=self.C('accent_lt'),
                    relief='flat',
                    wrap='word',
                    padx=10, pady=8,
                    highlightthickness=0,
                    selectbackground=self.C('accent'),
                    selectforeground=self.C('text_pri'))
        sb = tk.Scrollbar(wrap, command=t.yview,
                          bg=self.C('bg_widget'),
                          troughcolor=self.C('bg_deep'),
                          activebackground=self.C('accent'),
                          relief='flat', width=8)
        t.configure(yscrollcommand=sb.set)
        t.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        if ro:
            t.configure(state='disabled')
        return t

    # ──────────────────────────────────────────────────────────────────────
    #  FILE LIST MANAGEMENT
    # ──────────────────────────────────────────────────────────────────────

    def _add_jobs(self, raw_paths):
        files    = collect_files(raw_paths)
        existing = {j.src for j in self._jobs}
        added    = 0
        for p in files:
            if p not in existing:
                j = FileJob(p)
                self._jobs.append(j)
                self._render_row(len(self._jobs) - 1, j)
                added += 1
        self._refresh_counts()
        msg = (f'Added {added} file(s)  ·  {len(self._jobs)} total.'
               if added else
               'No new files (already queued or path empty / permission denied).')
        self._st(msg, self.C('text_sec') if added else self.C('text_dim'))

    def _render_row(self, idx, job):
        bg  = self.C('bg_row0') if idx % 2 == 0 else self.C('bg_row1')
        row = tk.Frame(self._inner, bg=bg, pady=3)
        row.pack(fill='x', padx=2)

        sel_v = tk.BooleanVar(value=False)
        tk.Checkbutton(row, variable=sel_v,
                       bg=bg, activebackground=bg,
                       selectcolor=self.C('accent_dk'),
                       relief='flat', bd=0,
                       command=lambda i=idx, v=sel_v: self._tog_sel(i, v)
                       ).pack(side='left', padx=4)

        tk.Label(row, text=f'{idx+1:>3}',
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=bg, width=4).pack(side='left')

        name = job.src.name
        disp = (name[:33] + '…') if len(name) > 34 else name
        tk.Label(row, text=disp,
                 font=self.fn['mono'],
                 fg=self.C('text_pri'),
                 bg=bg, width=30, anchor='w').pack(side='left', padx=2)

        ext = job.src.suffix if job.src.suffix else '—'
        ext = (ext[:9] + '…') if len(ext) > 10 else ext
        tk.Label(row, text=ext,
                 font=self.fn['small'],
                 fg=self.C('accent_lt'),
                 bg=bg, width=9, anchor='w').pack(side='left')

        tk.Label(row, text=human_size(job.size),
                 font=self.fn['small'],
                 fg=self.C('text_sec'),
                 bg=bg, width=10, anchor='e').pack(side='left')

        mode_v = tk.StringVar(value='encrypt')
        mf = tk.Frame(row, bg=bg)
        mf.pack(side='left', padx=4)
        for mv, ml, mc in [('encrypt','ENC',self.C('btn_enc_h')),
                            ('decrypt','DEC',self.C('btn_dec_h'))]:
            tk.Radiobutton(mf, text=ml, variable=mode_v, value=mv,
                           font=self.fn['small'], bg=bg, fg=mc,
                           selectcolor=self.C('bg_deep'),
                           activebackground=bg, relief='flat', bd=0,
                           command=lambda j=job, v=mode_v: (
                               setattr(j, 'mode', v.get()),
                               setattr(j, 'dst',
                                       enc_dst(j.src) if v.get()=='encrypt'
                                       else dec_dst(j.src)))
                           ).pack(side='left', padx=2)

        st_v = tk.StringVar(value='WAITING')
        st_l = tk.Label(row, textvariable=st_v,
                        font=self.fn['tag'],
                        fg=self._st_col['WAITING'],
                        bg=bg, width=9, anchor='w')
        st_l.pack(side='left', padx=4)

        pb_v = tk.IntVar(value=0)
        ttk.Progressbar(row, variable=pb_v, maximum=100,
                         mode='determinate', length=80,
                         style='VV.Horizontal.TProgressbar'
                         ).pack(side='left', padx=4)

        out_v = tk.StringVar(value='')
        tk.Label(row, textvariable=out_v,
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=bg, anchor='w').pack(side='left', padx=4,
                                          fill='x', expand=True)

        self._row_w[idx] = dict(row=row, sel=sel_v, mode=mode_v,
                                 st_v=st_v, st_l=st_l, pb_v=pb_v, out_v=out_v)

    def _tog_sel(self, idx, var):
        if var.get(): self._sel_rows.add(idx)
        else:         self._sel_rows.discard(idx)

    def _sync_row(self, idx):
        if idx not in self._row_w or idx >= len(self._jobs):
            return
        job = self._jobs[idx]
        w   = self._row_w[idx]
        w['st_v'].set(job.status)
        w['st_l'].configure(fg=self._st_col.get(job.status, self.C('text_dim')))
        pct = int(job.bytes_done * 100 / job.size) if job.size else (
            100 if job.status == 'DONE' else 0)
        w['pb_v'].set(pct)
        if job.status == 'DONE':
            w['out_v'].set('→ ' + job.dst.name)
        elif job.status == 'ERROR':
            w['out_v'].set('⚠ ' + job.error[:35])

    def _refresh_counts(self):
        n = len(self._jobs)
        self._count_var.set(f'{n} file{"s" if n!=1 else ""}')
        self._size_var.set(human_size(sum(j.size for j in self._jobs)) + ' total')

    def _sel_all(self):
        for idx, w in self._row_w.items():
            w['sel'].set(True); self._sel_rows.add(idx)

    def _sel_none(self):
        for w in self._row_w.values(): w['sel'].set(False)
        self._sel_rows.clear()

    # ──────────────────────────────────────────────────────────────────────
    #  TOOLBAR ACTIONS
    # ──────────────────────────────────────────────────────────────────────

    def _add_files(self):
        paths = filedialog.askopenfilenames(
            title='Select files — any type supported',
            filetypes=[('All files', '*.*')])
        if paths:
            self._add_jobs(list(paths))

    def _add_folder(self):
        p = filedialog.askdirectory(
            title='Select folder — all files added recursively')
        if p:
            self._add_jobs([p])

    def _add_drive(self):
        """
        Custom path dialog for drive roots (C:\\), UNC (\\\\server\\share),
        /media/usb, or any absolute path. Uses a simple manual-entry Toplevel
        instead of filedialog so user can type C:\\ directly.
        """
        dlg = tk.Toplevel(self)
        dlg.title('Add Drive / Custom Path')
        dlg.configure(bg=self.C('bg_panel'))
        dlg.geometry('580x210')
        dlg.resizable(False, False)
        dlg.grab_set()
        dlg.focus_set()

        tk.Label(dlg,
                 text='Enter a drive root, folder, UNC path, or file path:',
                 font=self.fn['label'],
                 fg=self.C('accent_lt'),
                 bg=self.C('bg_panel'),
                 anchor='w').pack(fill='x', padx=18, pady=10)

        ex = r'C:\    D:\Documents    E:\    /home/user    /media/usb    \\server\share'
        tk.Label(dlg, text=f'Examples:  {ex}',
                 font=self.fn['small'],
                 fg=self.C('text_dim'),
                 bg=self.C('bg_panel'),
                 anchor='w').pack(fill='x', padx=18)

        tk.Label(dlg,
                 text='Tip: Entire drives (C:\\) will be scanned recursively.',
                 font=self.fn['small'],
                 fg=self.C('warn'),
                 bg=self.C('bg_panel'),
                 anchor='w').pack(fill='x', padx=18, pady=4)

        pv = tk.StringVar()
        ent = tk.Entry(dlg,
                       textvariable=pv,
                       font=self.fn['mono'],
                       bg=self.C('bg_widget'),
                       fg=self.C('text_pri'),
                       insertbackground=self.C('accent_lt'),
                       relief='flat',
                       highlightthickness=1,
                       highlightcolor=self.C('accent'),
                       highlightbackground=self.C('border'))
        ent.pack(fill='x', padx=18, ipady=7)
        ent.focus_set()

        def browse():
            chosen = filedialog.askdirectory(title='Browse to folder / drive root')
            if chosen:
                pv.set(chosen)

        btn_row = tk.Frame(dlg, bg=self.C('bg_panel'))
        btn_row.pack(pady=10)

        tk.Button(btn_row, text='Browse…',
                  font=self.fn['small'],
                  bg=self.C('bg_widget'),
                  fg=self.C('text_sec'),
                  relief='flat',
                  activebackground=self.C('bg_hover'),
                  cursor='hand2',
                  command=browse,
                  padx=12, pady=5, bd=0).pack(side='left', padx=4)

        def ok():
            raw = pv.get().strip()
            if raw:
                self._add_jobs([raw])
            dlg.destroy()

        tk.Button(btn_row, text='Add Path',
                  font=self.fn['btn'],
                  bg=self.C('btn_enc'),
                  fg=self.C('text_pri'),
                  relief='flat',
                  activebackground=self.C('btn_enc_h'),
                  cursor='hand2',
                  command=ok,
                  padx=18, pady=5, bd=0).pack(side='left', padx=4)

        tk.Button(btn_row, text='Cancel',
                  font=self.fn['small'],
                  bg=self.C('bg_widget'),
                  fg=self.C('text_dim'),
                  relief='flat',
                  activebackground=self.C('bg_hover'),
                  cursor='hand2',
                  command=dlg.destroy,
                  padx=12, pady=5, bd=0).pack(side='left', padx=4)

        dlg.bind('<Return>', lambda e: ok())
        dlg.bind('<Escape>', lambda e: dlg.destroy())

    def _remove_sel(self):
        if not self._sel_rows:
            self._st('No rows selected.', self.C('text_dim')); return
        for idx in sorted(self._sel_rows, reverse=True):
            if idx < len(self._jobs):
                self._jobs.pop(idx)
        self._sel_rows.clear()
        self._full_rebuild()
        self._refresh_counts()

    def _clear_list(self):
        self._jobs.clear(); self._sel_rows.clear()
        for w in self._row_w.values(): w['row'].destroy()
        self._row_w.clear()
        self._refresh_counts()
        self._prog_var.set(0); self._overall_var.set('')

    def _full_rebuild(self):
        jobs = list(self._jobs)
        for w in self._row_w.values(): w['row'].destroy()
        self._row_w.clear(); self._jobs.clear()
        for j in jobs:
            self._jobs.append(j)
            self._render_row(len(self._jobs)-1, j)

    # ──────────────────────────────────────────────────────────────────────
    #  BATCH WORKER
    # ──────────────────────────────────────────────────────────────────────

    def _start(self, mode):
        if self._running:
            self._st('⚠  Already running.', self.C('warn')); return
        if not self._jobs:
            self._st('⚠  No files in queue.', self.C('danger')); return
        pw = self._pw_var.get()
        if not pw:
            self._st('⚠  Passphrase is empty.', self.C('danger')); return

        for job in self._jobs:
            job.mode = mode; job.status = 'WAITING'
            job.bytes_done = 0; job.error = ''
            job.dst = enc_dst(job.src) if mode=='encrypt' else dec_dst(job.src)
        for idx, w in self._row_w.items():
            w['mode'].set(mode); self._sync_row(idx)

        self._running = True; self._stop_ev.clear()
        self._btn_enc_f.configure(state='disabled')
        self._btn_dec_f.configure(state='disabled')
        self._btn_stop.configure(state='normal')
        self._prog_var.set(0)
        self._overall_var.set(f'0 / {len(self._jobs)}')

        threading.Thread(target=self._worker,
                         args=(list(self._jobs), pw),
                         daemon=True).start()

    def _stop(self):
        self._stop_ev.set()
        self._st('Stopping…', self.C('warn'))

    def _worker(self, jobs, pw):
        sem = threading.Semaphore(MAX_WORKERS)

        def do_one(idx, job):
            try:
                sem.acquire()
                if self._stop_ev.is_set():
                    job.status = 'SKIPPED'
                    self._ui_q.put(('sync', idx)); return
                job.status = 'RUNNING'
                self._ui_q.put(('sync', idx))
                t0 = time.monotonic()

                def prog(done, tot):
                    job.bytes_done = done
                    self._ui_q.put(('sync', idx))

                if job.mode == 'encrypt':
                    LiquidStateCipher.encrypt_file(job.src, job.dst, pw, prog)
                else:
                    LiquidStateCipher.decrypt_file(job.src, job.dst, pw, prog)

                job.bytes_done = job.size
                job.elapsed    = time.monotonic() - t0
                job.status     = 'DONE'
            except Exception as ex:
                job.status = 'ERROR'
                job.error  = str(ex)[:80]
            finally:
                self._ui_q.put(('sync', idx))
                sem.release()

        threads = [threading.Thread(target=do_one, args=(i,j), daemon=True)
                   for i,j in enumerate(jobs)]
        for t in threads: t.start()
        for t in threads: t.join()
        self._ui_q.put(('done',))

    def _poll(self):
        try:
            while True:
                msg = self._ui_q.get_nowait()
                if msg[0] == 'sync': self._sync_row(msg[1])
                elif msg[0] == 'done': self._finish()
        except queue.Empty:
            pass
        if self._running:
            n    = len(self._jobs)
            done = sum(1 for j in self._jobs
                       if j.status in ('DONE','ERROR','SKIPPED'))
            self._prog_var.set(int(done*100/n) if n else 0)
            ok  = sum(1 for j in self._jobs if j.status=='DONE')
            err = sum(1 for j in self._jobs if j.status=='ERROR')
            self._overall_var.set(f'{done}/{n}  ·  {ok} ok  ·  {err} err')
        self.after(80, self._poll)

    def _finish(self):
        self._running = False
        self._btn_enc_f.configure(state='normal')
        self._btn_dec_f.configure(state='normal')
        self._btn_stop.configure(state='disabled')
        n    = len(self._jobs)
        ok   = sum(1 for j in self._jobs if j.status=='DONE')
        err  = sum(1 for j in self._jobs if j.status=='ERROR')
        skip = sum(1 for j in self._jobs if j.status=='SKIPPED')
        self._prog_var.set(100 if not err and not skip else
                           int(ok*100/n) if n else 0)
        self._overall_var.set(
            f'{n} files  ·  {ok} done  ·  {err} err'
            + (f'  ·  {skip} skipped' if skip else ''))
        col = self.C('success') if not err and not skip else self.C('warn')
        self._st(f'✓  Done  ·  {ok} ok'
                 + (f'  ·  {err} failed' if err else '')
                 + (f'  ·  {skip} skipped' if skip else ''), col)
        for i in range(n): self._sync_row(i)

    # ──────────────────────────────────────────────────────────────────────
    #  TEXT TAB LOGIC
    # ──────────────────────────────────────────────────────────────────────

    def _txt_enc(self):
        pt = self.txt_in.get('1.0','end-1c').strip()
        pw = self._pw_var.get()
        if not pt: self._st('⚠ Input empty.', self.C('danger')); return
        if not pw: self._st('⚠ Passphrase empty.', self.C('danger')); return
        try:
            self._btn_enc_t.configure(state='disabled', text=' ⏳ ')
            self.update()
            r = LiquidStateCipher.encrypt_text(pt, pw)
            self._tout(r)
            self._st(f'✓  Encrypted  ·  {len(pt.encode())} B → {len(r)} chars',
                     self.C('success'))
        except Exception as e:
            self._tout(f'[ERROR]\n{e}')
            self._st(f'✗  {e}', self.C('danger'))
        finally:
            self._btn_enc_t.configure(state='normal', text='  🔒  ENCRYPT TEXT  ')

    def _txt_dec(self):
        ct = self.txt_in.get('1.0','end-1c').strip()
        pw = self._pw_var.get()
        if not ct: self._st('⚠ Input empty.', self.C('danger')); return
        if not pw: self._st('⚠ Passphrase empty.', self.C('danger')); return
        try:
            self._btn_dec_t.configure(state='disabled', text=' ⏳ ')
            self.update()
            r = LiquidStateCipher.decrypt_text(ct, pw)
            self._tout(r)
            self._st(f'✓  Decrypted  ·  {len(r.encode())} bytes', self.C('success'))
        except ValueError as e:
            self._tout(f'[FAILED]\n\n{e}')
            self._st(f'✗  {e}', self.C('danger'))
        except Exception as e:
            self._tout(f'[ERROR]\n\n{e}')
            self._st(f'✗  {e}', self.C('danger'))
        finally:
            self._btn_dec_t.configure(state='normal', text='  🔓  DECRYPT TEXT  ')

    def _tout(self, text):
        self.txt_out.configure(state='normal')
        self.txt_out.delete('1.0','end')
        self.txt_out.insert('1.0', text)
        self.txt_out.configure(state='disabled')

    def _txt_copy(self):
        o = self.txt_out.get('1.0','end-1c').strip()
        if o:
            self.clipboard_clear(); self.clipboard_append(o)
            self._st('Copied.', self.C('success'))
        else:
            self._st('Nothing to copy.', self.C('text_dim'))

    def _txt_swap(self):
        i = self.txt_in.get('1.0','end-1c').strip()
        o = self.txt_out.get('1.0','end-1c').strip()
        self.txt_in.delete('1.0','end'); self.txt_in.insert('1.0', o)
        self._tout(i)

    def _txt_clear(self):
        self.txt_in.delete('1.0','end'); self._tout('')

    # ──────────────────────────────────────────────────────────────────────
    #  SHARED HELPERS
    # ──────────────────────────────────────────────────────────────────────

    def _center(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f'{w}x{h}+{(sw-w)//2}+{(sh-h)//2}')

    def _st(self, msg, col=None):
        self._sv.set(msg)
        self._slb.configure(fg=col or self.C('text_sec'))

    def _toggle_pw(self):
        self._pw_visible = not self._pw_visible
        self._pw_entry.configure(show='' if self._pw_visible else '●')

    def _pw_changed(self, *_):
        pw = self._pw_var.get()
        if not pw: self._str_var.set(''); return
        s = sum([len(pw)>=12, any(c.isupper() for c in pw),
                 any(c.isdigit() for c in pw),
                 any(not c.isalnum() for c in pw)])
        ls = ['WEAK ▪▫▫▫','WEAK ▪▫▫▫','FAIR ▪▪▫▫','GOOD ▪▪▪▫','STRONG ▪▪▪▪']
        cs = [self.C('danger'),self.C('danger'),self.C('warn'),'#eab308',self.C('success')]
        self._str_var.set(ls[s])
        self._str_lbl.configure(fg=cs[s])


# ─────────────────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    # Suppress Windows console window when run via PyInstaller --windowed
    if sys.platform == 'win32':
        try:
            import ctypes
            ctypes.windll.user32.ShowWindow(
                ctypes.windll.kernel32.GetConsoleWindow(), 0)
        except Exception:
            pass
    app = VoidVaultApp()
    app.mainloop()


if __name__ == '__main__':
    main()
