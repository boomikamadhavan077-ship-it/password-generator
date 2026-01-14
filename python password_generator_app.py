import os
import json
import base64
import secrets
import string
import threading
import time
import datetime
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog

# External libs
try:
    import ttkbootstrap as tb
    from ttkbootstrap.constants import *
except Exception as e:
    raise RuntimeError("Please install ttkbootstrap: pip install ttkbootstrap") from e

try:
    import pyperclip
except Exception:
    pyperclip = None

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------- Paths & defaults ----------------
VAULT_FILE = "vault.json"
HISTORY_FILE = "history.json"
KEY_FILE = "app_key.enc"
SETTINGS_FILE = "settings.json"

DEFAULT_SETTINGS = {
    "theme": "ios_dark",
    "auto_expiry_days": 90,
    "auto_generate_interval": 5,
    "auto_generate_enabled": False,
    "hide_lookalikes": True
}

KDF_ITER = 200_000

# Ensure files exist
def ensure_files_exist():
    if not os.path.exists(VAULT_FILE):
        with open(VAULT_FILE, "w", encoding="utf-8") as f:
            json.dump([], f, indent=2)
    if not os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump([], f, indent=2)
    if not os.path.exists(SETTINGS_FILE):
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_SETTINGS, f, indent=2)

ensure_files_exist()

def load_settings():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            s = json.load(f)
            for k, v in DEFAULT_SETTINGS.items():
                s.setdefault(k, v)
            return s
    except Exception:
        return DEFAULT_SETTINGS.copy()

def save_settings(s):
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(s, f, indent=2)

# ---------- Crypto helpers ----------
def generate_app_key():
    return AESGCM.generate_key(bit_length=256)

def derive_key_from_passphrase(passphrase: str, salt: bytes, iterations=KDF_ITER) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(passphrase.encode("utf-8"))

def encrypt_app_key(app_key: bytes, passphrase: str):
    salt = secrets.token_bytes(16)
    derived = derive_key_from_passphrase(passphrase, salt)
    aesgcm = AESGCM(derived)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, app_key, None)
    blob = {
        "salt": base64.b64encode(salt).decode('utf-8'),
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "ct": base64.b64encode(ct).decode('utf-8'),
        "iterations": KDF_ITER
    }
    with open(KEY_FILE, "w", encoding="utf-8") as f:
        json.dump(blob, f, indent=2)
    return True

def load_app_key_with_passphrase(passphrase: str):
    if not os.path.exists(KEY_FILE):
        app_key = generate_app_key()
        encrypt_app_key(app_key, passphrase)
        return app_key
    try:
        with open(KEY_FILE, "r", encoding="utf-8") as f:
            blob = json.load(f)
        salt = base64.b64decode(blob["salt"])
        nonce = base64.b64decode(blob["nonce"])
        ct = base64.b64decode(blob["ct"])
        iterations = blob.get("iterations", KDF_ITER)
        derived = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(passphrase.encode("utf-8"))
        aesgcm = AESGCM(derived)
        app_key = aesgcm.decrypt(nonce, ct, None)
        return app_key
    except Exception as e:
        raise e

def encrypt_with_appkey(plaintext: str, app_key: bytes):
    aes = AESGCM(app_key)
    nonce = secrets.token_bytes(12)
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce).decode('utf-8'), base64.b64encode(ct).decode('utf-8')

def decrypt_with_appkey(nonce_b64: str, ct_b64: str, app_key: bytes):
    aes = AESGCM(app_key)
    nonce = base64.b64decode(nonce_b64)
    ct = base64.b64decode(ct_b64)
    pt = aes.decrypt(nonce, ct, None)
    return pt.decode('utf-8')

# ---------- Password generation & analysis ----------
COMMON_WORDS = {"password","welcome","admin","letmein","qwerty","123456","abc123","iloveyou","monkey","dragon"}
KEYBOARD_SEQUENCES = ["qwerty","asdfgh","zxcvbn","12345","67890","!@#$%"]

def has_sequence(s, length=4):
    s_low = s.lower()
    for i in range(len(s_low)-length+1):
        chunk = s_low[i:i+length]
        if all(ord(chunk[j+1]) - ord(chunk[j]) == 1 for j in range(len(chunk)-1)):
            return True
        if chunk.isdigit():
            if all(int(chunk[j+1]) - int(chunk[j]) == 1 for j in range(len(chunk)-1)):
                return True
    return False

def analyze_password(pw):
    issues = []
    score = 0
    length = len(pw)
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 15
    else:
        score += max(0, length*2)
    categories = 0
    if any(c.islower() for c in pw): categories += 1
    if any(c.isupper() for c in pw): categories += 1
    if any(c.isdigit() for c in pw): categories += 1
    if any(c in string.punctuation for c in pw): categories += 1
    score += categories * 15
    if any(pw.count(ch) > max(2, length//4) for ch in set(pw)):
        issues.append("Repeated characters")
        score -= 10
    if has_sequence(pw, 4):
        issues.append("Contains increasing sequence")
        score -= 15
    lower = pw.lower()
    for w in COMMON_WORDS:
        if w in lower:
            issues.append(f"Contains common word: {w}")
            score -= 25
    for seq in KEYBOARD_SEQUENCES:
        if seq in lower:
            issues.append("Keyboard pattern")
            score -= 15
    score = max(0, min(100, score))
    if score >= 80: cat = "Very Strong"
    elif score >= 60: cat = "Strong"
    elif score >= 40: cat = "Medium"
    elif score >= 20: cat = "Weak"
    else: cat = "Very Weak"
    return {"score": score, "category": cat, "issues": issues}

def generate_password(length=16, use_upper=True, use_digits=True, use_symbols=True, custom_charset=None, exclude_chars=None, hide_lookalikes=True):
    pools = [string.ascii_lowercase]
    if use_upper: pools.append(string.ascii_uppercase)
    if use_digits: pools.append(string.digits)
    if use_symbols: pools.append("!@#$%^&*()-_=+[]{};:,.<>?/")
    if custom_charset: pools.append(custom_charset)
    all_chars = "".join(pools)
    if exclude_chars:
        all_chars = "".join(ch for ch in all_chars if ch not in set(exclude_chars))
    if hide_lookalikes:
        lookalikes = "0O1Il"
        all_chars = "".join(ch for ch in all_chars if ch not in set(lookalikes))
    if not all_chars:
        return ""
    password_chars = []
    for p in pools:
        if p:
            choices = [c for c in p if (not exclude_chars or c not in exclude_chars) and (not hide_lookalikes or c not in "0O1Il")]
            if choices:
                password_chars.append(secrets.choice(choices))
    while len(password_chars) < length:
        password_chars.append(secrets.choice(all_chars))
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])

# Vault & history helpers
def load_vault():
    try:
        with open(VAULT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_vault(data):
    with open(VAULT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def load_history():
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_history(data):
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

# Auto generator thread
class AutoGenerator(threading.Thread):
    def __init__(self, get_params, on_generated, stop_event):
        super().__init__(daemon=True)
        self.get_params = get_params
        self.on_generated = on_generated
        self.stop_event = stop_event

    def run(self):
        while not self.stop_event.is_set():
            params = self.get_params()
            interval = max(1, params.get("interval", 5))
            pw = generate_password(
                length=params.get("length",16),
                use_upper=params.get("upper",True),
                use_digits=params.get("digits",True),
                use_symbols=params.get("symbols",True),
                custom_charset=params.get("custom"),
                exclude_chars=params.get("exclude"),
                hide_lookalikes=params.get("hide_lookalikes", True)
            )
            try:
                self.on_generated(pw)
            except Exception:
                pass
            for _ in range(interval):
                if self.stop_event.is_set():
                    break
                time.sleep(1)

# ---------- UI App ----------
class PasswordManagerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Password Generator — iOS Style (Final)")
        self.root.geometry("1100x720")
        self.settings = load_settings()
        theme = "superhero" if self.settings.get("theme")=="ios_dark" else "flatly"
        self.style = tb.Style(theme=theme)
        self.app_key = None
        self.auto_gen_thread = None
        self.auto_gen_stop = threading.Event()
        self.custom_charset = ""
        self.exclude_chars = ""
        self.hide_lookalikes = self.settings.get("hide_lookalikes", True)
        self.build_master_screen()

    def build_master_screen(self):
        for w in self.root.winfo_children(): w.destroy()
        frame = ttk.Frame(self.root, padding=20); frame.pack(expand=True)
        ttk.Label(frame, text="Secure Password Manager", font=("Helvetica", 20, "bold")).pack(pady=(0,12))
        ttk.Label(frame, text="Enter Master Passphrase to unlock or create a new one:").pack()
        self.master_entry = ttk.Entry(frame, width=40, show="*"); self.master_entry.pack(pady=8)
        btn_frame = ttk.Frame(frame); btn_frame.pack(pady=6)
        ttk.Button(btn_frame, text="Unlock / Create", command=self.handle_master_unlock).grid(row=0, column=0, padx=6)
        ttk.Button(btn_frame, text="Reset Key (danger)", command=self.reset_key_prompt).grid(row=0, column=1, padx=6)

    def handle_master_unlock(self):
        pw = self.master_entry.get().strip()
        if not pw:
            messagebox.showwarning("Required", "Enter a master passphrase.")
            return
        try:
            self.app_key = load_app_key_with_passphrase(pw)
        except Exception as e:
            messagebox.showerror("Unlock failed", f"Could not unlock key: {e}")
            return
        self.build_main_ui()

    def reset_key_prompt(self):
        if not messagebox.askyesno("Reset key", "This will create a new encryption key and you will lose access to previous saves. Continue?"):
            return
        pw = simpledialog.askstring("New master passphrase", "Enter NEW master passphrase:", show="*")
        if not pw:
            messagebox.showwarning("Required", "Enter a passphrase"); return
        new_key = generate_app_key()
        encrypt_app_key(new_key, pw)
        messagebox.showinfo("Reset", "New key created.")
        try:
            self.app_key = load_app_key_with_passphrase(pw)
            self.build_main_ui()
        except Exception as e:
            messagebox.showerror("Error", f"Could not load new key: {e}")

    def build_main_ui(self):
        for w in self.root.winfo_children(): w.destroy()
        top = ttk.Frame(self.root, padding=8); top.pack(fill="x")
        left_top = ttk.Frame(top); left_top.pack(side="left", anchor="w")
        ttk.Label(left_top, text=f"User: Local", font=("Segoe UI", 12, "bold")).pack(side="left")
        right_top = ttk.Frame(top); right_top.pack(side="right")
        ttk.Button(right_top, text="Export Vault", command=self.export_vault).pack(side="right", padx=6)
        ttk.Button(right_top, text="Import Vault", command=self.import_vault).pack(side="right", padx=6)
        ttk.Button(right_top, text="Sync (save copy)", command=self.sync_vault).pack(side="right", padx=6)
        ttk.Button(right_top, text="Theme", command=self.toggle_theme).pack(side="right", padx=6)

        container = ttk.Frame(self.root, padding=10); container.pack(fill="both", expand=True)
        left = ttk.Frame(container); left.pack(side="left", fill="both", expand=True, padx=(0,8))
        sf = ttk.Frame(left, padding=6, relief="ridge"); sf.pack(fill="x")
        ttk.Label(sf, text="Search:").grid(row=0, column=0, sticky="w")
        self.search_var = tk.StringVar(); self.search_var.trace_add("write", lambda *a: self.refresh_vault_list())
        ttk.Entry(sf, textvariable=self.search_var, width=30).grid(row=0, column=1, padx=6)
        ttk.Button(sf, text="Clear", command=lambda: self.search_var.set("")).grid(row=0, column=2, padx=6)
        ttk.Label(sf, text="Group:").grid(row=1, column=0, sticky="w", pady=(6,0))
        self.group_filter = tk.StringVar(value="All")
        groups = ["All","Work","Social","Banking","Apps","Other"]
        ttk.OptionMenu(sf, self.group_filter, "All", *groups, command=lambda e: self.refresh_vault_list()).grid(row=1, column=1, sticky="w", padx=6, pady=(6,0))
        ttk.Label(sf, text="Expired >").grid(row=1, column=2, sticky="w", pady=(6,0))
        self.expiry_days_var = tk.IntVar(value=self.settings.get("auto_expiry_days", 90))
        ttk.Spinbox(sf, from_=1, to=3650, textvariable=self.expiry_days_var, width=6).grid(row=1, column=3, sticky="w", padx=6, pady=(6,0))

        cols = ("id","label","group","created","due_status")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", height=20)
        for c in cols:
            self.tree.heading(c, text=c.capitalize()); self.tree.column(c, anchor="w")
        self.tree.column("label", width=240); self.tree.pack(fill="both", expand=True, pady=6)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.on_select_vault())
        left_btns = ttk.Frame(left); left_btns.pack(fill="x", pady=6)
        ttk.Button(left_btns, text="Reveal", command=self.reveal_selected).pack(side="left", padx=6)
        ttk.Button(left_btns, text="Delete", command=self.delete_selected).pack(side="left", padx=6)
        ttk.Button(left_btns, text="Auto-fill Selected", command=self.autofill_selected).pack(side="left", padx=6)
        ttk.Button(left_btns, text="New Group", command=self.create_group_prompt).pack(side="right", padx=6)

        right = ttk.Frame(container); right.pack(side="right", fill="both", expand=True)
        gen_card = ttk.Frame(right, padding=12, relief="ridge"); gen_card.pack(fill="x", pady=(0,8))

        ttk.Label(gen_card, text="Generate Password", font=("Segoe UI", 14, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(gen_card, text="Length:").grid(row=1, column=0, sticky="w", pady=6)
        self.len_var = tk.IntVar(value=16)
        ttk.Spinbox(gen_card, from_=4, to=128, textvariable=self.len_var, width=6).grid(row=1, column=1, sticky="w", pady=6)

        self.upper_var = tk.BooleanVar(value=True); self.digits_var = tk.BooleanVar(value=True); self.symbol_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(gen_card, text="Uppercase", variable=self.upper_var).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(gen_card, text="Digits", variable=self.digits_var).grid(row=2, column=1, sticky="w")
        ttk.Checkbutton(gen_card, text="Symbols", variable=self.symbol_var).grid(row=2, column=2, sticky="w")

        ttk.Label(gen_card, text="Custom charset (optional):").grid(row=3, column=0, sticky="w", pady=(8,0))
        self.custom_entry = ttk.Entry(gen_card, width=40); self.custom_entry.grid(row=3, column=1, columnspan=2, pady=(8,0))
        ttk.Label(gen_card, text="Exclude chars:").grid(row=4, column=0, sticky="w", pady=6)
        self.exclude_entry = ttk.Entry(gen_card, width=40); self.exclude_entry.grid(row=4, column=1, columnspan=2, pady=6)
        self.hide_lookalikes_var = tk.BooleanVar(value=self.settings.get("hide_lookalikes", True))
        ttk.Checkbutton(gen_card, text="Hide lookalike chars (0,O,1,I,l)", variable=self.hide_lookalikes_var).grid(row=5, column=0, columnspan=2, sticky="w")

        # --- VISIBLE GENERATED PASSWORD BOX (Option A: iOS rounded white entry) ---
        ttk.Label(gen_card, text="Generated Password (visible):").grid(row=6, column=0, sticky="w", pady=(10,4))
        self.generated_var = tk.StringVar()
        # create a Frame to simulate iOS rounded white box with padding
        vis_frame = ttk.Frame(gen_card, padding=(6,4), style="Card.TFrame")
        vis_frame.grid(row=6, column=1, columnspan=2, sticky="w", padx=(0,0), pady=(10,4))
        # entry inside with white background
        self.generated_display = ttk.Entry(vis_frame, textvariable=self.generated_var, font=("Segoe UI", 12), width=36)
        self.generated_display.pack(fill="x", expand=True)
        # make background white-like for entry
        try:
            self.generated_display.configure(background="#ffffff")
        except Exception:
            pass
        # -----------------------------------------------------------------------

        # actions
        ttk.Button(gen_card, text="Generate", command=self.cmd_generate).grid(row=7, column=0, pady=(10,0))
        ttk.Button(gen_card, text="Copy", command=self.cmd_copy).grid(row=7, column=1, pady=(10,0))
        ttk.Button(gen_card, text="Save to Vault", command=self.cmd_save_to_vault).grid(row=7, column=2, pady=(10,0))
        ttk.Button(gen_card, text="Save to History", command=self.cmd_save_to_history).grid(row=8, column=0, pady=(8,0))

        ttk.Label(gen_card, text="Strength:").grid(row=8, column=1, sticky="e", pady=(8,0))
        self.str_var = tk.StringVar(value="—"); ttk.Label(gen_card, textvariable=self.str_var).grid(row=8, column=2, sticky="w", pady=(8,0))
        self.str_bar = ttk.Progressbar(gen_card, length=240, mode="determinate"); self.str_bar.grid(row=9, column=0, columnspan=3, pady=(6,0))

        ag_frame = ttk.Frame(gen_card); ag_frame.grid(row=10, column=0, columnspan=3, pady=(10,0))
        ttk.Label(ag_frame, text="Auto-generate every (sec):").pack(side="left")
        self.ag_interval = tk.IntVar(value=self.settings.get("auto_generate_interval", 5))
        ttk.Spinbox(ag_frame, from_=1, to=3600, textvariable=self.ag_interval, width=6).pack(side="left", padx=6)
        ttk.Button(ag_frame, text="Start Auto", command=self.start_auto_generate).pack(side="left", padx=6)
        ttk.Button(ag_frame, text="Stop Auto", command=self.stop_auto_generate).pack(side="left", padx=6)

        # Vault entry card
        edit_card = ttk.Frame(right, padding=12, relief="ridge"); edit_card.pack(fill="both", expand=True)
        ttk.Label(edit_card, text="Vault Entry", font=("Segoe UI", 14, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(edit_card, text="Label:").grid(row=1, column=0, sticky="w", pady=6)
        self.label_entry = ttk.Entry(edit_card, width=36); self.label_entry.grid(row=1, column=1, pady=6)
        ttk.Label(edit_card, text="Group:").grid(row=2, column=0, sticky="w", pady=6)
        self.group_entry = tk.StringVar(value="Other"); ttk.OptionMenu(edit_card, self.group_entry, "Other", "Work","Social","Banking","Apps","Other").grid(row=2, column=1, sticky="w", pady=6)
        ttk.Label(edit_card, text="Notes:").grid(row=3, column=0, sticky="nw", pady=6)
        self.notes_text = tk.Text(edit_card, height=4, width=40); self.notes_text.grid(row=3, column=1, pady=6)
        ttk.Label(edit_card, text="Due (expiry date, optional):").grid(row=4, column=0, sticky="w", pady=6)
        self.due_entry = ttk.Entry(edit_card, width=20); self.due_entry.insert(0, ""); self.due_entry.grid(row=4, column=1, sticky="w", pady=6)
        ttk.Button(edit_card, text="Pick Date", command=self.pick_due_date).grid(row=4, column=2, sticky="w", padx=6)
        ttk.Button(edit_card, text="Save New Entry", command=self.save_new_entry).grid(row=5, column=0, pady=(10,0))
        ttk.Button(edit_card, text="Update Selected Entry", command=self.update_selected_entry).grid(row=5, column=1, pady=(10,0))
        ttk.Button(edit_card, text="Clear Form", command=self.clear_entry_form).grid(row=5, column=2, pady=(10,0))

        bottom = ttk.Frame(self.root, padding=8); bottom.pack(fill="x")
        ttk.Button(bottom, text="View History", command=self.view_history).pack(side="left", padx=6)
        ttk.Button(bottom, text="Export Key", command=self.export_key).pack(side="left", padx=6)
        ttk.Button(bottom, text="Settings", command=self.open_settings).pack(side="right", padx=6)

        self.refresh_vault_list()
        self.pw_last = ""
        self.generated_var.set("")

    # ---------- Utility functions ----------
    def toggle_theme(self):
        current = self.settings.get("theme","ios_dark")
        if current == "ios_dark":
            self.settings["theme"] = "ios_light"
            self.style.theme_use("flatly")
        else:
            self.settings["theme"] = "ios_dark"
            self.style.theme_use("superhero")
        save_settings(self.settings)

    def pick_due_date(self):
        ans = simpledialog.askstring("Pick date", "Enter due date (YYYY-MM-DD) or leave blank:")
        if ans:
            try:
                datetime.date.fromisoformat(ans)
                self.due_entry.delete(0, tk.END); self.due_entry.insert(0, ans)
            except Exception:
                messagebox.showwarning("Invalid", "Date must be YYYY-MM-DD")

    def refresh_vault_list(self):
        for r in self.tree.get_children(): self.tree.delete(r)
        vault = load_vault()
        kw = self.search_var.get().strip().lower()
        group_filter = self.group_filter.get()
        expiry_days = self.expiry_days_var.get()
        for item in vault:
            label = item.get("label",""); group = item.get("group","Other"); created = item.get("created","")
            due_str = item.get("due"); expired_flag = ""
            if due_str:
                try:
                    due_date = datetime.date.fromisoformat(due_str)
                    if (datetime.date.today() - due_date).days >= expiry_days:
                        expired_flag = "EXPIRED"
                except Exception:
                    pass
            if kw and kw not in label.lower(): continue
            if group_filter != "All" and group != group_filter: continue
            self.tree.insert("", "end", values=(item.get("id"), label, group, created, expired_flag))

    def on_select_vault(self):
        sel = self.tree.focus()
        if not sel: return
        vals = self.tree.item(sel, "values"); entry_id = vals[0]
        vault = load_vault()
        match = next((x for x in vault if str(x.get("id"))==str(entry_id)), None)
        if not match: return
        self.label_entry.delete(0, tk.END); self.label_entry.insert(0, match.get("label",""))
        self.group_entry.set(match.get("group","Other"))
        self.notes_text.delete("1.0", tk.END); self.notes_text.insert("1.0", match.get("notes",""))
        self.due_entry.delete(0, tk.END); self.due_entry.insert(0, match.get("due",""))

    def reveal_selected(self):
        sel = self.tree.focus()
        if not sel:
            messagebox.showwarning("Select", "Select an entry to reveal"); return
        vals = self.tree.item(sel, "values"); entry_id = vals[0]
        vault = load_vault()
        match = next((x for x in vault if str(x.get("id"))==str(entry_id)), None)
        if not match:
            messagebox.showerror("Not found", "Entry not found"); return
        try:
            plain = decrypt_with_appkey(match["nonce"], match["ct"], self.app_key)
        except Exception as e:
            messagebox.showerror("Decrypt failed", f"Could not decrypt entry: {e}"); return
        dlg = tk.Toplevel(self.root); dlg.title("Reveal password"); dlg.geometry("520x160")
        ttk.Label(dlg, text=f"Label: {match.get('label','')}").pack(anchor="w", padx=10, pady=(8,4))
        ent = ttk.Entry(dlg, width=64); ent.pack(padx=10); ent.insert(0, plain)
        def copy_local():
            if pyperclip:
                pyperclip.copy(plain)
            else:
                self.root.clipboard_clear(); self.root.clipboard_append(plain)
            messagebox.showinfo("Copied", "Password copied to clipboard")
        ttk.Button(dlg, text="Copy", command=copy_local).pack(pady=8)

    def delete_selected(self):
        sel = self.tree.focus()
        if not sel: messagebox.showwarning("Select", "Select entry to delete"); return
        vals = self.tree.item(sel, "values"); entry_id = vals[0]
        if not messagebox.askyesno("Confirm", "Delete this entry?"): return
        vault = load_vault()
        new = [x for x in vault if str(x.get("id"))!=str(entry_id)]
        save_vault(new); messagebox.showinfo("Deleted", "Entry removed"); self.refresh_vault_list()

    def autofill_selected(self):
        sel = self.tree.focus()
        if not sel: messagebox.showwarning("Select", "Select entry to autofill"); return
        vals = self.tree.item(sel, "values"); entry_id = vals[0]
        vault = load_vault(); match = next((x for x in vault if str(x.get("id"))==str(entry_id)), None)
        if not match: messagebox.showerror("Not found", "Entry not found"); return
        try:
            plain = decrypt_with_appkey(match["nonce"], match["ct"], self.app_key)
        except Exception as e:
            messagebox.showerror("Decrypt failed", f"Could not decrypt: {e}"); return
        sim = tk.Toplevel(self.root); sim.title("Auto-fill Simulator"); sim.geometry("420x200")
        ttk.Label(sim, text=f"Filling for: {match.get('label')}").pack(pady=(8,6))
        ttk.Label(sim, text="Username:").pack(anchor="w", padx=12)
        user_ent = ttk.Entry(sim, width=40); user_ent.pack(padx=12, pady=6)
        ttk.Label(sim, text="Password:").pack(anchor="w", padx=12)
        pass_ent = ttk.Entry(sim, width=40); pass_ent.pack(padx=12, pady=6)
        pass_ent.insert(0, plain)
        def copy_and_close():
            if pyperclip:
                pyperclip.copy(pass_ent.get())
            else:
                self.root.clipboard_clear(); self.root.clipboard_append(pass_ent.get())
            messagebox.showinfo("Autofill", "Password copied to clipboard (simulator)"); sim.destroy()
        ttk.Button(sim, text="Copy Password (simulate autofill)", command=copy_and_close).pack(pady=8)

    def create_group_prompt(self):
        name = simpledialog.askstring("Group name", "Enter new group name (e.g., 'Social'):")
        if not name: return
        messagebox.showinfo("Created", f"Group '{name}' created.")

    # ---------- Generator commands ----------
    def cmd_generate(self):
        length = max(4, int(self.len_var.get()))
        custom = self.custom_entry.get().strip() or None
        exclude = self.exclude_entry.get().strip() or None
        hide = self.hide_lookalikes_var.get()
        pw = generate_password(length=length,
                               use_upper=self.upper_var.get(),
                               use_digits=self.digits_var.get(),
                               use_symbols=self.symbol_var.get(),
                               custom_charset=custom,
                               exclude_chars=exclude,
                               hide_lookalikes=hide)
        self.pw_last = pw
        # update visible display
        self.generated_var.set(pw)
        info = analyze_password(pw)
        self.update_strength_display(info)
        messagebox.showinfo("Generated", "Password generated and displayed in the visible box.")

    def update_strength_display(self, info):
        if isinstance(info, dict):
            score = info["score"]; cat = info["category"]
        else:
            score, cat = (0, "—")
        self.str_var.set(f"{cat} ({score}%)")
        try:
            self.str_bar["value"] = score
        except Exception:
            pass

    def cmd_copy(self):
        pw = getattr(self, "pw_last", "")
        if not pw:
            messagebox.showwarning("No password", "Generate password first"); return
        if pyperclip:
            pyperclip.copy(pw); messagebox.showinfo("Copied", "Password copied to clipboard")
        else:
            self.root.clipboard_clear(); self.root.clipboard_append(pw); messagebox.showinfo("Copied", "Password copied (tk)")

    def cmd_save_to_vault(self):
        pw = getattr(self, "pw_last", "")
        if not pw:
            messagebox.showwarning("No password", "Generate password first"); return
        label = simpledialog.askstring("Label", "Label for this password (e.g., 'Gmail'):")
        if not label: return
        group = simpledialog.askstring("Group", "Group/folder (Work, Social, Banking, Apps, Other):", initialvalue="Other")
        notes = simpledialog.askstring("Notes", "Any notes (optional):", initialvalue="")
        due = simpledialog.askstring("Due date", "Due/expiry date YYYY-MM-DD (optional):", initialvalue="")
        try:
            if due: datetime.date.fromisoformat(due)
        except Exception:
            messagebox.showwarning("Invalid date", "Due date format invalid; skip or retry."); return
        nonce, ct = encrypt_with_appkey(pw, self.app_key)
        entry = {"id": int(datetime.datetime.now().timestamp()*1000),"label": label,"group": group or "Other","notes": notes or "","created": datetime.datetime.now().isoformat(),"due": due or "","nonce": nonce,"ct": ct}
        vault = load_vault(); vault.append(entry); save_vault(vault)
        messagebox.showinfo("Saved", f"Saved '{label}' to vault (encrypted)."); self.refresh_vault_list()

    def cmd_save_to_history(self):
        pw = getattr(self, "pw_last", "")
        if not pw:
            messagebox.showwarning("No password", "Generate password first"); return
        nonce, ct = encrypt_with_appkey(pw, self.app_key)
        entry = {"id": int(datetime.datetime.now().timestamp()*1000),"cipher_nonce": nonce,"cipher_text": ct,"created": datetime.datetime.now().isoformat()}
        hist = load_history(); hist.append(entry); save_history(hist); messagebox.showinfo("Saved", "Saved generated password to history (encrypted).")

    # ---------- Vault CRUD ----------
    def save_new_entry(self):
        label = self.label_entry.get().strip()
        if not label: messagebox.showwarning("Required", "Label required"); return
        notes = self.notes_text.get("1.0","end").strip(); group = self.group_entry.get(); due = self.due_entry.get().strip()
        if due:
            try:
                datetime.date.fromisoformat(due)
            except Exception:
                messagebox.showwarning("Invalid date","Due date must be YYYY-MM-DD"); return
        pw = simpledialog.askstring("Password to save", "Enter the password to save (or paste generated):", show="*")
        if not pw: return
        nonce, ct = encrypt_with_appkey(pw, self.app_key)
        entry = {"id": int(datetime.datetime.now().timestamp()*1000),"label": label,"group": group,"notes": notes,"created": datetime.datetime.now().isoformat(),"due": due,"nonce": nonce,"ct": ct}
        vault = load_vault(); vault.append(entry); save_vault(vault); messagebox.showinfo("Saved", f"Saved '{label}'"); self.refresh_vault_list()

    def update_selected_entry(self):
        sel = self.tree.focus()
        if not sel: messagebox.showwarning("Select", "Select entry to update"); return
        vals = self.tree.item(sel, "values"); entry_id = vals[0]
        vault = load_vault()
        idx = next((i for i,x in enumerate(vault) if str(x.get("id"))==str(entry_id)), None)
        if idx is None: messagebox.showerror("Not found", "Entry not found"); return
        label = self.label_entry.get().strip(); notes = self.notes_text.get("1.0","end").strip(); group = self.group_entry.get(); due = self.due_entry.get().strip()
        if due:
            try:
                datetime.date.fromisoformat(due)
            except Exception:
                messagebox.showwarning("Invalid date","Due date format invalid"); return
        vault[idx]["label"] = label; vault[idx]["notes"] = notes; vault[idx]["group"] = group; vault[idx]["due"] = due
        save_vault(vault); messagebox.showinfo("Updated","Entry updated"); self.refresh_vault_list()

    def clear_entry_form(self):
        self.label_entry.delete(0, tk.END); self.group_entry.set("Other"); self.notes_text.delete("1.0", tk.END); self.due_entry.delete(0, tk.END)

    # ---------- History view ----------
    def view_history(self):
        hist = load_history()
        if not hist: messagebox.showinfo("No history","No saved generated passwords"); return
        top = tk.Toplevel(self.root); top.title("Generated Password History"); top.geometry("720x420")
        frame = ttk.Frame(top, padding=8); frame.pack(fill="both", expand=True)
        cols = ("id","created","action"); tree = ttk.Treeview(frame, columns=cols, show="headings", height=14)
        for c in cols: tree.heading(c, text=c.capitalize()); tree.column(c, anchor="w")
        tree.column("created", width=240); tree.pack(fill="both", expand=True)
        for e in hist: tree.insert("", "end", values=(e.get("id"), e.get("created"), ""))
        def reveal():
            sel = tree.focus(); 
            if not sel: messagebox.showwarning("Select","Select a row"); return
            vals = tree.item(sel, "values"); entry_id = vals[0]
            match = next((x for x in hist if str(x.get("id"))==str(entry_id)), None)
            if not match: messagebox.showerror("Not found","Not found"); return
            try:
                plain = decrypt_with_appkey(match["cipher_nonce"], match["cipher_text"], self.app_key)
            except Exception as e:
                messagebox.showerror("Decrypt failed", f"{e}"); return
            dlg = tk.Toplevel(top); dlg.title("Reveal Generated Password")
            ttk.Label(dlg, text=f"Created: {match.get('created')}").pack(anchor="w", padx=10, pady=(8,4))
            ent = ttk.Entry(dlg, width=60); ent.pack(padx=10); ent.insert(0, plain)
            ttk.Button(dlg, text="Copy", command=lambda: (pyperclip.copy(plain) if pyperclip else self.root.clipboard_append(plain))).pack(pady=8)
        def delete_item():
            sel = tree.focus(); 
            if not sel: messagebox.showwarning("Select","Select a row"); return
            vals = tree.item(sel, "values"); entry_id = vals[0]
            if not messagebox.askyesno("Confirm","Delete this history item?"): return
            new = [x for x in hist if str(x.get("id"))!=str(entry_id)]; save_history(new); top.destroy(); messagebox.showinfo("Deleted","Deleted")
        btns = ttk.Frame(frame); btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="Reveal", command=reveal).pack(side="left", padx=6)
        ttk.Button(btns, text="Delete", command=delete_item).pack(side="left", padx=6)
        ttk.Button(btns, text="Close", command=top.destroy).pack(side="right", padx=6)

    # ---------- Export / Import / Sync ----------
    def export_vault(self):
        path = filedialog.asksaveasfilename(title="Export vault file", defaultextension=".vault", initialfile="vault_export.vault")
        if not path: return
        try:
            with open(VAULT_FILE, "rb") as src, open(path, "wb") as dst: dst.write(src.read())
            messagebox.showinfo("Exported", f"Vault exported to {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not export: {e}")

    def import_vault(self):
        path = filedialog.askopenfilename(title="Select vault to import (.vault or json)")
        if not path: return
        if not messagebox.askyesno("Import", "Importing will overwrite current vault. Continue?"): return
        try:
            with open(path, "rb") as src, open(VAULT_FILE, "wb") as dst: dst.write(src.read())
            messagebox.showinfo("Imported", "Vault imported. Reloading list."); self.refresh_vault_list()
        except Exception as e:
            messagebox.showerror("Import failed", f"{e}")

    def sync_vault(self):
        folder = filedialog.askdirectory(title="Select folder to save a synced copy")
        if not folder: return
        dest = os.path.join(folder, f"vault_backup_{int(time.time())}.vault")
        try:
            with open(VAULT_FILE, "rb") as src, open(dest, "wb") as dst: dst.write(src.read())
            messagebox.showinfo("Synced", f"Vault copy saved to {dest}")
        except Exception as e:
            messagebox.showerror("Sync failed", f"{e}")

    def export_key(self):
        dest = filedialog.asksaveasfilename(title="Export key", defaultextension=".key", initialfile="pg_key_backup.key")
        if not dest: return
        try:
            with open(KEY_FILE, "rb") as src, open(dest, "wb") as dst: dst.write(src.read())
            messagebox.showinfo("Exported", f"Key exported to {dest}. Keep it safe.")
        except Exception as e:
            messagebox.showerror("Export failed", f"{e}")

    def open_settings(self):
        top = tk.Toplevel(self.root); top.title("Settings"); top.geometry("460x320")
        frame = ttk.Frame(top, padding=8); frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Settings", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Auto expiry (days):").pack(anchor="w", pady=(8,0))
        days_var = tk.IntVar(value=self.settings.get("auto_expiry_days", 90))
        ttk.Spinbox(frame, from_=1, to=3650, textvariable=days_var, width=8).pack(anchor="w", pady=(0,6))
        ttk.Label(frame, text="Hide lookalike chars:").pack(anchor="w", pady=(8,0))
        hl_var = tk.BooleanVar(value=self.settings.get("hide_lookalikes", True)); ttk.Checkbutton(frame, text="Hide 0,O,1,I,l", variable=hl_var).pack(anchor="w")
        def save_s():
            self.settings["auto_expiry_days"] = int(days_var.get()); self.settings["hide_lookalikes"] = bool(hl_var.get()); save_settings(self.settings); messagebox.showinfo("Saved", "Settings saved"); top.destroy()
        ttk.Button(frame, text="Save", command=save_s).pack(pady=12)

    # ---------- Auto generate ----------
    def start_auto_generate(self):
        if self.auto_gen_thread and self.auto_gen_thread.is_alive():
            messagebox.showinfo("Auto generate", "Already running"); return
        self.auto_gen_stop.clear()
        def get_params():
            return {
                "length": int(self.len_var.get()),
                "upper": bool(self.upper_var.get()),
                "digits": bool(self.digits_var.get()),
                "symbols": bool(self.symbol_var.get()),
                "custom": self.custom_entry.get().strip() or None,
                "exclude": self.exclude_entry.get().strip() or None,
                "hide_lookalikes": bool(self.hide_lookalikes_var.get()),
                "interval": int(self.ag_interval.get())
            }
        def on_generated(pw):
            try:
                self.root.after(0, lambda: self._handle_auto_generated(pw))
            except Exception:
                pass
        self.auto_gen_thread = AutoGenerator(get_params, on_generated, self.auto_gen_stop)
        self.auto_gen_thread.start(); messagebox.showinfo("Auto generate", "Auto-generation started")

    def stop_auto_generate(self):
        if not self.auto_gen_thread:
            messagebox.showinfo("Auto generate", "Not running"); return
        self.auto_gen_stop.set(); self.auto_gen_thread = None; messagebox.showinfo("Auto generate", "Stopped")

    def _handle_auto_generated(self, pw):
        # update visible display and save to history silently
        try:
            self.generated_var.set(pw)
            self.pw_last = pw
            info = analyze_password(pw); self.update_strength_display(info)
            nonce, ct = encrypt_with_appkey(pw, self.app_key)
            entry = {"id": int(time.time()*1000), "cipher_nonce": nonce, "cipher_text": ct, "created": datetime.datetime.now().isoformat()}
            hist = load_history(); hist.append(entry); save_history(hist)
            toast = tk.Toplevel(self.root); toast.overrideredirect(True); toast.geometry("+900+40"); ttk.Label(toast, text="Auto-generated saved to history", padding=8).pack(); self.root.after(1500, toast.destroy)
        except Exception:
            pass

    # ---------- Cleanup ----------
    def close_app(self):
        try:
            self.auto_gen_stop.set()
        except Exception:
            pass
        self.root.destroy()

# ---------- Run ----------
def main():
    root = tb.Window(themename="superhero")
    app = PasswordManagerApp(root)
    root.protocol("WM_DELETE_WINDOW", app.close_app)
    root.mainloop()

if __name__ == "__main__":
    main()  