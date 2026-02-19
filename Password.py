"""
Design and Implementation of a Simple Password Strength Checker 
and Authentication System

Cybersecurity concepts demonstrated:
- Authentication
- Password hashing (salted + PBKDF2)
- Input validation
- Secure storage principles (no plaintext passwords)
- Access control logic
"""

import os
import json
import re
import hashlib
import hmac
import tkinter as tk
from tkinter import ttk, messagebox
from dataclasses import dataclass


# ----------------------------
# Component 1: User
# ----------------------------
@dataclass
class User:
    username: str
    password_hash: str
    salt: str


# ----------------------------
# Component 2: PasswordSecurity
# ----------------------------
class PasswordSecurity:
    MIN_LEN = 8
    ITERATIONS = 200_000

    def check_strength(self, password: str):
        reasons = []

        if len(password) < self.MIN_LEN:
            reasons.append(f"Password must be at least {self.MIN_LEN} characters.")
        if not any(ch.isupper() for ch in password):
            reasons.append("Password must contain at least one uppercase letter (A-Z).")
        if not any(ch.islower() for ch in password):
            reasons.append("Password must contain at least one lowercase letter (a-z).")
        if not any(ch.isdigit() for ch in password):
            reasons.append("Password must contain at least one number (0-9).")
        if not any(not ch.isalnum() for ch in password):
            reasons.append("Password must contain at least one special character (!@#$%).")

        return (len(reasons) == 0), reasons

    def generate_salt(self) -> bytes:
        return os.urandom(16)

    def hash_password(self, password: str, salt: bytes) -> str:
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.ITERATIONS
        )
        return dk.hex()

    def verify_password(self, password: str, salt_hex: str, expected_hash_hex: str) -> bool:
        salt = bytes.fromhex(salt_hex)
        actual_hash_hex = self.hash_password(password, salt)
        return hmac.compare_digest(actual_hash_hex, expected_hash_hex)


# ----------------------------
# Component 3: AuthenticationSystem
# ----------------------------
class AuthenticationSystem:

    def __init__(self, storage_file="users.json"):
        self.storage_file = storage_file
        self.security = PasswordSecurity()
        self.users = self._load_users()

    def _load_users(self):
        if not os.path.exists(self.storage_file):
            return {}

        try:
            with open(self.storage_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def _save_users(self):
        with open(self.storage_file, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)

    def _validate_username(self, username: str):
        if not username or not username.strip():
            return False, "Username cannot be empty."

        username = username.strip()

        if len(username) < 3 or len(username) > 20:
            return False, "Username must be 3 to 20 characters long."

        if not re.fullmatch(r"[A-Za-z0-9_]+", username):
            return False, "Username can only contain letters, numbers, and underscore (_)."

        return True, ""

    def register(self, username: str, password: str):
        ok, msg = self._validate_username(username)
        if not ok:
            return False, msg

        username = username.strip()

        if username in self.users:
            return False, "Username already exists."

        strong, reasons = self.security.check_strength(password)
        if not strong:
            return False, "Weak password:\n- " + "\n- ".join(reasons)

        salt = self.security.generate_salt()
        pw_hash = self.security.hash_password(password, salt)

        user = User(username=username, password_hash=pw_hash, salt=salt.hex())

        self.users[username] = {
            "password_hash": user.password_hash,
            "salt": user.salt
        }

        self._save_users()
        return True, "Registration successful. Password stored securely."

    def login(self, username: str, password: str):
        username = (username or "").strip()

        if username not in self.users:
            return False, "Invalid username or password."

        record = self.users[username]

        if self.security.verify_password(password, record["salt"], record["password_hash"]):
            return True, f"Login successful. Welcome, {username}!"

        return False, "Invalid username or password."


# ----------------------------
# Tkinter UI
# ----------------------------
class AuthApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Password Authentication System")
        self.auth = AuthenticationSystem()
        self.security = self.auth.security
        self._build_ui()

    def _build_ui(self):
        container = ttk.Frame(self, padding=12)
        container.grid(row=0, column=0)

        title = ttk.Label(container, text="Simple Authentication System",
                          font=("Segoe UI", 14, "bold"))
        title.grid(row=0, column=0, pady=(0, 10))

        notebook = ttk.Notebook(container)
        notebook.grid(row=1, column=0)

        self.register_tab = ttk.Frame(notebook, padding=12)
        self.login_tab = ttk.Frame(notebook, padding=12)

        notebook.add(self.register_tab, text="Register")
        notebook.add(self.login_tab, text="Login")

        self._build_register_tab()
        self._build_login_tab()

    def _build_register_tab(self):
        ttk.Label(self.register_tab, text="Username:").grid(row=0, column=0)
        self.reg_user = ttk.Entry(self.register_tab, width=30)
        self.reg_user.grid(row=0, column=1)

        ttk.Label(self.register_tab, text="Password:").grid(row=1, column=0)
        self.reg_pass = ttk.Entry(self.register_tab, width=30, show="•")
        self.reg_pass.grid(row=1, column=1)
        self.reg_pass.bind("<KeyRelease>", self._update_strength_feedback)

        self.strength_text = tk.Text(self.register_tab, width=35, height=4)
        self.strength_text.grid(row=2, column=0, columnspan=2)

        ttk.Button(self.register_tab, text="Register",
                   command=self._handle_register).grid(row=3, column=1)

    def _build_login_tab(self):
        ttk.Label(self.login_tab, text="Username:").grid(row=0, column=0)
        self.log_user = ttk.Entry(self.login_tab, width=30)
        self.log_user.grid(row=0, column=1)

        ttk.Label(self.login_tab, text="Password:").grid(row=1, column=0)
        self.log_pass = ttk.Entry(self.login_tab, width=30, show="•")
        self.log_pass.grid(row=1, column=1)

        ttk.Button(self.login_tab, text="Login",
                   command=self._handle_login).grid(row=2, column=1)

    def _update_strength_feedback(self, _event=None):
        pwd = self.reg_pass.get()
        strong, reasons = self.security.check_strength(pwd)

        self.strength_text.delete("1.0", "end")

        if strong:
            self.strength_text.insert("1.0", "Strong password ✅")
        else:
            self.strength_text.insert("1.0", "Weak password:\n- " + "\n- ".join(reasons))

    def _handle_register(self):
        ok, msg = self.auth.register(
            self.reg_user.get(),
            self.reg_pass.get()
        )
        if ok:
            messagebox.showinfo("Registration", msg)
        else:
            messagebox.showwarning("Registration Failed", msg)

    def _handle_login(self):
        ok, msg = self.auth.login(
            self.log_user.get(),
            self.log_pass.get()
        )
        if ok:
            messagebox.showinfo("Login", msg)
        else:
            messagebox.showerror("Access Denied", msg)


if __name__ == "__main__":
    app = AuthApp()
    app.mainloop()
