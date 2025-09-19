import os
import sys
import sqlite3
import csv
import base64
from PySide6 import QtCore, QtWidgets
from PySide6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QTabWidget, QTableWidget, QTableWidgetItem, QFileDialog, QMessageBox, QTextEdit,
    QDialog, QDialogButtonBox, QCheckBox
)
from PySide6.QtGui import QPalette, QColor, QFont, QIcon
from PySide6.QtCore import Qt
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


DB_PATH = "pwdmaster.db"
MASTER_KEY_FILE = "pwdmaster_master.key"


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                question TEXT,
                answer TEXT
            )
        """)
        conn.commit()


def load_or_create_salt():
    if os.path.exists(MASTER_KEY_FILE):
        with open(MASTER_KEY_FILE, "rb") as f:
            return f.read()
    else:
        salt = os.urandom(16)
        with open(MASTER_KEY_FILE, "wb") as f:
            f.write(salt)
        return salt


def derive_fernet_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return Fernet(key)


def save_security_question(question, answer, fernet):
    encrypted_answer = fernet.encrypt(answer.encode())
    with sqlite3.connect(DB_PATH) as conn:
        if conn.execute("SELECT id FROM security WHERE id=1").fetchone():
            conn.execute("UPDATE security SET question=?, answer=? WHERE id=1", (question, encrypted_answer))
        else:
            conn.execute("INSERT INTO security (id, question, answer) VALUES (1, ?, ?)", (question, encrypted_answer))
        conn.commit()


def load_security_question():
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT question FROM security WHERE id=1").fetchone()
    return row[0] if row else None


def verify_security_answer(answer, fernet):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT answer FROM security WHERE id=1").fetchone()
    if not row:
        return False
    encrypted_answer = row[0]
    try:
        decrypted_answer = fernet.decrypt(encrypted_answer).decode()
        return decrypted_answer.lower() == answer.lower()
    except Exception:
        return False


def set_dark_palette(app):
    dark_palette = QPalette()
    dark_palette.setColor(QPalette.Window, QColor(53, 53, 53))
    dark_palette.setColor(QPalette.WindowText, Qt.white)
    dark_palette.setColor(QPalette.Base, QColor(60, 60, 60))
    dark_palette.setColor(QPalette.AlternateBase, QColor(66, 66, 66))
    dark_palette.setColor(QPalette.PlaceholderText, QColor(180, 180, 180))
    dark_palette.setColor(QPalette.Text, Qt.white)
    dark_palette.setColor(QPalette.Button, QColor(53, 53, 53))
    dark_palette.setColor(QPalette.ButtonText, Qt.white)
    dark_palette.setColor(QPalette.ToolTipBase, Qt.white)
    dark_palette.setColor(QPalette.ToolTipText, Qt.white)
    dark_palette.setColor(QPalette.Highlight, QColor(42, 130, 218))
    dark_palette.setColor(QPalette.HighlightedText, Qt.black)
    dark_palette.setColor(QPalette.BrightText, Qt.red)
    dark_palette.setColor(QPalette.Link, QColor(42, 130, 218))
    app.setPalette(dark_palette)

    font = QFont()
    font.setBold(True)
    app.setFont(font)


def set_light_palette(app):
    app.setPalette(QPalette())
    font = QFont()
    font.setBold(True)
    app.setFont(font)


class UnlockWidget(QWidget):
    unlocked = QtCore.Signal(Fernet, str)

    def __init__(self):
        super().__init__()
        main_layout = QVBoxLayout(self)

        title_label = QLabel("Welcome To Password Master V0.1")
        title_label.setAlignment(QtCore.Qt.AlignCenter)
        title_label.setFont(QFont("", 18, QFont.Bold))
        main_layout.addWidget(title_label)

        dev_label = QLabel("Developed by NaijSec")
        dev_label.setAlignment(QtCore.Qt.AlignCenter)
        dev_label.setFont(QFont("", 10, QFont.Bold))
        main_layout.addWidget(dev_label)

        professional_label = QLabel("Securely manage your passwords with ease")
        professional_label.setAlignment(QtCore.Qt.AlignCenter)
        professional_label.setFont(QFont("", 10))
        main_layout.addWidget(professional_label)

        main_layout.addWidget(QLabel("Enter Master Password"))

        pw_layout = QHBoxLayout()
        self.pw_input = QLineEdit()
        self.pw_input.setEchoMode(QLineEdit.Password)
        self.pw_input.setPlaceholderText("Enter your master password")
        self.pw_input.returnPressed.connect(self.try_unlock)
        self.show_password_cb = QCheckBox("Show")
        self.show_password_cb.toggled.connect(self.toggle_password_visibility)
        pw_layout.addWidget(self.pw_input)
        pw_layout.addWidget(self.show_password_cb)
        main_layout.addLayout(pw_layout)

        btn_layout = QHBoxLayout()
        self.btn_unlock = QPushButton("Unlock")
        self.btn_unlock.clicked.connect(self.try_unlock)
        btn_layout.addWidget(self.btn_unlock)

        self.btn_forgot = QPushButton("Forgot Master Password?")
        self.btn_forgot.clicked.connect(self.forgot_password)
        btn_layout.addWidget(self.btn_forgot)
        main_layout.addLayout(btn_layout)

        self.mode_switch_btn = QPushButton("Switch to Dark Mode")
        self.mode_switch_btn.clicked.connect(self.toggle_mode)
        main_layout.addWidget(self.mode_switch_btn, alignment=QtCore.Qt.AlignCenter)

        if load_security_question() is None:
            self.btn_set_security = QPushButton("Set Security Question")
            self.btn_set_security.clicked.connect(self.set_security_question)
            main_layout.addWidget(self.btn_set_security)
        else:
            self.btn_set_security = None

        self.current_mode = "light"

    def toggle_password_visibility(self, checked):
        self.pw_input.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)

    def try_unlock(self):
        password = self.pw_input.text()
        if not password:
            QMessageBox.warning(self, "Input Error", "Master password required")
            return
        salt = load_or_create_salt()
        fernet = derive_fernet_key(password, salt)
        try:
            with sqlite3.connect(DB_PATH) as conn:
                row = conn.execute("SELECT password FROM passwords LIMIT 1").fetchone()
                if row is not None:
                    fernet.decrypt(row[0])
            self.unlocked.emit(fernet, password)
        except Exception:
            QMessageBox.critical(self, "Error", "Invalid master password or corrupted data")

    def set_security_question(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Set Security Question")
        dlg_layout = QVBoxLayout(dialog)

        question_input = QLineEdit()
        answer_input = QLineEdit()

        dlg_layout.addWidget(QLabel("Security Question:"))
        dlg_layout.addWidget(question_input)
        dlg_layout.addWidget(QLabel("Answer:"))
        dlg_layout.addWidget(answer_input)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        dlg_layout.addWidget(buttons)

        if dialog.exec() == QDialog.Accepted:
            q = question_input.text().strip()
            a = answer_input.text().strip()
            if q and a:
                salt = load_or_create_salt()
                master_pw = self.pw_input.text() or ""
                fernet = derive_fernet_key(master_pw, salt)
                save_security_question(q, a, fernet)
                QMessageBox.information(self, "Success", "Security question saved.")
                if self.btn_set_security:
                    self.btn_set_security.hide()
            else:
                QMessageBox.warning(self, "Error", "Both question and answer are required.")

    def forgot_password(self):
        salt = load_or_create_salt()
        master_pw = self.pw_input.text() or ""
        fernet = derive_fernet_key(master_pw, salt)
        dialog = ForgotMasterPasswordDialog(fernet, salt)
        if dialog.exec() == QDialog.Accepted and dialog.new_fernet is not None:
            self.unlocked.emit(dialog.new_fernet, "")

    def toggle_mode(self):
        app = QApplication.instance()
        if self.current_mode == "light":
            set_dark_palette(app)
            self.current_mode = "dark"
            self.mode_switch_btn.setText("Switch to Light Mode")
        else:
            set_light_palette(app)
            self.current_mode = "light"
            self.mode_switch_btn.setText("Switch to Dark Mode")


class ForgotMasterPasswordDialog(QDialog):
    def __init__(self, fernet, salt):
        super().__init__()
        self.setWindowTitle("Reset Master Password")
        self.fernet = fernet
        self.salt = salt
        self.new_fernet = None
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)

        self.question_label = QLabel(load_security_question() or "No security question set.")
        layout.addWidget(QLabel("Security Question:"))
        layout.addWidget(self.question_label)

        self.answer_input = QLineEdit()
        self.answer_input.setPlaceholderText("Answer to security question")
        layout.addWidget(self.answer_input)

        self.new_password_input = QLineEdit()
        self.new_password_input.setEchoMode(QLineEdit.Password)
        self.new_password_input.setPlaceholderText("New master password")
        layout.addWidget(self.new_password_input)

        self.confirm_new_password = QLineEdit()
        self.confirm_new_password.setEchoMode(QLineEdit.Password)
        self.confirm_new_password.setPlaceholderText("Confirm new password")
        layout.addWidget(self.confirm_new_password)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.reset_password)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def reset_password(self):
        answer = self.answer_input.text()
        new_password = self.new_password_input.text()
        confirm_password = self.confirm_new_password.text()

        if not answer or not new_password or not confirm_password:
            QMessageBox.warning(self, "Input Error", "All fields are required")
            return
        if new_password != confirm_password:
            QMessageBox.warning(self, "Input Error", "Passwords do not match")
            return
        if not verify_security_answer(answer, self.fernet):
            QMessageBox.warning(self, "Input Error", "Security answer is incorrect")
            return

        new_fernet = derive_fernet_key(new_password, self.salt)

        with sqlite3.connect(DB_PATH) as conn:
            for table, col in [("passwords", "password"), ("notes", "content")]:
                rows = conn.execute(f"SELECT id, {col} FROM {table}").fetchall()
                for id_, enc_data in rows:
                    try:
                        data = self.fernet.decrypt(enc_data).decode()
                        new_enc = new_fernet.encrypt(data.encode())
                        conn.execute(f"UPDATE {table} SET {col}=? WHERE id=?", (new_enc, id_))
                    except Exception:
                        pass
            conn.commit()

        self.new_fernet = new_fernet
        QMessageBox.information(self, "Success", "Master password reset successfully.")
        self.accept()


class PasswordManagerTab(QWidget):
    def __init__(self, fernet):
        super().__init__()
        self.fernet = fernet
        self.init_ui()
        self.load_passwords()

    def init_ui(self):
        main_layout = QVBoxLayout(self)
        hlayout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search passwords...")
        self.search_input.textChanged.connect(self.filter_passwords)
        hlayout.addWidget(self.search_input)

        self.btn_import = QPushButton("Import CSV")
        self.btn_import.clicked.connect(self.import_csv)
        hlayout.addWidget(self.btn_import)

        self.btn_export = QPushButton("Export CSV")
        self.btn_export.clicked.connect(self.export_csv)
        hlayout.addWidget(self.btn_export)

        main_layout.addLayout(hlayout)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Site", "Username", "Password", "Actions"])
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.setColumnWidth(0, 200)
        self.table.setColumnWidth(1, 150)
        self.table.setColumnWidth(2, 150)
        self.table.setColumnWidth(3, 150)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.cellClicked.connect(self.handle_cell_click)
        main_layout.addWidget(self.table)

        form_layout = QHBoxLayout()
        self.site_input = QLineEdit()
        self.site_input.setPlaceholderText("Site URL")
        form_layout.addWidget(self.site_input)

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Username")
        form_layout.addWidget(self.username_input)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Password")
        form_layout.addWidget(self.password_input)

        btn_add = QPushButton("Add Password")
        btn_add.clicked.connect(self.add_password)
        form_layout.addWidget(btn_add)

        main_layout.addLayout(form_layout)

    def load_passwords(self):
        with sqlite3.connect(DB_PATH) as conn:
            rows = conn.execute("SELECT id, site, username, password FROM passwords").fetchall()

        self.password_list = []
        self.table.setRowCount(0)

        for row_data in rows:
            id_, site, username, enc_password = row_data
            try:
                password = self.fernet.decrypt(enc_password).decode()
            except Exception:
                password = "Error decrypting"

            self.add_password_row(id_, site, username, password)
            self.password_list.append({"id": id_, "site": site, "username": username, "password": password})

    def add_password_row(self, id_, site, username, password):
        row = self.table.rowCount()
        self.table.insertRow(row)

        self.table.setItem(row, 0, QTableWidgetItem(site))
        self.table.setItem(row, 1, QTableWidgetItem(username))
        pass_cell = QTableWidgetItem("••••••••")
        pass_cell.setToolTip("Click to reveal password and copy")
        self.table.setItem(row, 2, pass_cell)

        btn_edit = QPushButton("Edit")
        btn_edit.clicked.connect(lambda _, rid=id_: self.edit_password(rid))
        btn_del = QPushButton("Delete")
        btn_del.clicked.connect(lambda _, rid=id_: self.delete_password(rid))

        btn_layout = QHBoxLayout()
        container = QWidget()
        btn_layout.addWidget(btn_edit)
        btn_layout.addWidget(btn_del)
        btn_layout.setContentsMargins(0, 0, 0, 0)
        container.setLayout(btn_layout)
        self.table.setCellWidget(row, 3, container)

    def handle_cell_click(self, row, column):
        if column == 2:
            item = self.table.item(row, column)
            if item.text() == "••••••••":
                pwd = self.password_list[row]["password"]
                item.setText(pwd)
                QApplication.clipboard().setText(pwd)
                QMessageBox.information(self, "Password Revealed", "Password copied to clipboard.")
            else:
                item.setText("••••••••")

    def add_password(self):
        site = self.site_input.text().strip()
        username = self.username_input.text().strip()
        password = self.password_input.text().strip()
        if not (site and username and password):
            QMessageBox.warning(self, "Missing Data", "Site, Username, and Password fields cannot be empty.")
            return

        encrypted = self.fernet.encrypt(password.encode())
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("INSERT INTO passwords (site, username, password) VALUES (?, ?, ?)", (site, username, encrypted))
            conn.commit()

        self.site_input.clear()
        self.username_input.clear()
        self.password_input.clear()
        self.load_passwords()

    def edit_password(self, id_):
        dlg = EditPasswordDialog(self.fernet, id_)
        if dlg.exec() == QDialog.Accepted:
            self.load_passwords()

    def delete_password(self, id_):
        reply = QMessageBox.question(self, "Confirm Delete", "Delete this password entry permanently?")
        if reply == QMessageBox.Yes:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM passwords WHERE id=?", (id_,))
                conn.commit()
            self.load_passwords()

    def filter_passwords(self, text):
        for row in range(self.table.rowCount()):
            match = False
            for col in range(3):
                item = self.table.item(row, col)
                if item and text.lower() in item.text().lower():
                    match = True
                    break
            self.table.setRowHidden(row, not match)

    def import_csv(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import CSV File", "", "CSV Files (*.csv)")
        if not path:
            return
        with open(path, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            imported = 0
            for row in reader:
                site = row.get("site")
                username = row.get("username")
                password = row.get("password")
                if site and username and password:
                    enc_pw = self.fernet.encrypt(password.encode())
                    with sqlite3.connect(DB_PATH) as conn:
                        conn.execute("INSERT INTO passwords (site, username, password) VALUES (?, ?, ?)", (site, username, enc_pw))
                    imported += 1
            self.load_passwords()
            QMessageBox.information(self, "Import Finished", f"Imported {imported} entries successfully.")

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV File", "", "CSV Files (*.csv)")
        if not path:
            return
        passwords = []
        with sqlite3.connect(DB_PATH) as conn:
            rows = conn.execute("SELECT site, username, password FROM passwords").fetchall()
        for site, username, enc_password in rows:
            try:
                password = self.fernet.decrypt(enc_password).decode()
            except Exception:
                password = ""
            passwords.append({"site": site, "username": username, "password": password})
        with open(path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['site', 'username', 'password']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(passwords)
        QMessageBox.information(self, "Export Finished", f"Exported {len(passwords)} entries successfully.")


class EditPasswordDialog(QDialog):
    def __init__(self, fernet, pw_id):
        super().__init__()
        self.fernet = fernet
        self.pw_id = pw_id
        self.setWindowTitle("Edit Password")
        self.setModal(True)
        self.init_ui()
        self.load_password()

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.site_input = QLineEdit()
        self.username_input = QLineEdit()
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)

        layout.addWidget(QLabel("Site URL:"))
        layout.addWidget(self.site_input)
        layout.addWidget(QLabel("Username:"))
        layout.addWidget(self.username_input)
        layout.addWidget(QLabel("Password:"))
        layout.addWidget(self.password_input)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)

        layout.addWidget(buttons)

    def load_password(self):
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute("SELECT site, username, password FROM passwords WHERE id=?", (self.pw_id,)).fetchone()
        if row:
            site, username, enc_pw = row
            self.site_input.setText(site)
            self.username_input.setText(username)
            try:
                pw = self.fernet.decrypt(enc_pw).decode()
            except Exception:
                pw = ""
            self.password_input.setText(pw)

    def save(self):
        site = self.site_input.text().strip()
        username = self.username_input.text().strip()
        password = self.password_input.text().strip()
        if not (site and username and password):
            QMessageBox.warning(self, "Missing Data", "All fields are required.")
            return
        enc_password = self.fernet.encrypt(password.encode())
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE passwords SET site=?, username=?, password=? WHERE id=?",
                         (site, username, enc_password, self.pw_id))
            conn.commit()
        self.accept()


class NotesManagerTab(QWidget):
    def __init__(self, fernet):
        super().__init__()
        self.fernet = fernet
        self.init_ui()
        self.load_notes()

    def init_ui(self):
        layout = QVBoxLayout(self)

        self.notes_table = QTableWidget(0, 3)
        self.notes_table.setHorizontalHeaderLabels(["Title", "Content Preview", "Actions"])
        self.notes_table.horizontalHeader().setStretchLastSection(False)
        self.notes_table.setColumnWidth(0, 200)
        self.notes_table.setColumnWidth(1, 350)
        self.notes_table.setColumnWidth(2, 150)
        self.notes_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        layout.addWidget(self.notes_table)

        form_layout = QHBoxLayout()
        self.note_title_input = QLineEdit()
        self.note_title_input.setPlaceholderText("Note Title")
        self.note_content_input = QLineEdit()
        self.note_content_input.setPlaceholderText("Note Content")
        self.btn_add_note = QPushButton("Add Note")
        self.btn_add_note.clicked.connect(self.add_note)

        form_layout.addWidget(self.note_title_input)
        form_layout.addWidget(self.note_content_input)
        form_layout.addWidget(self.btn_add_note)

        layout.addLayout(form_layout)

    def load_notes(self):
        with sqlite3.connect(DB_PATH) as conn:
            rows = conn.execute("SELECT id, title, content FROM notes").fetchall()
        self.notes_table.setRowCount(0)
        self.notes_list = []

        for id_, title, enc_content in rows:
            try:
                content = self.fernet.decrypt(enc_content).decode()
            except Exception:
                content = "Error decrypting"
            self.add_note_row(id_, title, content)
            self.notes_list.append({"id": id_, "title": title, "content": content})

    def add_note_row(self, id_, title, content):
        row = self.notes_table.rowCount()
        self.notes_table.insertRow(row)
        self.notes_table.setItem(row, 0, QTableWidgetItem(title))
        preview = (content[:50] + "...") if len(content) > 53 else content
        self.notes_table.setItem(row, 1, QTableWidgetItem(preview))

        btn_del = QPushButton("Delete")
        btn_del.clicked.connect(lambda checked, nid=id_: self.delete_note(nid))

        container = QWidget()
        layout = QHBoxLayout(container)
        layout.addWidget(btn_del)
        layout.setContentsMargins(0, 0, 0, 0)
        container.setLayout(layout)

        self.notes_table.setCellWidget(row, 2, container)

    def add_note(self):
        title = self.note_title_input.text().strip()
        content = self.note_content_input.text().strip()
        if not (title and content):
            QMessageBox.warning(self, "Missing Data", "Both title and content are required.")
            return

        enc_content = self.fernet.encrypt(content.encode())
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("INSERT INTO notes (title, content) VALUES (?, ?)", (title, enc_content))
            conn.commit()

        self.note_title_input.clear()
        self.note_content_input.clear()
        self.load_notes()

    def delete_note(self, nid):
        confirm = QMessageBox.question(self, "Confirm", "Delete this secure note?")
        if confirm == QMessageBox.Yes:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM notes WHERE id=?", (nid,))
                conn.commit()
            self.load_notes()


class AppWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Password Master V0.1")
        self.resize(900, 700)

        # Set custom icon for the app window and taskbar
        # Make sure icon.png exists in your app directory
        self.setWindowIcon(QIcon("icon.png"))

        self.dark_mode = False  # Start in light mode
        self.stack = QtWidgets.QStackedLayout(self)
        self.setLayout(self.stack)

        self.unlock_widget = UnlockWidget()
        self.unlock_widget.unlocked.connect(self.on_unlock)
        self.stack.addWidget(self.unlock_widget)

        self.dashboard = None

        init_db()

    def on_unlock(self, fernet, master_password):
        if not self.dashboard:
            self.dashboard = QWidget()
            layout = QVBoxLayout(self.dashboard)

            self.theme_btn = QPushButton("Switch to Dark Mode")
            self.theme_btn.clicked.connect(self.toggle_theme)
            layout.addWidget(self.theme_btn, alignment=QtCore.Qt.AlignRight)

            self.change_master_btn = QPushButton("Change Master Password")
            self.change_master_btn.clicked.connect(lambda: self.change_master_password(fernet, master_password))
            layout.addWidget(self.change_master_btn, alignment=QtCore.Qt.AlignRight)

            self.tabs = QTabWidget()
            self.pwd_tab = PasswordManagerTab(fernet)
            self.notes_tab = NotesManagerTab(fernet)

            self.tabs.addTab(self.pwd_tab, "Passwords")
            self.tabs.addTab(self.notes_tab, "Secure Notes")

            layout.addWidget(self.tabs)
            self.dashboard.setLayout(layout)
            self.stack.addWidget(self.dashboard)

        self.stack.setCurrentWidget(self.dashboard)

    def toggle_theme(self):
        app = QApplication.instance()
        if self.dark_mode:
            set_light_palette(app)
            self.theme_btn.setText("Switch to Dark Mode")
            self.dark_mode = False
        else:
            set_dark_palette(app)
            self.theme_btn.setText("Switch to Light Mode")
            self.dark_mode = True

    def change_master_password(self, fernet, master_password):
        salt = load_or_create_salt()
        dlg = ForgotMasterPasswordDialog(fernet, salt)
        if dlg.exec() == QDialog.Accepted and dlg.new_fernet is not None:
            new_fernet = dlg.new_fernet
            self.pwd_tab.fernet = new_fernet
            self.notes_tab.fernet = new_fernet
            self.pwd_tab.load_passwords()
            self.notes_tab.load_notes()


if __name__ == "__main__":
    os.environ["QT_QUICK_BACKEND"] = "software"
    app = QApplication(sys.argv)

    set_light_palette(app)  # Start app in light mode by default

    win = AppWindow()
    win.show()
    sys.exit(app.exec())