import os
import time
import sys
import shutil
import tempfile
import ctypes
import string
import hashlib
import winreg

from concurrent.futures import ThreadPoolExecutor, as_completed

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QProgressBar, QTableWidget,
    QTableWidgetItem, QMessageBox, QFileDialog,
    QTabWidget, QFrame, QHeaderView, QGroupBox,
    QGridLayout, QCheckBox, QSpinBox
)

from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont


# =========================
# UTILS
# =========================

def get_drives():
    drives = []

    for letter in string.ascii_uppercase:
        drive = f"{letter}:\\"

        if os.path.exists(drive):
            drives.append(drive)

    return drives


def format_size(size):
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"

        size /= 1024

    return f"{size:.1f} PB"


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def empty_recycle_bin():
    try:
        SHERB_NOCONFIRMATION = 0x00000001
        SHERB_NOPROGRESSUI = 0x00000002
        SHERB_NOSOUND = 0x00000004

        ctypes.windll.shell32.SHEmptyRecycleBinW(
            None,
            None,
            SHERB_NOCONFIRMATION |
            SHERB_NOPROGRESSUI |
            SHERB_NOSOUND
        )

        return True

    except:
        return False


# =========================
# TARGETS
# =========================

def get_targets():
    targets = []

    profile = os.environ.get("USERPROFILE")

    basic_targets = [
        ("Temp", tempfile.gettempdir()),
        ("Windows Temp", r"C:\Windows\Temp"),
        ("Prefetch", r"C:\Windows\Prefetch"),
    ]

    if profile:
        user_targets = [
            ("AppData Temp", os.path.join(profile, "AppData", "Local", "Temp")),
            ("Chrome Cache", os.path.join(profile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache")),
            ("Edge Cache", os.path.join(profile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache")),
            ("Discord Cache", os.path.join(profile, "AppData", "Roaming", "discord", "Cache")),
            ("VSCode Cache", os.path.join(profile, "AppData", "Roaming", "Code", "Cache")),
        ]

        basic_targets.extend(user_targets)

    for name, path in basic_targets:
        if os.path.exists(path):
            targets.append((name, path))

    return targets


# =========================
# SIZE SCAN
# =========================

def folder_size(path):
    total = 0

    try:
        for root, dirs, files in os.walk(path, onerror=lambda e: None):

            for file in files:
                try:
                    filepath = os.path.join(root, file)

                    if os.path.exists(filepath):
                        total += os.path.getsize(filepath)

                except:
                    pass

    except:
        pass

    return total


# =========================
# CLEANER
# =========================

PROTECTED_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".msi",
    ".bat",
    ".cmd"
}


def safe_delete(filepath):
    try:
        ext = os.path.splitext(filepath)[1].lower()

        if ext in PROTECTED_EXTENSIONS:
            return False

        os.remove(filepath)
        return True

    except:
        return False


def clean_folder(path):
    removed = 0

    try:
        for root, dirs, files in os.walk(path, topdown=False):

            for file in files:
                filepath = os.path.join(root, file)

                if safe_delete(filepath):
                    removed += 1

            for folder in dirs:
                try:
                    os.rmdir(os.path.join(root, folder))
                except:
                    pass

    except:
        pass

    return removed


# =========================
# ANTIVIRUS
# =========================

MALWARE_SIGNATURES = {
    "d41d8cd98f00b204e9800998ecf8427e": "PUA.Adware"
}

SUSPICIOUS_PATTERNS = {
    "miner": "Crypto Miner",
    "trojan": "Trojan",
    "ransom": "Ransomware",
    "keylogger": "Keylogger"
}


def get_file_hash(filepath):
    try:
        sha = hashlib.md5()

        with open(filepath, "rb") as f:
            while True:
                data = f.read(8192)

                if not data:
                    break

                sha.update(data)

        return sha.hexdigest()

    except:
        return None


def scan_file(filepath):
    filename = os.path.basename(filepath).lower()

    try:
        file_hash = get_file_hash(filepath)

        if file_hash in MALWARE_SIGNATURES:
            return MALWARE_SIGNATURES[file_hash]

        for pattern, threat in SUSPICIOUS_PATTERNS.items():
            if pattern in filename:
                return threat

    except:
        pass

    return None


def scan_directory(path):
    threats = []
    scanned = 0

    try:
        for root, dirs, files in os.walk(path, onerror=lambda e: None):

            for file in files:
                try:
                    filepath = os.path.join(root, file)

                    scanned += 1

                    result = scan_file(filepath)

                    if result:
                        threats.append({
                            "type": result,
                            "name": file,
                            "path": filepath,
                            "severity": "HIGH"
                        })

                except:
                    pass

    except:
        pass

    return threats, scanned


# =========================
# THREADS
# =========================

class ScanThread(QThread):

    finished_signal = pyqtSignal(list)

    def run(self):
        results = []

        targets = get_targets()

        with ThreadPoolExecutor(max_workers=4) as executor:

            futures = {
                executor.submit(folder_size, path): (name, path)
                for name, path in targets
            }

            for future in as_completed(futures):

                name, path = futures[future]

                try:
                    size = future.result()

                    results.append((
                        name,
                        path,
                        format_size(size)
                    ))

                except:
                    pass

        self.finished_signal.emit(results)


class AntivirusThread(QThread):

    finished_signal = pyqtSignal(list, int)

    def __init__(self, paths):
        super().__init__()

        self.paths = paths

    def run(self):
        threats = []
        scanned = 0

        with ThreadPoolExecutor(max_workers=4) as executor:

            futures = {
                executor.submit(scan_directory, path): path
                for path in self.paths
            }

            for future in as_completed(futures):

                try:
                    result_threats, result_scanned = future.result()

                    threats.extend(result_threats)
                    scanned += result_scanned

                except:
                    pass

        self.finished_signal.emit(threats, scanned)


# =========================
# GUI
# =========================

class CleanerApp(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("Cleaner Pro")
        self.resize(1200, 800)

        self.setStyleSheet("""
            QWidget {
                background-color: #1e1e1e;
                color: white;
                font-size: 14px;
            }

            QPushButton {
                background-color: #3b82f6;
                border: none;
                padding: 10px;
                border-radius: 6px;
            }

            QPushButton:hover {
                background-color: #2563eb;
            }

            QTableWidget {
                background-color: #2a2a2a;
                border: 1px solid #444;
            }

            QHeaderView::section {
                background-color: #333;
                padding: 6px;
            }
        """)

        self.init_ui()

    def init_ui(self):

        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout(central)

        title = QLabel("🧹 CLEANER PRO")
        title.setFont(QFont("Arial", 24, QFont.Bold))

        layout.addWidget(title)

        tabs = QTabWidget()

        tabs.addTab(self.cleaner_tab(), "Cleaner")
        tabs.addTab(self.antivirus_tab(), "Antivirus")
        tabs.addTab(self.settings_tab(), "Settings")

        layout.addWidget(tabs)

    # =========================
    # CLEANER TAB
    # =========================

    def cleaner_tab(self):

        widget = QWidget()

        layout = QVBoxLayout(widget)

        buttons = QHBoxLayout()

        scan_btn = QPushButton("Scan")
        scan_btn.clicked.connect(self.start_scan)

        clean_btn = QPushButton("Clean")
        clean_btn.clicked.connect(self.clean_system)

        recycle_btn = QPushButton("Empty Recycle Bin")
        recycle_btn.clicked.connect(self.empty_bin)

        buttons.addWidget(scan_btn)
        buttons.addWidget(clean_btn)
        buttons.addWidget(recycle_btn)

        layout.addLayout(buttons)

        self.clean_progress = QProgressBar()
        layout.addWidget(self.clean_progress)

        self.clean_status = QLabel("Ready")
        layout.addWidget(self.clean_status)

        self.clean_table = QTableWidget()
        self.clean_table.setColumnCount(2)
        self.clean_table.setHorizontalHeaderLabels(["Location", "Size"])

        self.clean_table.horizontalHeader().setSectionResizeMode(
            0,
            QHeaderView.Stretch
        )

        layout.addWidget(self.clean_table)

        return widget

    # =========================
    # ANTIVIRUS TAB
    # =========================

    def antivirus_tab(self):

        widget = QWidget()

        layout = QVBoxLayout(widget)

        buttons = QHBoxLayout()

        quick_btn = QPushButton("Quick Scan")
        quick_btn.clicked.connect(self.quick_scan)

        full_btn = QPushButton("Full Scan")
        full_btn.clicked.connect(self.full_scan)

        custom_btn = QPushButton("Custom Scan")
        custom_btn.clicked.connect(self.custom_scan)

        buttons.addWidget(quick_btn)
        buttons.addWidget(full_btn)
        buttons.addWidget(custom_btn)

        layout.addLayout(buttons)

        self.av_progress = QProgressBar()
        layout.addWidget(self.av_progress)

        self.av_status = QLabel("Ready")
        layout.addWidget(self.av_status)

        self.av_table = QTableWidget()
        self.av_table.setColumnCount(4)

        self.av_table.setHorizontalHeaderLabels([
            "Severity",
            "Type",
            "Name",
            "Path"
        ])

        self.av_table.horizontalHeader().setSectionResizeMode(
            3,
            QHeaderView.Stretch
        )

        layout.addWidget(self.av_table)

        return widget

    # =========================
    # SETTINGS TAB
    # =========================

    def settings_tab(self):

        widget = QWidget()

        layout = QVBoxLayout(widget)

        group = QGroupBox("System Information")

        group_layout = QVBoxLayout()

        admin_text = "Administrator" if is_admin() else "User"

        group_layout.addWidget(QLabel(f"Privileges: {admin_text}"))
        group_layout.addWidget(QLabel(f"Drives: {', '.join(get_drives())}"))
        group_layout.addWidget(QLabel(f"Targets: {len(get_targets())}"))

        group.setLayout(group_layout)

        layout.addWidget(group)

        return widget

    # =========================
    # CLEANER ACTIONS
    # =========================

    def start_scan(self):

        self.clean_status.setText("Scanning...")
        self.clean_progress.setValue(0)

        self.scan_thread = ScanThread()
        self.scan_thread.finished_signal.connect(self.scan_finished)
        self.scan_thread.start()

    def scan_finished(self, results):

        self.clean_table.setRowCount(len(results))

        for i, (name, path, size) in enumerate(results):

            self.clean_table.setItem(
                i,
                0,
                QTableWidgetItem(f"{name} - {path}")
            )

            self.clean_table.setItem(
                i,
                1,
                QTableWidgetItem(size)
            )

        self.clean_progress.setValue(100)
        self.clean_status.setText("Scan complete")

    def clean_system(self):

        confirm = QMessageBox.question(
            self,
            "Confirm",
            "Delete temporary files?"
        )

        if confirm != QMessageBox.Yes:
            return

        removed = 0

        for name, path in get_targets():
            removed += clean_folder(path)

        QMessageBox.information(
            self,
            "Done",
            f"{removed} files removed"
        )

        self.start_scan()

    def empty_bin(self):

        if empty_recycle_bin():
            QMessageBox.information(
                self,
                "Success",
                "Recycle Bin emptied"
            )

        else:
            QMessageBox.warning(
                self,
                "Error",
                "Failed"
            )

    # =========================
    # ANTIVIRUS ACTIONS
    # =========================

    def quick_scan(self):

        paths = [tempfile.gettempdir()]

        profile = os.environ.get("USERPROFILE")

        if profile:
            paths.append(os.path.join(profile, "Downloads"))

        self.run_antivirus(paths)

    def full_scan(self):

        self.run_antivirus(get_drives())

    def custom_scan(self):

        folder = QFileDialog.getExistingDirectory(
            self,
            "Choose Folder"
        )

        if folder:
            self.run_antivirus([folder])

    def run_antivirus(self, paths):

        self.av_progress.setValue(0)
        self.av_status.setText("Scanning...")

        self.av_thread = AntivirusThread(paths)
        self.av_thread.finished_signal.connect(
            self.antivirus_finished
        )

        self.av_thread.start()

    def antivirus_finished(self, threats, scanned):

        self.av_table.setRowCount(len(threats))

        for i, threat in enumerate(threats):

            self.av_table.setItem(
                i,
                0,
                QTableWidgetItem(threat["severity"])
            )

            self.av_table.setItem(
                i,
                1,
                QTableWidgetItem(threat["type"])
            )

            self.av_table.setItem(
                i,
                2,
                QTableWidgetItem(threat["name"])
            )

            self.av_table.setItem(
                i,
                3,
                QTableWidgetItem(threat["path"])
            )

        self.av_progress.setValue(100)

        self.av_status.setText(
            f"Finished - {scanned} files scanned"
        )

        if len(threats) == 0:

            QMessageBox.information(
                self,
                "Safe",
                "No threats found"
            )

        else:

            QMessageBox.warning(
                self,
                "Threats",
                f"{len(threats)} threats detected"
            )


# =========================
# ERROR HANDLER
# =========================

def except_hook(cls, exception, traceback):
    sys.__excepthook__(cls, exception, traceback)


sys.excepthook = except_hook


# =========================
# MAIN
# =========================

if __name__ == "__main__":

    app = QApplication(sys.argv)

    window = CleanerApp()
    window.show()

    sys.exit(app.exec_())