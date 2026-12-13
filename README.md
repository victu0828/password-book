# Password Book (local)

**English** | [繁體中文](README.zh-TW.md)

A small password manager that runs on your own computer. Data stays on the local machine; it never connects to the internet. The interface is in Traditional Chinese.

## Features

- Store a description, account, password, login location and note for each entry; add, edit, delete and search entries
- Accounts and passwords are stored exactly as typed: case-sensitive, with no trimming of spaces and no loss of leading zeros
- Click a column header to sort; for the same letter, uppercase comes first
- Export to a formatted Excel (.xlsx) or CSV file: one entry per row, column widths fitted automatically, long text wrapped
- A copied password is cleared from the clipboard after 30 seconds, the book locks itself after 5 minutes of inactivity, and the master password can be changed

## Usage

Requires Python 3.8 or later.

**Windows**: put `密碼記錄器.bat` and `password_book.py` in the same folder and double-click `密碼記錄器.bat`. The first run installs the `cryptography` package automatically (the only time an internet connection is needed).

**Other systems**:

```
pip install cryptography
python password_book.py
```

## Data and security

- Data is encrypted with the master password (scrypt + AES-256-GCM) and saved as `密碼資料.vault` next to the program. Each save keeps the previous version as `密碼資料.vault.bak`
- The master password is never stored; if you forget it, the data cannot be recovered
- Exported Excel and CSV files are unencrypted plain text; keep them somewhere safe
- `.gitignore` already excludes the data file and exported tables; do not commit them to the repository

---

Developed with AI assistance.
