# CipherVault — Secure File Sharing Using Cryptography

> **B.Tech CSE (Networks) Academic Project**
> A full-stack web application demonstrating **hybrid cryptography** (`AES-256-GCM` + `RSA-3072-OAEP-SHA256` + `Argon2id`) for secure file encryption, per-recipient key wrapping, authorized sharing, instant revocation, integrity verification, and security auditing.

> **Important Security Model Disclosure:** CipherVault uses a **server-assisted hybrid encryption** architecture, **NOT true zero-knowledge end-to-end encryption (E2EE)**. The Node.js backend briefly holds plaintext bytes in memory during file upload (before encrypting) and during download (after decrypting). In addition, this project is designed for academic demonstration and has not undergone a formal third-party production security audit.

---

## 1. Project Overview

CipherVault solves the classic trade-off between **symmetric** and **asymmetric** cryptography:
- **AES-256-GCM** is fast and ideal for encrypting files of any size with built-in authentication/tamper detection.
- **RSA-3072 (OAEP with SHA-256)** is ideal for securely sharing small secrets—specifically, the 32-byte AES file key—using each recipient's public key.
- **Argon2id** protects user passwords and derives a domain-separated Key Encryption Key (KEK) to encrypt each user's RSA private key at rest in SQLite.

When Alice shares a file with Bob, **the encrypted file itself is never duplicated or re-encrypted**. Only its tiny 32-byte AES key is unwrapped with Alice's RSA private key and re-wrapped using Bob's RSA public key.

---

## 2. Features

- **User Authentication & Key Generation**
  - Registration with strong password enforcement and strength meter
  - Password hashing using **Argon2id** (64 MiB memory cost, time cost 3, parallelism 4)
  - Automatic per-user **RSA-3072** public/private key pair generation
  - Private keys encrypted at rest with **AES-256-GCM** and a domain-separated Argon2id-derived KEK
  - Login with timing-safe unknown-user mitigation, brute-force rate limiting, and session regeneration
  - Change password flow that safely **re-encrypts your RSA private key** under a fresh salt/IV so all previously shared files remain decryptable
- **Encrypted File Upload**
  - Drag-and-drop upload with live XHR progress bar and cryptographic pipeline stage indicator
  - Memory-only upload handling (plaintext never written to disk)
  - File extension allowlist, executable blocklist, and configurable file size limit
  - Random UUID server-side filenames (`storage/uploads/<uuid>.enc`) preventing path traversal
  - Fresh 32-byte AES key + fresh 12-byte GCM nonce + 16-byte authentication tag + AAD bound to File ID
  - SHA-256 checksum recorded for defense-in-depth integrity verification
- **Secure File Sharing**
  - Live search of registered users (returns only safe public fields + public key fingerprint)
  - Optional expiration timestamp and recipient note
  - Per-recipient AES key wrapping via **RSA-OAEP-SHA256**
  - Owner password confirmation required to unlock private key on demand
- **Authorized Download & Tamper Detection**
  - Strict server-side authorization checks (owner or active, non-revoked, non-expired recipient)
  - On-demand private key unlock & AES key unwrap with memory buffers zeroed in `finally`
  - **AES-256-GCM** authentication tag + **SHA-256** digest verified before sending a single byte
  - Detects even a 1-bit ciphertext modification on disk and blocks the download (`HTTP 422`)
- **Access Revocation & Management**
  - View all active and revoked shares from the Manage Shared Access tab
  - One-click revocation with confirmation modal
  - Defense-in-depth: marks `is_revoked = 1` **AND** deletes the recipient's wrapped AES key from `Encrypted_Keys`
- **Dashboard & Security Audit Logs**
  - Dashboard cards: Total Uploaded, Shared By Me, Shared With Me, Ciphertext Stored
  - Recent Activity feed & dedicated filterable Activity Logs page
  - Logs `REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `DOWNLOAD`, `REVOKE`, `DELETE`, `PASSWORD_CHANGE`, `ACCESS_DENIED`, and `INTEGRITY_CHECK_FAILED`
  - **Never logs passwords, plaintext keys, or session secrets**
- **Profile & Key Management**
  - Inspect, copy, or export your RSA-3072 public key (`.pem`) and SHA-256 fingerprint
  - Change password with automatic private key re-encryption
- **Hardened Web Security**
  - SQLite-backed `express-session` store (`HttpOnly`, `SameSite=Lax`, optional `Secure` for HTTPS)
  - Synchronizer CSRF token (`X-CSRF-Token`) validated via `crypto.timingSafeEqual`
  - Strict Content Security Policy (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
  - Parameterized SQL queries across the entire codebase

---

## 3. Technologies Used

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript, Bootstrap 5.3, Bootstrap Icons (served locally for offline demos) |
| Backend | Node.js (>= 18), Express.js 4 |
| Database | SQLite via `better-sqlite3` (WAL mode, foreign keys enforced) |
| File Uploads | `multer` 2 (`memoryStorage` — no plaintext temp files on disk) |
| Sessions | `express-session` with custom SQLite session store |
| Cryptography | Node.js built-in `crypto` module + `argon2` (`argon2id`) |
| Algorithms | AES-256-GCM, RSA-3072, RSA-OAEP (SHA-256), SHA-256, Argon2id |

---

## 4. Project Folder Structure

```text
secure-file-sharing/
├── config/
│   └── env.js                # Environment variables, limits, extension allowlist/blocklist
├── db/
│   └── database.js           # SQLite connection, schema, constraints, indexes
├── middleware/
│   ├── security.js           # Headers/CSP, CSRF, auth guard, rate limit, validators
│   └── upload.js             # Memory-only Multer upload validation middleware
├── public/
│   ├── css/
│   │   └── styles.css        # Obsidian & emerald cybersecurity UI theme
│   ├── images/
│   │   └── hero-vault.jpg    # Landing page architectural vault visual
│   ├── js/
│   │   ├── api.js            # Fetch wrapper, CSRF header, toasts, reusable modals
│   │   ├── layout.js         # Authenticated sidebar, topbar, logout
│   │   ├── auth-pages.js     # Landing, login, register handlers
│   │   ├── dashboard.js      # Dashboard stats & activity loader
│   │   ├── upload.js         # Drag-and-drop upload & encryption stage UI
│   │   ├── files.js          # My Files table, info modal, delete confirmation
│   │   ├── share.js          # User search, sharing form, revocation table
│   │   ├── shared-with-me.js # Received files list & decrypt trigger
│   │   ├── activity.js       # Filterable audit logs
│   │   └── profile.js        # Public key viewer/export & password change
│   ├── index.html            # Public landing page
│   ├── login.html            # Login page
│   ├── register.html         # Registration page
│   ├── dashboard.html        # Dashboard overview
│   ├── upload.html           # Upload & encrypt page
│   ├── files.html            # My Files page
│   ├── share.html            # Share & Manage Access page
│   ├── shared-with-me.html   # Shared With Me page
│   ├── activity.html         # Activity Logs page
│   └── profile.html          # Profile & RSA Keys page
├── routes/
│   ├── auth.js               # Register, login, logout, me, csrf, change-password
│   ├── users.js              # Registered user search (public metadata only)
│   ├── files.js              # Upload, my files, shared-with-me, info, download, delete
│   ├── shares.js             # Create share, list shares, revoke share
│   └── dashboard.js          # Dashboard summary & activity logs API
├── scripts/
│   ├── init-db.js            # Standalone SQLite initialization script
│   └── create-zip.js         # Clean ZIP archive packager
├── services/
│   ├── cryptoService.js      # Hybrid AES-256-GCM + RSA-3072-OAEP + Argon2id engine
│   ├── sessionStore.js       # SQLite express-session store
│   └── activityService.js    # Safe audit logging service
├── storage/
│   └── uploads/              # Encrypted .enc blobs (excluded from Git/ZIP)
├── tests/
│   └── run-tests.js          # 23 automated security, crypto & API tests
├── .env.example              # Environment variable template
├── .gitignore                # Git ignore rules
├── package.json
├── package-lock.json
├── README.md
└── server.js                 # Express application entry point
```

---

## 5. System Architecture

```text
Browser (HTML / Bootstrap 5 / Vanilla JS)
   │  HTTPS (or http://localhost in dev) + Session Cookie + X-CSRF-Token
   ▼
Express.js Server (server.js)
   ├── Security Middleware (CSP, Rate Limiter, CSRF, Auth Guard, Validation)
   ├── Routes (/api/auth, /api/users, /api/files, /api/shares, /api/dashboard, /api/activity)
   ├── Crypto Service (Argon2id, RSA-3072-OAEP-SHA256, AES-256-GCM, SHA-256)
   ├── SQLite Database (Users, Files, Shared_Files, Encrypted_Keys, Activity_Logs, Sessions)
   └── Encrypted Storage (storage/uploads/<random-uuid>.enc)
```

---

## 6. Cryptographic Workflow

### A. Registration
1. Password hashed with **Argon2id** (`64 MiB`, `t=3`, `p=4`) → stored in `Users.password_hash`.
2. Unique **RSA-3072** key pair generated (`SPKI` public PEM, `PKCS#8` private PEM).
3. Separate random 32-byte `kek_salt` derives a 32-byte **KEK** using Argon2id (domain-separated from login hash).
4. Private key encrypted with **AES-256-GCM** (12-byte random IV, 16-byte tag, AAD = `ciphervault-pk:<username>`).
5. Only the encrypted private key, IV, tag, salt, public key PEM, and SHA-256 public key fingerprint are stored in SQLite.

### B. File Upload & Encryption
1. File arrives in RAM (`multer.memoryStorage()`), validated for extension & size.
2. Fresh random **32-byte AES key** and fresh **12-byte nonce (IV)** generated.
3. Original file **SHA-256 digest** computed.
4. File encrypted with **AES-256-GCM** using `fileId` (UUIDv4) as Additional Authenticated Data (AAD).
5. **16-byte GCM authentication tag** extracted.
6. AES key wrapped using owner's **RSA-3072 public key** (`RSA-OAEP` with `SHA-256`).
7. Plaintext upload buffer & AES key buffer are zeroed out with `.fill(0)`.
8. Opaque ciphertext saved to `storage/uploads/<random-uuid>.enc`.

### C. File Sharing
1. Owner searches & selects recipient, optionally sets expiration/note, and confirms their password.
2. Server verifies ownership, unlocks owner's RSA-3072 private key into memory.
3. Owner's wrapped AES key is decrypted via `RSA-OAEP-SHA256`.
4. AES key is re-wrapped using recipient's **RSA-3072 public key** (`RSA-OAEP-SHA256`).
5. Stored in `Shared_Files` and `Encrypted_Keys` inside a single SQLite transaction.
6. All sensitive buffers zeroed in `finally`.

### D. File Download & Decryption
1. Server verifies requester is the owner **OR** has an active, non-revoked, non-expired `Shared_Files` entry.
2. Requester submits password to temporarily unlock their own RSA-3072 private key.
3. Server unwraps requester's AES key from `Encrypted_Keys` using `RSA-OAEP-SHA256`.
4. Reads `.enc` file (after path traversal check) and decrypts with `AES-256-GCM` (`iv`, `auth_tag`, `AAD = fileId`).
5. Verifies both the **16-byte GCM authentication tag** AND the stored **SHA-256 checksum**.
6. If verification fails, HTTP `422` is returned and `INTEGRITY_CHECK_FAILED` is logged.
7. Otherwise decrypted bytes are returned with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

### E. Access Revocation
1. Owner clicks **Revoke Access**.
2. SQLite transaction sets `Shared_Files.is_revoked = 1`, records `revoked_at`, **and deletes the recipient's row from `Encrypted_Keys`**.
3. Any subsequent download attempt returns `403 Forbidden` and logs `ACCESS_DENIED`.

---

## 7. Database Design (SQLite)

| Table | Purpose |
|---|---|
| `Users` | Account info, Argon2id password hash, RSA-3072 public key & fingerprint, encrypted private key + IV + tag + KEK salt |
| `Files` | File UUID, owner FK, sanitized original name, random `.enc` filename, sizes, AES-GCM IV & auth tag, SHA-256 hash |
| `Shared_Files` | Sharing permissions linking `file_id`, `owner_id`, `recipient_id`, `is_revoked`, `expires_at`, `notes` |
| `Encrypted_Keys` | Per-user RSA-OAEP-SHA256 wrapped AES-256 keys (`UNIQUE(file_id, user_id)`) |
| `Activity_Logs` | Audit trail for all security and file lifecycle events (no secrets stored) |
| `Sessions` | Persistent server-side session storage for `express-session` |

Foreign keys (`PRAGMA foreign_keys = ON`), `UNIQUE`/`CHECK` constraints, and lookup indexes are enabled automatically.

---

## 8. Prerequisites & Node.js Installation

- **Operating System:** Windows 10/11, macOS, or Linux
- **Node.js:** Version **18 LTS or newer** (recommended: **Node.js 20 LTS** or **22 LTS**)
  - Download for Windows from [https://nodejs.org/](https://nodejs.org/) (choose the **LTS** `.msi` installer).
  - During installation, keep default options checked (including "Add to PATH").
- **Verify installation in Windows PowerShell:**
  ```powershell
  node -v
  npm -v
  ```
- **Note for Windows native modules (`better-sqlite3` & `argon2`):** Prebuilt binaries are automatically downloaded for standard Windows x64 Node.js LTS versions. If `npm install` ever asks for C++ build tools, install Node.js 20 LTS or run `npm install` inside a fresh terminal after installing the official LTS release.

---

## 9. Quick Start — Windows PowerShell Commands

1. **Extract the ZIP file** (e.g., to `C:\Projects\secure-file-sharing`).
2. **Open Windows PowerShell** inside the extracted folder:
   ```powershell
   cd C:\Projects\secure-file-sharing
   ```
3. **Install dependencies:**
   ```powershell
   npm install
   ```
4. **Configure environment variables (`.env`):**
   ```powershell
   Copy-Item .env.example .env
   ```
   Generate a strong random `SESSION_SECRET`:
   ```powershell
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   Open `.env` in Notepad (`notepad .env`), paste the generated hex string into `SESSION_SECRET=...`, save, and close.
   *(Tip: If you skip creating `.env` during local testing, the app prints a warning and uses a temporary session secret so it still starts.)*
5. **Initialize the SQLite database:**
   ```powershell
   npm run db:init
   ```
6. **Start the application:**
   ```powershell
   npm start
   ```
7. **Open in your browser:**
   ```text
   http://localhost:3000
   ```
8. *(Optional)* **Run the automated security & integration test suite:**
   ```powershell
   npm test
   ```

### Linux / macOS Equivalent
```bash
cd secure-file-sharing
npm install
cp .env.example .env
# Edit .env and set SESSION_SECRET using: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
npm run db:init
npm start
```

---

## 10. Step-by-Step College Demo Walkthrough

### Step 1: Register Two Users
1. Open `http://localhost:3000` in your main browser window.
2. Click **Create Account** and register **Alice** (e.g., `alice`, `alice@college.edu`, password `Alice!Demo#2026`).
3. Open a **second private/incognito window** (or a different browser like Edge/Firefox) to `http://localhost:3000`.
4. Register **Bob** (e.g., `bob`, `bob@college.edu`, password `Bob!Demo#2026`).

### Step 2: Upload & Encrypt a File (as Alice)
1. In Alice's window, click **Upload File**.
2. Drag and drop a `.pdf`, `.txt`, or image file.
3. Click **Encrypt & Upload File** and watch the 4-stage pipeline finish.
4. Note the generated **File UUID** and **SHA-256 Integrity Checksum**.
5. *(Great demo trick!)* Open `storage\uploads\` in File Explorer — show your professor that the file has a random `<uuid>.enc` name and contains unreadable encrypted bytes!

### Step 3: Share the File with Bob (as Alice)
1. Click **Share This File** (or go to **Share & Manage**).
2. Select Alice's uploaded file.
3. Search and select **Bob** (`@bob`) — point out Bob's **RSA-3072 public key fingerprint**.
4. Enter Alice's password to unlock her RSA private key and re-wrap the AES key.
5. Click **Share Encrypted File**.

### Step 4: Download & Decrypt the Shared File (as Bob)
1. In Bob's window, go to **Shared With Me**.
2. Show the shared file from Alice (and optionally click the info icon `i` to inspect the cipher, nonce length, auth tag length, and SHA-256 hash).
3. Click **Decrypt**, enter **Bob's password**, and click **Decrypt & Download**.
4. Open the downloaded file — it matches the original byte for byte!

### Step 5: Revoke Access (as Alice) & Verify Block (as Bob)
1. In Alice's window, go to **Share & Manage → Manage Shared Access**.
2. Click **Revoke Access** next to Bob's share and confirm.
3. Switch to Bob's window and refresh **Shared With Me** — the file disappears, and any attempt to call its download API returns `403 Forbidden`!
4. Visit **Activity Logs** in either window to show the complete audit trail (`REGISTER`, `UPLOAD`, `SHARE`, `DOWNLOAD`, `REVOKE`).

---

## 11. Security Limitations (Honest Academic Assessment)

1. **Server-Assisted Encryption (Not True E2EE):** Encryption/decryption happens inside Node.js. A compromised server host or malicious server admin could inspect plaintext during upload/download. True E2EE would move encryption to the browser via Web Crypto API.
2. **JavaScript String Immutability:** Node.js `Buffer` values holding keys/plaintext are zeroed with `.fill(0)` after use, but JavaScript strings (such as password inputs or PEM strings) cannot be deterministically zeroed in V8 memory.
3. **Password Recovery Trade-Off:** Because private keys are encrypted with a password-derived KEK and no backdoor exists, forgetting a password makes previously uploaded files unrecoverable.
4. **Local HTTP vs Production HTTPS:** `COOKIE_SECURE=false` is used for `http://localhost:3000`. Any real network deployment **must** run behind HTTPS with `COOKIE_SECURE=true`, `NODE_ENV=production`, and a strong persistent `SESSION_SECRET`.
5. **In-Memory Rate Limiter:** Login brute-force tracking resets when the server restarts; production deployments should use a shared store like Redis.
6. **File Size & Memory:** Because `multer.memoryStorage()` holds uploads in RAM before encrypting, the default cap is `10 MB`. Streaming chunked encryption would be needed for multi-gigabyte files.

---

## 12. Common Errors & Troubleshooting

| Issue | Solution |
|---|---|
| `node` or `npm` is not recognized | Reinstall Node.js LTS from nodejs.org and restart PowerShell. |
| Port `3000` already in use (`EADDRINUSE`) | Change `PORT=3001` in `.env`, then open `http://localhost:3001`. |
| `npm install` fails on `better-sqlite3` or `argon2` | Ensure you are using Node.js 18/20/22 LTS (x64). On Windows, delete `node_modules` and re-run `npm install`. |
| `SESSION_SECRET not configured` warning | Copy `.env.example` to `.env` and set a 64-character random hex `SESSION_SECRET`. |
| Browser keeps asking to log in | Ensure you access `http://localhost:3000` (not `127.0.0.1` switching mid-session) and keep `COOKIE_SECURE=false` for local HTTP. |
| Upload rejected (`Unsupported file type`) | Executables (`.exe`, `.bat`, `.ps1`, `.sh`, `.php`) are blocked by design. Try `.txt`, `.pdf`, `.png`, `.docx`, or `.zip`. |
| `CSRF token mismatch` | Refresh the page (`F5`) so the frontend fetches the current session token. |
| Want to reset all demo data? | Stop the server (`Ctrl+C`), delete `storage\ciphervault.db*` and files inside `storage\uploads\`, then run `npm run db:init`. |

---

## 13. License

Developed for educational and academic project demonstration purposes (MIT License).
