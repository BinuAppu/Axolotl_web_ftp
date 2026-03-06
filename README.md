# Axolotl WebFTP 🦎✨

Axolotl WebFTP is a premium, secure, and modern Flask-based web application for managing files over HTTP. It features a stunning glassmorphism UI, robust user/team management, and full audit logging capabilities.

## ✨ Features
- **Modern UI/UX**: Premium dark theme with vibrant violet accents and elegant glassmorphism effects.
- **File Management**: Upload, download, create folders, and manage files through a clean interface.
- **Secure Sharing**: Generate public links for files and folders with user-specific ownership tracking.
- **Team Collaboration**: Create teams and share dedicated folders among team members.
- **Admin Dashboard**: Comprehensive management of users, teams, and system-wide settings.
- **Audit Logging**: Detailed tracking of user actions (logins, uploads, sharing, etc.) with IP address capture for security compliance.
- **System-Wide Stats**: Admin overview of total system files and storage utilization across all users.

## 🚀 Getting Started

### Prerequisites
- Python 3.8+
- Flask & SQLAlchemy

### Installation
1.  **Clone the Repository**:
    ```bash
    git clone https://github.com/your-username/axolotl-webftp.git
    cd axolotl-webftp
    ```

2.  **Set Up Environment**:
    - Copy `.env.example` to `.env`.
    - Configure your `SECRET_KEY` and `FTP_ROOT` path.

3.  **Install Dependencies**:
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```

4.  **Launch the App**:
    ```bash
    python app.py
    ```

5.  **Initial Setup**:
    - Visit `http://localhost:5000/setup-admin` on first run to configure the administrator account.

## 🛡️ Security & Privacy
- **Salted Password Hashing**: Passwords are securely hashed using PBKDF2.
- **Path Sanitization**: All file operations are isolated within the designated root folder to prevent directory traversal.
- **Audit Trails**: Every sensitive action is logged with a timestamp and IP address.

## 🎨 Design Philosophy
The application uses **Vanilla CSS** with a custom design system focused on:
- **Visual Excellence**: Smooth gradients and micro-animations.
- **Responsiveness**: Glassmorphism cards that adapt to different screen sizes.
- **Typography**: Clean, professional font hierarchy using "Inter".

---
*Created with ❤️ for the Modern Web.*
