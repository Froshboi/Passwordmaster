# Password Master V0.1

Password Master is a secure, user-friendly password management application designed to help you protect your digital life effortlessly. Built with modern encryption techniques and a sleek interface, it empowers users to generate, store, and manage strong passwords for all their online accounts in one central place.

---

## Table of Contents

- [About The Project](#about-the-project)
- [Features](#features)
- [Technologies Used](#technologies-used)
- [Installation](#installation)
- [Usage](#usage)
- [Contributing](#contributing)
- [License](#license)
- [Contact](#contact)

---

## About The Project

Managing passwords securely is a challenge for many. Password Master solves this by providing a centralized vault to generate, store, and manage strong passwords while keeping them safe with modern encryption.

This project uses PySide6 for the graphical user interface, making it cross-platform compatible and easy to use for both beginners and advanced users. It supports password generation, search and filtering, data import/export, and security questions for recovery.

---

## Features

- Secure encryption for stored passwords and data.
- Intuitive GUI with tabs for easy management.
- Password generator to create strong passwords.
- Import/export passwords via CSV format.
- Security question for master password recovery.
- Dark and light mode themes.
- Potential for packaging as standalone apps across platforms.

---

## Technologies Used

- Python 3.x
- [PySide6](https://pypi.org/project/PySide6/) - For GUI development
- [cryptography](https://pypi.org/project/cryptography/) - Ensures secure data encryption
- [pandas](https://pypi.org/project/pandas/) - Handles CSV file import/export
- [requests](https://pypi.org/project/requests/) - For future networking features (optional)
- [pytest](https://pypi.org/project/pytest/) - For testing the application
- [PyInstaller](https://pypi.org/project/pyinstaller/) - To create executable versions

---

## Installation

1. Clone the repository or download ZIP:
git clone https://github.com/Froshboi/Passwordmaster.git
cd Passwordmaster


2. (Recommended) Create and activate a virtual environment:

Windows:
python -m venv venv
venv\Scripts\activate


macOS/Linux:
python3 -m venv venv
source venv/bin/activate


3. Install required packages:
pip install -r requirements.txt


---

## Usage

Run the main application file:

python Pwdman.py


Explore the GUI to add, edit, and search your passwords. Use the generator to create strong passwords. Export your data for backup or import existing password files.

---

## Contributing

Contributions are welcome! Please fork the repository and submit pull requests. For major changes, open an issue first to discuss your ideas.

---

## License

MIT License — see the [LICENSE](LICENSE) file for details.

---

## Contact

For support or questions, email: [froshboiteam@gmail.com](mailto:froshboiteam@gmail.com)

---

Secure your digital life today with Password Master — where privacy meets convenience.


