
<p align="center">
  <img src="static/brand-logo.png" width="800" alt="AttackGraphX Logo">
</p>

<h1 align="center">AttackGraphX</h1>

<p align="center">
  <b>See the Risk. Secure the Path.</b>
</p>

<p align="center">
  Network Vulnerability Assessment & Attack-Path Analysis
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white">
  <img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white">
  <img src="https://img.shields.io/badge/Cybersecurity-8B5CF6?style=for-the-badge">
</p>

---

## 📌 Project Overview

AttackGraphX is an integrated cybersecurity platform designed to identify network exposures, assess potential vulnerabilities, visualize hypothetical attack paths, and prioritize security risks.

The platform combines network discovery, vulnerability assessment, attack graph generation, risk analysis, and remediation recommendations within a unified security dashboard.

## 🎯 Project Objectives

- Identify network hosts and exposed services.
- Assess potential security vulnerabilities.
- Generate network attack graphs.
- Analyze hypothetical attack paths.
- Calculate and prioritize security risks.
- Provide remediation recommendations.
- Generate downloadable security assessment reports.

## 🚀 Key Features

- Secure user registration and login
- Unique username validation
- Strong password requirements
- Password hashing
- Personal profile management
- IP address and domain-based target scanning
- Nmap integration
- Network discovery
- Host and service identification
- Vulnerability assessment
- Attack graph visualization
- Attack-path analysis
- Risk assessment
- Security recommendations
- Interactive security dashboard
- Demo assessment mode
- Assessment history
- PDF report generation

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| FastAPI | REST API development |
| HTML | Frontend structure |
| CSS | Frontend design |
| JavaScript | Frontend functionality |
| SQLite | Database management |
| Nmap | Network discovery |
| NetworkX | Attack graph analysis |
| ReportLab | PDF report generation |
| Git & GitHub | Version control |

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User Registration and Login] --> B[Security Dashboard]
    B --> C{Assessment Mode}
    C --> D[Demo Assessment]
    C --> E[Authorized Target Scanning]
    E --> F[Network Discovery]
    D --> G[Host Identification]
    F --> G
    G --> H[Vulnerability Assessment]
    H --> I[Attack Graph Generation]
    I --> J[Attack Path Analysis]
    J --> K[Risk Assessment]
    K --> L[Security Recommendations]
    L --> M[PDF Report Generation]
```

## 📂 Project Structure

```text
AttackGraphX/
├── static/
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   ├── brand-logo.png
│   ├── brand-icon.png
│   └── favicon.ico
├── main.py
├── requirements.txt
├── test_app.py
├── setup.bat
├── .gitignore
└── README.md
```

## 📸 Application Screenshots

Screenshots of the application will be added here.

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.11 or later
- Git
- Nmap for live target scanning
- Visual Studio Code (optional)

### Clone the repository

```bash
git clone https://github.com/s-mansoor-987/AttackGraphX.git
cd AttackGraphX
```

### Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Start the application

```bash
python -m uvicorn main:app --reload
```

### Open the application

Visit:

http://127.0.0.1:8000

## 🧪 Demo Mode

1. Create a user account.
2. Log in to the application.
3. Navigate to Network Discovery.
4. Select the demo assessment option.
5. Explore the generated hosts, vulnerabilities, attack graphs, and risk scores.
6. Generate a PDF security report.

Demo mode uses synthetic network data and does not require Nmap.

## 🌐 Live Target Assessment

1. Install Nmap.
2. Open the Network Discovery page.
3. Enter an authorized private IP address or local domain name.
4. Confirm that you have permission to scan the target.
5. Start the assessment.
6. Review the security findings and recommendations.

## 🔐 Security Features

- Password hashing
- Strong password validation
- Case-insensitive unique usernames
- Authenticated application access
- Target input validation
- Authorized scanning confirmation
- Local database storage
- Exclusion of sensitive database files from GitHub

## ⚠️ Security Disclaimer and Limitations

AttackGraphX is developed for educational purposes and authorized defensive security assessments.

Users must obtain permission before scanning any network or system.

The current implementation restricts live scanning to supported private-network targets. Vulnerability findings and remediation recommendations are rule-based. Attack paths represent hypothetical exposures rather than confirmed successful exploits.

The application is an academic prototype and is not intended for production deployment without further security validation.

## 🔮 Future Enhancements

- AI-powered security recommendations
- Real-time CVE database integration
- Advanced vulnerability detection
- Multi-host network assessments
- Automated threat intelligence integration
- Role-based access control
- Multi-factor authentication
- Email security alerts
- Cloud deployment
- Advanced report analytics


## 🎓 Academic Information

- University: KLH University, Hyderabad
- Department: Computer Science and Engineering
- Specialization: Cyber Security and Blockchain
- Project: AttackGraphX

## ⭐ Support

If you find this project useful, consider giving the repository a star.

---

<p align="center">
  <b>AttackGraphX — See the Risk. Secure the Path.</b>
</p>
