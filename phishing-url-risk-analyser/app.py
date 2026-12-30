hishing URL Risk Analyzer
Phishing URL Risk Analyzer is a lightweight web application designed to help users identify potentially malicious or phishing links before clicking on them. Built with a clean, minimal white-theme dashboard, the application inspects the structure of any submitted URL, calculates a risk score from 0 to 100, classifies the threat level (Low, Medium, or High), and provides actionable safety recommendations.

To ensure user privacy and data persistence, the app includes secure user authentication (registration, login, and logout) backed by a relational database. Every scan is saved exclusively to the authenticated user's account, allowing them to revisit their past analysis history at any time.

Key Features
Secure Authentication: Users can register, sign in, and log out securely with salted password hashing (PBKDF2-HMAC-SHA256).

URL Validation & Heuristic Scanning: Checks submitted links for common phishing indicators:

Missing HTTPS encryption

Raw IP addresses used instead of domain names

Unusually long URLs and @ redirection tricks

Excessive subdomains and multiple hyphens (typosquatting)

High-risk top-level domains (TLDs) such as .xyz, .tk, .zip, etc.

Sensitive phishing keywords (e.g., login, verify, banking, urgent)

Risk Scoring & Recommendations: Generates a clear 0–100 score, color-coded risk badge, itemized findings, and practical next steps.

Persistent Scan History: Stores and displays each user's previous URL scans in a private, chronological history section.

Minimal White-Theme UI: Clean, responsive interface built for fast deployment on Streamlit Community Cloud.

Tech Stack
Frontend & App Framework: Python, Streamlit

Database: SQLite (users and url_analysis tables)

Security: hashlib (salted PBKDF2-HMAC-SHA256 password hashing) and session-based route protection

Use Case
Ideal for everyday users checking suspicious emails or messages, students learning about web security fundamentals, and rapid prototyping of cybersecurity dashboards.

Let me know if you need a shorter version for a resume bullet point, a PowerPoint slide, or a project report abstract.
