import hashlib
import os
import re
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse

import streamlit as st

# ---------------------------------------------------------------------------
# Page Configuration & Minimal White-Theme Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Phishing URL Risk Analyzer",
    page_icon="🛡️",
    layout="centered",
)

st.markdown(
    """
    <style>
        .stApp {
            background-color: #f8fafc;
            color: #0f172a;
        }
        .badge-low {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            background-color: #ecfdf5;
            color: #047857;
            border: 1px solid #a7f3d0;
            font-size: 13px;
            font-weight: 600;
        }
        .badge-medium {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            background-color: #fffbeb;
            color: #b45309;
            border: 1px solid #fde68a;
            font-size: 13px;
            font-weight: 600;
        }
        .badge-high {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            background-color: #fef2f2;
            color: #b91c1c;
            border: 1px solid #fecaca;
            font-size: 13px;
            font-weight: 600;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Database Integration (SQLite)
# ---------------------------------------------------------------------------
DB_PATH = "phishing_analyzer.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS url_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                findings TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


init_db()

# ---------------------------------------------------------------------------
# Secure Authentication Helpers
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: bytes | None = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{pwd_hash.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hash_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return hashlib.compare_digest(computed.hex(), expected_hash_hex)
    except ValueError:
        return False


def register_user(email: str, password: str) -> tuple[bool, str]:
    clean_email = email.strip().lower()
    if not clean_email or "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        return False, "Please enter a valid email address."
    if len(password) < 6:
        return False, "Password must be at least 6 characters."

    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
            (clean_email, hash_password(password), datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
        return True, "Account created. You can now sign in."
    except sqlite3.IntegrityError:
        return False, "An account with this email already exists."
    finally:
        conn.close()


def authenticate_user(email: str, password: str) -> dict | None:
    clean_email = email.strip().lower()
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
    finally:
        conn.close()

    if row and verify_password(password, row["password_hash"]):
        return {"id": row["id"], "email": row["email"]}
    return None


def save_analysis(user_id: int, result: dict) -> None:
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO url_analysis (
                user_id, url, risk_score, risk_level, findings, recommendation, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                result["url"],
                result["risk_score"],
                result["risk_level"],
                " | ".join(result["findings"]),
                result["recommendation"],
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_user_history(user_id: int) -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT id, url, risk_score, risk_level, findings, recommendation, created_at
            FROM url_analysis
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# URL Validation & Risk Analysis Engine
# ---------------------------------------------------------------------------
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "signin",
    "confirm",
    "password",
    "wallet",
    "suspend",
    "urgent",
    "free",
]

SUSPICIOUS_TLDS = (
    ".xyz",
    ".top",
    ".club",
    ".work",
    ".zip",
    ".mov",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
)


def normalize_url(raw_url: str) -> str:
    candidate = raw_url.strip()
    if not candidate:
        return ""
    if candidate.startswith(("http://", "https://")):
        return candidate
    return f"http://{candidate}"


def is_valid_url(raw_url: str) -> bool:
    normalized = normalize_url(raw_url)
    if not normalized:
        return False
    try:
        parsed = urlparse(normalized)
        hostname = parsed.hostname or ""
        if parsed.scheme not in ("http", "https"):
            return False
        if not hostname or " " in hostname:
            return False
        is_ipv4 = bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", hostname))
        has_domain_dot = "." in hostname and not hostname.startswith(".") and not hostname.endswith(".")
        return is_ipv4 or has_domain_dot
    except Exception:
        return False


def analyze_url(raw_url: str) -> dict:
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    full_url = normalized.lower()

    score = 0
    findings: list[str] = []

    if parsed.scheme != "https":
        score += 20
        findings.append("Missing HTTPS encryption (insecure HTTP protocol).")

    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", hostname):
        score += 35
        findings.append("Uses a raw IP address instead of a registered domain name.")

    if len(normalized) > 75:
        score += 15
        findings.append(f"Unusually long URL ({len(normalized)} characters).")

    if "@" in normalized:
        score += 30
        findings.append("Contains '@' symbol, often used to obscure the true destination.")

    subdomain_count = max(0, hostname.count(".") - 1)
    if subdomain_count >= 3:
        score += 20
        findings.append(f"Excessive subdomains detected ({subdomain_count} levels).")

    if hostname.count("-") >= 3:
        score += 15
        findings.append("Multiple hyphens in domain name (common in typosquatting).")

    if hostname.endswith(SUSPICIOUS_TLDS):
        score += 20
        findings.append("Uses a top-level domain (TLD) frequently associated with phishing.")

    matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url]
    if matched:
        score += min(len(matched) * 10, 25)
        findings.append(f"Contains sensitive keywords: {', '.join(matched[:4])}.")

    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
        recommendation = (
            "Do NOT open or enter credentials on this site. "
            "It displays multiple high-risk phishing indicators."
        )
    elif score >= 30:
        risk_level = "Medium"
        recommendation = (
            "Proceed with caution. Verify the domain spelling and confirm "
            "the link came from a trusted source."
        )
    else:
        risk_level = "Low"
        recommendation = (
            "This URL appears relatively safe based on structural checks. "
            "Still verify the sender before sharing sensitive data."
        )

    if not findings:
        findings.append("No common suspicious URL patterns detected.")

    return {
        "url": normalized,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# UI Views
# ---------------------------------------------------------------------------
def render_auth_page() -> None:
    st.markdown("## 🛡️ Phishing URL Risk Analyzer")
    st.caption("Sign in or create an account to analyze URLs and keep a private scan history.")

    tab_login, tab_register = st.tabs(["Sign In", "Register"])

    with tab_login:
        with st.form("login_form"):
            email = st.text_input("Email", placeholder="you@example.com")
            password = st.text_input("Password", type="password", placeholder="••••••••")
            submitted = st.form_submit_button("Sign In", use_container_width=True)
            if submitted:
                user = authenticate_user(email, password)
                if user:
                    st.session_state["user"] = user
                    st.rerun()
                else:
                    st.error("Invalid email or password.")

    with tab_register:
        with st.form("register_form"):
            new_email = st.text_input("Email", placeholder="you@example.com", key="reg_email")
            new_password = st.text_input(
                "Password (min 6 chars)",
                type="password",
                placeholder="••••••••",
                key="reg_pwd",
            )
            reg_submitted = st.form_submit_button("Create Account", use_container_width=True)
            if reg_submitted:
                ok, msg = register_user(new_email, new_password)
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)


def render_dashboard() -> None:
    user = st.session_state["user"]

    col_title, col_user, col_logout = st.columns([5, 3, 2])
    with col_title:
        st.markdown("### 🛡️ Phishing URL Risk Analyzer")
    with col_user:
        st.markdown(
            f"<div style='padding-top:10px; text-align:right; font-size:13px; color:#64748b;'>{user['email']}</div>",
            unsafe_allow_html=True,
        )
    with col_logout:
        if st.button("Logout", use_container_width=True):
            st.session_state.pop("user", None)
            st.session_state.pop("latest_result", None)
            st.rerun()

    st.divider()

    with st.form("analyze_form"):
        url_input = st.text_input("Enter URL to Analyze", placeholder="https://example.com/login")
        analyze_btn = st.form_submit_button("Analyze URL", use_container_width=True)

    if analyze_btn:
        if not is_valid_url(url_input):
            st.error("Please enter a valid URL (for example, https://example.com).")
        else:
            result = analyze_url(url_input)
            save_analysis(user["id"], result)
            st.session_state["latest_result"] = result

    if "latest_result" in st.session_state:
        res = st.session_state["latest_result"]
        badge_class = f"badge-{res['risk_level'].lower()}"

        st.markdown("#### Analysis Result")
        col1, col2 = st.columns([3, 1])
        with col1:
            st.markdown(f"**URL:** `{res['url']}`")
            st.progress(res["risk_score"] / 100)
        with col2:
            st.metric("Risk Score", f"{res['risk_score']}/100")
            st.markdown(
                f"<span class='{badge_class}'>{res['risk_level']} Risk</span>",
                unsafe_allow_html=True,
            )

        st.markdown("**Findings:**")
        for finding in res["findings"]:
            st.write(f"- {finding}")

        st.info(f"**Recommendation:** {res['recommendation']}")

    st.divider()

    st.markdown("#### Analysis History")
    history = get_user_history(user["id"])
    if not history:
        st.caption("No scans yet. Analyze a URL above to see your history here.")
    else:
        for item in history:
            header = f"[{item['risk_level']} | {item['risk_score']}/100]  {item['url']}  —  {item['created_at']}"
            with st.expander(header):
                st.write(f"**Findings:** {item['findings']}")
                st.write(f"**Recommendation:** {item['recommendation']}")


# ---------------------------------------------------------------------------
# Entry Point (Protected Route)
# ---------------------------------------------------------------------------
if "user" not in st.session_state:
    render_auth_page()
else:
    render_dashboard()
