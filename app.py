import streamlit as st
import math
import re
import time
import pandas as pd
from io import StringIO
from pathlib import Path

st.set_page_config(page_title="SecureKeyPro", page_icon="🔐")

# PROFESSIONAL DARK UI
st.markdown("""
<style>
body {
    background-color: #0E1117;
    color: white;
}
.block-container {
    padding-top: 2rem;
}
.stTextInput > div > div > input {
    background-color: #1F2937;
    color: white;
    border-radius: 8px;
}
.stButton>button {
    background-color: #8B5CF6;
    color: white;
    border-radius: 8px;
    height: 3em;
    width: 100%;
    font-weight: bold;
    border: none;
}
.stButton>button:hover {
    background-color: #7C3AED;
    color: white;
}
</style>
""", unsafe_allow_html=True)

# PAGE HEADER / TITLE (INTEGRATED)
st.markdown("""
<div style='text-align: center; padding: 10px; background-color: #1F2937; border-radius: 10px; margin-bottom: 25px;'>
    <h1 style='color: #8B5CF6; margin-bottom: 0;'>SecureKeyPro 🔐</h1>
    <p style='color: white; font-size: 18px;'>Your Password Strength Analyzer</p>
</div>
""", unsafe_allow_html=True)


# LOAD LOCAL BLACKLIST
@st.cache_data
def load_blacklist():
    try:
        blacklist_path = Path(__file__).with_name("common.txt")
        with open(blacklist_path, "r", encoding="utf-8", errors="ignore") as f:
            return set(line.strip().lower() for line in f)
    except:
        return set()


common_passwords = load_blacklist()


# VALIDATION FUNCTIONS

def upper(p): return any(c.isupper() for c in p)


def lower(p): return any(c.islower() for c in p)


def digit(p): return any(c.isdigit() for c in p)


def special(p): return any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in p)


def blacklist_check(p): return p.lower() in common_passwords


# EXTENDED PATTERN DETECTION

keyboard_sequences = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "!@#$%^&*()"]
leet_map = {"4": "a", "3": "e", "1": "l", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"}
common_words = ["password", "admin", "welcome", "letmein"]


def pattern_detection(password):
    issues = []
    if re.search(r"(.)\1{2,}", password):
        issues.append("Repeated characters detected")

    pw_lower = password.lower()
    for seq in keyboard_sequences:
        for i in range(len(seq) - 3):
            pattern = seq[i:i + 4]
            if pattern in pw_lower:
                issues.append(f"Keyboard sequence detected: {pattern}")
                break

    if re.search(r"\d{4}", password):
        issues.append("Year/date pattern detected")

    pw_leet = pw_lower
    for k, v in leet_map.items():
        pw_leet = pw_leet.replace(k, v)
    for word in common_words:
        if word in pw_lower or word in pw_leet:
            issues.append(f"Common word detected: {word}")
    return issues


# ENTROPY & CRACK TIME
def calculate_entropy(password):
    charset = 0
    if upper(password): charset += 26
    if lower(password): charset += 26
    if digit(password): charset += 10
    if special(password): charset += 32
    if charset == 0: return 0
    return len(password) * math.log2(charset)


def crack_time(entropy, guesses_per_sec):
    total_combinations = 2 ** entropy
    seconds = total_combinations / guesses_per_sec
    if seconds < 60:
        return f"{round(seconds, 2)} seconds"
    elif seconds < 3600:
        return f"{round(seconds / 60, 2)} minutes"
    elif seconds < 86400:
        return f"{round(seconds / 3600, 2)} hours"
    elif seconds < 31536000:
        return f"{round(seconds / 86400, 2)} days"
    else:
        return f"{round(seconds / 31536000, 2)} years"


# PASSWORD SCORING
def password_score(password):
    score = 0
    suggestions = []
    if len(password) >= 16:
        score += 4
    elif len(password) >= 12:
        score += 3
    elif len(password) >= 8:
        score += 2
    else:
        suggestions.append("Use at least 8 characters")

    if upper(password):
        score += 1
    else:
        suggestions.append("Add uppercase letters")
    if lower(password):
        score += 1
    else:
        suggestions.append("Add lowercase letters")
    if digit(password):
        score += 1
    else:
        suggestions.append("Add digits")
    if special(password):
        score += 1
    else:
        suggestions.append("Add special characters (!@#$...)")
    return score, suggestions


# MAIN UI / FORM (INTEGRATED)
with st.form("password_form"):
    password = st.text_input(
        "Enter Password",
        type="password",
        placeholder="Type your password here..."
    )
    submitted = st.form_submit_button("🔎 Analyze Password")

# RESULTS LOGIC
if submitted:
    if not password:
        st.warning("Please enter a password.")
        st.stop()

    score, suggestions = password_score(password)
    percent_score = int((score / 8) * 100)

    st.subheader("Strength Score (%)")
    bar = st.progress(0)
    for i in range(percent_score):
        time.sleep(0.005)
        bar.progress(i + 1)

    if percent_score < 40:
        st.error(f"Weak ({percent_score}%)")
    elif percent_score < 70:
        st.warning(f"Moderate ({percent_score}%)")
    else:
        st.success(f"Strong ({percent_score}%)")

    if blacklist_check(password):
        st.error("⚠ Password found in offline breach dataset!")

    # Analysis Sections
    col1, col2 = st.columns(2)

    with col1:
        entropy = calculate_entropy(password)
        st.subheader("🔬 Entropy Analysis")
        st.write(f"Entropy: **{round(entropy, 2)} bits**")

        st.subheader("🧠 Pattern Intelligence")
        issues = pattern_detection(password)
        if issues:
            for issue in issues: st.warning(issue)
        else:
            st.success("No common patterns detected.")

    with col2:
        st.subheader("⏳ Crack Time")
        st.write("Basic (1M/sec):", crack_time(entropy, 10 ** 6))
        st.write("GPU (1B/sec):", crack_time(entropy, 10 ** 9))

        st.subheader("🛠 Suggestions")
        if suggestions:
            for item in suggestions: st.info(item)
        else:
            st.success("Structure is solid!")

    # Report Download
    report_data = {
        "Password": [password],
        "Strength (%)": [percent_score],
        "Entropy (bits)": [round(entropy, 2)],
        "Crack Time (GPU)": [crack_time(entropy, 10 ** 9)],
        "Blacklist Match": [blacklist_check(password)]
    }
    df = pd.DataFrame(report_data)
    csv = df.to_csv(index=False).encode('utf-8')
    st.download_button(label="Download CSV Report", data=csv, file_name="securekey_report.csv", mime="text/csv")


# ARCHITECTURE EXPLAINER

with st.expander("📘 Project Architecture Explanation"):
    st.write("""
    1. **Input Layer**: Streamlit UI with custom CSS.
    2. **Scoring Layer**: Length + variety algorithm.
    3. **Entropy Engine**: Log2(charset) calculations.
    4. **Pattern Intelligence**: Regex-based keyboard and leet-speak detection.
    5. **Security**: Entirely offline processing.
    """)