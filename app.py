import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import analyze_email
from visualizer import show_risk_chart, show_score_chart

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
HISTORY_FILE = DATA_DIR / "analysis_history.csv"

st.set_page_config(page_title="Phishing Email Analyzer", page_icon="🛡️", layout="wide")

def load_history():
    if HISTORY_FILE.exists():
        try:
            return pd.read_csv(HISTORY_FILE)
        except (pd.errors.EmptyDataError, pd.errors.ParserError):
            pass
    return pd.DataFrame(columns=["Timestamp", "Sender", "Subject", "Risk", "Score", "URL count"])

def save_result(result):
    history = load_history()
    row = {
        "Timestamp": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        "Sender": result["sender"],
        "Subject": result["subject"],
        "Risk": result["risk"],
        "Score": result["score"],
        "URL count": len(result["urls"])
    }
    history = pd.concat([history, pd.DataFrame([row])], ignore_index=True)
    history.to_csv(HISTORY_FILE, index=False)
    return history

st.title("🛡️ Phishing Email Analyzer")
st.caption("A beginner-friendly SOC investigation prototype using Python, rule-based checks and Matplotlib.")

with st.sidebar:
    st.header("About this project")
    st.write("This tool checks email text for common phishing indicators. It does not open links, scan attachments, verify sender authentication, or prove that a message is malicious.")
    st.warning("Do not paste confidential or personal emails into this demo.")

tab_analyze, tab_dashboard, tab_about = st.tabs(["Analyze email", "Dashboard", "How it works"])

with tab_analyze:
    st.subheader("Email details")
    sender = st.text_input("Sender email address", placeholder="security@example.com")
    subject = st.text_input("Email subject", placeholder="Urgent: Verify your account")
    body = st.text_area("Email body", height=220, placeholder="Paste the email text here...")
    analyze_clicked = st.button("Analyze email", type="primary")

    if analyze_clicked:
        if not sender and not subject and not body:
            st.error("Please enter at least some email content.")
        else:
            result = analyze_email(sender, subject, body)
            st.session_state["latest_result"] = result
            history = save_result(result)

    result = st.session_state.get("latest_result")
    if result:
        st.divider()
        st.subheader("Investigation result")
        col1, col2, col3 = st.columns(3)
        col1.metric("Risk level", result["risk"])
        col2.metric("Indicator score", result["score"])
        col3.metric("URLs found", len(result["urls"]))

        if result["risk"] == "High":
            st.error("High risk: investigate and follow your organization's escalation process.")
        elif result["risk"] == "Medium":
            st.warning("Medium risk: review the indicators before deciding.")
        else:
            st.success("Low risk under this rule set; this does not mean the email is guaranteed safe.")

        left, right = st.columns(2)
        with left:
            st.markdown("**Detected indicators**")
            for item in result["findings"]:
                st.write("• " + item)
        with right:
            st.markdown("**Extracted URLs**")
            if result["urls"]:
                for url in result["urls"]:
                    st.code(url)
            else:
                st.write("No URLs found.")

        show_score_chart(result)

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            **result
        }
        st.download_button(
            "Download investigation report (JSON)",
            data=json.dumps(report, indent=2),
            file_name="phishing_investigation_report.json",
            mime="application/json"
        )
        st.caption(result["disclaimer"])

with tab_dashboard:
    st.subheader("Analysis dashboard")
    history = load_history()
    c1, c2, c3 = st.columns(3)
    c1.metric("Emails analyzed", len(history))
    c2.metric("High-risk emails", int((history["Risk"] == "High").sum()) if not history.empty else 0)
    c3.metric("URLs detected", int(history["URL count"].sum()) if not history.empty else 0)

    show_risk_chart(history)
    if not history.empty:
        st.markdown("**Recent investigations**")
        st.dataframe(history.tail(20).iloc[::-1], use_container_width=True, hide_index=True)
        csv_data = history.to_csv(index=False).encode("utf-8")
        st.download_button("Download analysis history (CSV)", csv_data, "analysis_history.csv", "text/csv")
        if st.button("Clear analysis history"):
            HISTORY_FILE.unlink(missing_ok=True)
            st.rerun()
    else:
        st.info("No analysis history yet. Analyze an email first.")

with tab_about:
    st.subheader("Detection logic")
    st.markdown("""
    1. **Input:** sender, subject and body are provided by the analyst.
    2. **Extraction:** regular expressions identify email addresses and URL-like strings.
    3. **Indicators:** the analyzer checks suspicious phrases, URL properties and sender/link-domain differences.
    4. **Scoring:** each indicator adds points. The total is mapped to Low, Medium or High.
    5. **Reporting:** findings can be exported as a JSON investigation report.

    **Limitations:** This is a learning prototype, not a production email security gateway. It does not inspect raw email headers, SPF/DKIM/DMARC results, attachments, domain reputation, or URL content. Its score is a prioritization aid, not a probability of compromise.
    """)
    st.code("Low: 0–2 points    |    Medium: 3–6 points    |    High: 7+ points", language="text")

st.divider()
st.caption("Educational SOC L1 portfolio project • Python + Streamlit + Pandas + Matplotlib")
