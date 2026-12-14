# Phishing Email Analyzer

A beginner-friendly SOC Analyst L1 portfolio project built with Python, Streamlit, Pandas and Matplotlib.

## Features
- Analyze sender, subject and email body
- Extract URL-like strings without opening them
- Detect selected suspicious phrases
- Check basic URL properties and sender/link-domain differences
- Assign a transparent heuristic risk score (Low / Medium / High)
- Display Matplotlib charts and analysis history
- Export an investigation report as JSON and history as CSV

## Run locally
1. Install Python 3.10 or newer.
2. Open this folder in VS Code.
3. Create and activate a virtual environment:
   - Windows: `python -m venv venv` then `venv\\Scripts\\activate`
   - macOS/Linux: `python -m venv venv` then `source venv/bin/activate`
4. Install packages: `python -m pip install -r requirements.txt`
5. Start: `streamlit run app.py`

## Important limitations
This is an educational prototype. It does not verify SPF/DKIM/DMARC, inspect full email headers or attachments, query threat-intelligence services, or prove that a message is malicious. It never visits extracted URLs. Do not paste confidential email content into the demo.
