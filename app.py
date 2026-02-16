import streamlit as st
import requests
import pandas as pd
import time
import re
import os

st.set_page_config(page_title="Domain & IP Reputation Checker", layout="wide")
st.title("🛡️ Domain & IP Reputation Checker (isMalicious API)")
st.caption("Check domains or IPs using isMalicious threat intelligence")

# ---- Sidebar: API Key & Connect ----
api_key = os.getenv("ISMALICIOUS_API_KEY") or st.sidebar.text_input(
    "API Key – isMalicious", type="password", placeholder="Paste your API key"
)

if "api_connected" not in st.session_state:
    st.session_state.api_connected = False

if st.sidebar.button("Connect / Test API Key"):
    if not api_key:
        st.sidebar.error("Please enter your API key first.")
    else:
        # Test by hitting the check endpoint with a known safe domain
        url = "https://ismalicious.com/api/check?query=example.com"
        headers = {"X-API-KEY": api_key}
        try:
            r = requests.get(url, headers=headers, timeout=15)
            if r.status_code == 200:
                st.session_state.api_connected = True
                st.sidebar.success("API key is valid 👍")
            elif r.status_code == 401:
                st.session_state.api_connected = False
                st.sidebar.error("Invalid API Key ❌")
            else:
                st.session_state.api_connected = False
                st.sidebar.error(f"Error {r.status_code}: {r.text[:200]}")
        except Exception as e:
            st.session_state.api_connected = False
            st.sidebar.error(f"Connection error: {e}")

# ---- Functions ----
def extract_indicators(manual_text, file):
    items = []
    if manual_text:
        items.extend([x.strip().lower() for x in manual_text.splitlines() if x.strip()])
    if file:
        if file.name.endswith(".txt"):
            items.extend([line.strip().lower() for line in file.read().decode("utf-8").splitlines() if line.strip()])
        elif file.name.endswith(".csv"):
            df = pd.read_csv(file)
            items.extend(df.iloc[:, 0].astype(str).str.strip().str.lower().tolist())
    return list(dict.fromkeys(items))

def query_ismalicious(api_key, indicator):
    url = f"https://ismalicious.com/api/check?query={indicator}"
    headers = {"X-API-KEY": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code != 200:
            return {"error": f"{r.status_code} {r.text[:200]}"}
        return r.json()
    except Exception as e:
        return {"error": str(e)}

# ---- Main Input ----
st.subheader("📥 Input Domains or IPs")
col1, col2 = st.columns(2)
with col1:
    manual_input = st.text_area("Paste one per line", height=200)
with col2:
    uploaded_file = st.file_uploader("Upload .txt or .csv", type=["txt", "csv"])

run_btn = st.button("Run Reputation Check", disabled=not st.session_state.api_connected)

if run_btn:
    indicators = extract_indicators(manual_input, uploaded_file)
    if not indicators:
        st.warning("Please provide at least one indicator.")
    else:
        indicators = indicators[:50]
        results = []
        progress = st.progress(0)

        for i, indicator in enumerate(indicators):
            data = query_ismalicious(api_key, indicator)
            if "error" in data:
                results.append({
                    "Indicator": indicator,
                    "Error": data["error"]
                })
            else:
                rep = data.get("reputation", {})
                risk = data.get("riskScore", {})
                results.append({
                    "Indicator": indicator,
                    "MaliciousCount": rep.get("malicious"),
                    "SuspiciousCount": rep.get("suspicious"),
                    "HarmlessCount": rep.get("harmless"),
                    "UndetectedCount": rep.get("undetected"),
                    "RiskScore": risk.get("score"),
                    "RiskLevel": risk.get("level"),
                })
            progress.progress((i+1)/len(indicators))
            time.sleep(0.3)

        df = pd.DataFrame(results)
        st.dataframe(df, use_container_width=True)
        st.download_button("⬇ Download CSV", df.to_csv(index=False), "reputation.csv", "text/csv")