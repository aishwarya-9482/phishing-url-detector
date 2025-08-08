import streamlit as st
import joblib
from urllib.parse import urlparse
import re

# Import extract_features from local file (make sure extract_features.py exists)
from extract_features import extract_features

# Load trained model (phishing_model.pkl must be in the same folder)
try:
    model = joblib.load('phishing_model.pkl')
except FileNotFoundError:
    st.error("❌ 'phishing_model.pkl' not found. Please make sure it is in the same folder.")
    st.stop()

# Known suspicious patterns
shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly']
suspicious_keywords = ['secure', 'account', 'webscr', 'login', 'ebayisapi', 'signin', 'banking', 'verify', 'update']

# Streamlit app UI
st.set_page_config(page_title="Phishing URL Detector", page_icon="🔐")
st.title("🔐 Real-Time Phishing URL Detector")
st.markdown("Type a URL below and check if it's **phishing** or **legitimate**.")

url = st.text_input("🔗 Enter URL here:")

if st.button("Check URL"):
    if url.strip() == "":
        st.warning("⚠️ Please enter a valid URL.")
    else:
        try:
            # Extract features and predict
            features = extract_features(url)
            prediction = model.predict([features])[0]
        except Exception as e:
            st.error(f"❌ Error during prediction: {e}")
            st.stop()

        # Show prediction result
        if prediction == 1:
            st.error("🚨 **Phishing URL Detected!**")
        else:
            st.success("✅ **Legitimate URL**")

        # Show reasoning
        st.markdown("### 🧠 Reasoning Based on Features")
        reasons = []

        if len(url) > 75:
            reasons.append("🔹 Very long URL")

        if '@' in url:
            reasons.append("🔹 Contains '@' symbol (used to mask real domains)")

        if url.count('//') > 1:
            reasons.append("🔹 Multiple redirects (`//`)")

        if re.search(r"http[s]?://(\d{1,3}\.){3}\d{1,3}", url):
            reasons.append("🔹 Uses IP address instead of domain")

        if url.lower().count('.') > 3:
            reasons.append("🔹 Too many subdomains")

        if urlparse(url).scheme != 'https':
            reasons.append("🔹 Does not use HTTPS")

        if '-' in urlparse(url).netloc:
            reasons.append("🔹 Hyphen in domain name")

        if any(word in url.lower() for word in suspicious_keywords):
            reasons.append("🔹 Suspicious keyword detected")

        if any(short in url for short in shorteners):
            reasons.append("🔹 Uses URL shortener")

        if reasons:
            for r in reasons:
                st.markdown(r)
        else:
            st.markdown("✅ No high-risk features detected.")
