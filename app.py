import email
from email import policy
import hashlib
import json
import re
import streamlit as st

st.set_page_config(page_title="MailForensics – DFIR Platform", layout="wide")
st.title("MailForensics – DFIR Email Analysis Platform")
st.caption("Upload a .eml file to inspect headers, authentication, IP hops, URLs, attachments, and threat indicators.")

uploaded_file = st.file_uploader("Drop your .eml file here or click to browse", type=["eml"])

def extract_ips(received_headers):
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ips = []
    for hdr in received_headers:
        for ip in ip_pattern.findall(hdr):
            if ip not in ips:
                ips.append(ip)
    return ips

def extract_urls(body_text):
    url_pattern = re.compile(r"https?://[^\s<>"'()]+")
    return sorted(set(url_pattern.findall(body_text)))

if uploaded_file is not None:
    raw_bytes = uploaded_file.read()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = msg.get("From", "Not present")
    to_hdr = msg.get("To", "Not present")
    subject = msg.get("Subject", "Not present")
    date_hdr = msg.get("Date", "Not present")
    reply_to = msg.get("Reply-To", "Not present")
    return_path = msg.get("Return-Path", "Not present")
    message_id = msg.get("Message-ID", "Not present")
    delivered_to = msg.get("Delivered-To", "Not present")
    auth_results = msg.get("Authentication-Results", "")
    received_headers = msg.get_all("Received", [])

    # Body text extraction
    body_text = ""
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            cdisp = str(part.get("Content-Disposition", ""))
            ctype = part.get_content_type()
            if "attachment" in cdisp:
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": part.get_filename() or "unknown",
                    "type": ctype,
                    "size": len(payload),
                    "md5": hashlib.md5(payload).hexdigest(),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                })
            elif ctype in ("text/plain", "text/html"):
                try:
                    body_text += part.get_content() + "\n"
                except Exception:
                    pass
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            body_text = ""

    ips = extract_ips(received_headers)
    urls = extract_urls(body_text)
    http_urls = [u for u in urls if u.startswith("http://")]

    # Basic Threat Detection & Risk Scoring
    alerts = []
    score = 0
    if return_path != "Not present" and from_hdr != "Not present":
        rp_domain = return_path.split("@")[-1].strip("> ") if "@" in return_path else ""
        fr_domain = from_hdr.split("@")[-1].strip("> ") if "@" in from_hdr else ""
        if rp_domain and fr_domain and rp_domain.lower() != fr_domain.lower():
            alerts.append(("HIGH", "Return-Path Mismatch", f"Return-Path ({return_path}) does not match From header ({from_hdr})."))
            score += 20
    if reply_to != "Not present" and reply_to != from_hdr:
        alerts.append(("MEDIUM", "Reply-To Mismatch", f"Reply-To ({reply_to}) differs from From ({from_hdr})."))
        score += 15
    if http_urls:
        alerts.append(("MEDIUM", "Insecure HTTP URLs", f"Found {len(http_urls)} unencrypted HTTP links."))
        score += 15
    if attachments:
        for att in attachments:
            if re.search(r"\.(exe|bat|cmd|js|vbs|scr|ps1)$", att["filename"], re.IGNORECASE):
                alerts.append(("CRITICAL", "Suspicious Attachment", f"Executable/script attachment detected: {att['filename']}"))
                score += 40
    score = min(score, 100)

    # Summary Metrics
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Risk Score", f"{score}/100")
    c2.metric("Alerts", len(alerts))
    c3.metric("IPs Detected", len(ips))
    c4.metric("URLs Found", len(urls))
    c5.metric("Attachments", len(attachments))

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "Overview", "Authentication", "IP Analysis", "URLs", "Attachments", "Threat Intel"
    ])

    with tab1:
        st.subheader("Email Identity")
        st.write({
            "FROM": from_hdr,
            "TO": to_hdr,
            "SUBJECT": subject,
            "DATE": date_hdr,
            "REPLY-TO": reply_to,
            "MESSAGE-ID": message_id,
            "RETURN-PATH": return_path,
            "DELIVERED-TO": delivered_to,
        })

    with tab2:
        st.subheader("Authentication Results Header")
        if auth_results:
            st.code(auth_results, language="text")
        else:
            st.info("No Authentication-Results header found.")

    with tab3:
        st.subheader("IP Routing Chain")
        if ips:
            for idx, ip in enumerate(ips, 1):
                st.write(f"Hop {idx}: `{ip}`")
        else:
            st.info("No IP addresses extracted from Received headers.")

    with tab4:
        st.subheader(f"Extracted URLs ({len(urls)} total, {len(http_urls)} insecure HTTP)")
        for u in urls[:100]:
            st.write(u)

    with tab5:
        st.subheader(f"Attachments ({len(attachments)})")
        if attachments:
            st.json(attachments)
        else:
            st.info("No attachments found in this email.")

    with tab6:
        st.subheader("Threat Intelligence Report")
        if alerts:
            for sev, title, desc in alerts:
                st.warning(f"**[{sev}] {title}:** {desc}")
        else:
            st.success("No high-risk anomalies detected by baseline checks.")

        report = {
            "from": from_hdr,
            "to": to_hdr,
            "subject": subject,
            "risk_score": score,
            "ips": ips,
            "urls_count": len(urls),
            "attachments": attachments,
            "alerts": [{"severity": s, "title": t, "description": d} for s, t, d in alerts],
        }
        st.download_button(
            "Download JSON Forensic Report",
            data=json.dumps(report, indent=2),
            file_name="mailforensics_report.json",
            mime="application/json",
        )
