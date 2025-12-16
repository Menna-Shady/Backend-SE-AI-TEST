import os
import requests
from urllib.parse import quote

GOOGLE_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
OTX_API_KEY = os.getenv("ALIENVAULT_API_KEY")

def check_google_safe_browsing(url):
    result = {"category": "safe", "note": ""}
    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"
        payload = {
            "client": {"clientId": "phishing-scanner", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        resp = requests.post(endpoint, json=payload, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            if "matches" in data:
                result["category"] = "dangerous"
        else:
            result["note"] = f"GSB API Error: {resp.status_code}"
    except Exception as e:
        result["note"] = f"GSB API Exception: {str(e)}"
    return result

def check_virustotal(url):
    result = {"category": "safe", "note": ""}
    try:
        endpoint = f"https://www.virustotal.com/api/v3/urls"
        headers = {"x-apikey": VT_API_KEY}
        encoded_url = quote(url, safe="")
        # Submit URL scan
        resp = requests.post(endpoint, headers=headers, data={"url": url}, timeout=10)
        if resp.status_code == 200:
            scan_id = resp.json()["data"]["id"]
            # Retrieve analysis
            analysis_endpoint = f"https://www.virustotal.com/api/v3/analyses/{scan_id}"
            analysis_resp = requests.get(analysis_endpoint, headers=headers, timeout=10)
            if analysis_resp.status_code == 200:
                stats = analysis_resp.json()["data"]["attributes"]["stats"]
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                if malicious > 0:
                    result["category"] = "dangerous"
                elif suspicious > 0:
                    result["category"] = "suspicious"
        else:
            result["note"] = f"VT API Error: {resp.status_code}"
    except Exception as e:
        result["note"] = f"VT API Exception: {str(e)}"
    return result

def check_alienvault_otx(url):
    result = {"category": "safe", "note": ""}
    try:
        encoded_url = quote(url, safe="")
        endpoint = f"https://otx.alienvault.com/api/v1/indicators/url/{encoded_url}/general"
        headers = {"X-OTX-API-KEY": OTX_API_KEY}
        resp = requests.get(endpoint, headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("pulse_info") and len(data["pulse_info"].get("pulses", [])) > 0:
                result["category"] = "dangerous"
        else:
            result["note"] = f"OTX API Error: {resp.status_code}"
    except Exception as e:
        result["note"] = f"OTX API Exception: {str(e)}"
    return result

def run_all_external_checks(url):
    return {
        "google_safe_browsing": check_google_safe_browsing(url),
        "virustotal": check_virustotal(url),
        "alienvault_otx": check_alienvault_otx(url)
    }
