# pyrefly: ignore [missing-import]
from fastapi import FastAPI, HTTPException
# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware
# pyrefly: ignore [missing-import]
from pydantic import BaseModel
# pyrefly: ignore [missing-import]
import httpx
import re
import os
# pyrefly: ignore [missing-import]
from groq import Groq
# pyrefly: ignore [missing-import]
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="IOC Enricher API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

VT_API_KEY = os.getenv("VT_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
MB_API_KEY = os.getenv("MB_API_KEY", "")

groq_client = Groq(api_key=GROQ_API_KEY)


class IOCRequest(BaseModel):
    ioc: str


def detect_type(ioc: str) -> str:
    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    hash_pattern = r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$"
    if re.match(ip_pattern, ioc):
        return "ip"
    elif re.match(hash_pattern, ioc):
        return "hash"
    else:
        return "domain"


async def check_virustotal(ioc: str, ioc_type: str) -> dict:
    headers = {"x-apikey": VT_API_KEY}
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    else:
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            response = await client.get(url, headers=headers)
            if response.status_code == 200:
                return response.json()
        except Exception:
            pass
    return {}


async def check_abuseipdb(ip: str) -> dict:
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers=headers,
                params=params,
            )
            if response.status_code == 200:
                return response.json()
        except Exception:
            pass
    return {}


async def check_malwarebazaar(hash_value: str) -> dict:
    headers = {}
    if MB_API_KEY:
        headers["Auth-Key"] = MB_API_KEY

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            response = await client.post(
                "https://mb-api.abuse.ch/api/v1/",
                headers=headers,
                data={"query": "get_info", "hash": hash_value},
            )
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 401:
                return {"error": "API Key Missing/Invalid (HTTP 401)"}
        except Exception as e:
            return {"error": str(e)}
    return {}


def calculate_risk(vt_data: dict, abuse_data: dict, mb_data: dict, ioc_type: str):
    score = 0

    if vt_data:
        try:
            stats = (
                vt_data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            if total > 0:
                score += int((malicious / total) * 60)
        except Exception:
            pass

    if abuse_data and ioc_type == "ip":
        try:
            confidence = abuse_data.get("data", {}).get("abuseConfidenceScore", 0)
            score += int(confidence * 0.4)
        except Exception:
            pass

    if mb_data and mb_data.get("query_status") == "ok":
        score += 40

    score = min(score, 100)

    if score >= 70:
        risk = "malicious"
    elif score >= 30:
        risk = "suspicious"
    else:
        risk = "clean"

    return score, risk


def get_ai_summary(ioc, ioc_type, vt_data, abuse_data, mb_data, risk, score) -> str:
    context = f"IOC: {ioc}\nType: {ioc_type}\nRisk: {risk} ({score}/100)\n"

    if vt_data:
        try:
            stats = (
                vt_data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            context += f"VirusTotal: {stats.get('malicious', 0)} malicious / {sum(stats.values())} engines\n"
        except Exception:
            pass

    if abuse_data and ioc_type == "ip":
        try:
            d = abuse_data.get("data", {})
            context += f"AbuseIPDB: {d.get('abuseConfidenceScore', 0)}% confidence, {d.get('totalReports', 0)} reports, country: {d.get('countryCode', 'Unknown')}\n"
        except Exception:
            pass

    if mb_data and mb_data.get("query_status") == "ok":
        try:
            family = mb_data.get("data", [{}])[0].get("signature", "Unknown")
            context += f"MalwareBazaar: Known malware family — {family}\n"
        except Exception:
            pass

    try:
        response = groq_client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[
                {
                    "role": "system",
                    "content": "You are a SOC analyst assistant. Given threat intelligence data, write a 2-3 sentence analyst summary. Be direct and actionable. State what you found and give one clear recommendation (block, monitor, or clear). No fluff, no markdown.",
                },
                {"role": "user", "content": context},
            ],
            max_tokens=150,
        )
        content = response.choices[0].message.content
        return content if content else "Summary could not be generated."
    except Exception:
        return f"Risk level {risk} with score {score}/100. Manual review recommended."


@app.post("/api/analyze")
async def analyze_ioc(request: IOCRequest):
    ioc = request.ioc.strip()
    if not ioc:
        raise HTTPException(status_code=400, detail="IOC cannot be empty")

    ioc_type = detect_type(ioc)

    vt_data = await check_virustotal(ioc, ioc_type)
    abuse_data = await check_abuseipdb(ioc) if ioc_type == "ip" else {}
    mb_data = await check_malwarebazaar(ioc) if ioc_type == "hash" else {}

    risk_score, risk = calculate_risk(vt_data, abuse_data, mb_data, ioc_type)
    ai_summary = get_ai_summary(ioc, ioc_type, vt_data, abuse_data, mb_data, risk, risk_score)

    # Parse VT stats
    vt_stats = {"malicious": 0, "suspicious": 0, "clean": 0, "total": 0, "ratio": "0/0"}
    tags = []
    if vt_data:
        try:
            attrs = vt_data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            total = sum(stats.values())
            vt_stats = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "clean": stats.get("harmless", 0) + stats.get("undetected", 0),
                "total": total,
                "ratio": f"{stats.get('malicious', 0)}/{total}",
            }
            tags = attrs.get("tags", [])
        except Exception:
            pass

    # Parse AbuseIPDB
    abuse_result = None
    if ioc_type == "ip" and abuse_data:
        try:
            d = abuse_data.get("data", {})
            abuse_result = {
                "abuse_confidence": d.get("abuseConfidenceScore", 0),
                "total_reports": d.get("totalReports", 0),
                "country": d.get("countryCode"),
                "isp": d.get("isp"),
            }
        except Exception:
            pass

    # Parse MalwareBazaar
    mb_result = None
    if ioc_type == "hash":
        if "error" in mb_data:
            mb_result = {"found": False, "family": None, "error": mb_data["error"]}
        else:
            found = mb_data.get("query_status") == "ok"
            family = None
            if found:
                try:
                    family = mb_data.get("data", [{}])[0].get("signature", "Unknown")
                except Exception:
                    pass
            mb_result = {"found": found, "family": family}

    return {
        "ioc": ioc,
        "type": ioc_type,
        "risk": risk,
        "risk_score": risk_score,
        "ai_summary": ai_summary,
        "virustotal": vt_stats,
        "abuseipdb": abuse_result,
        "malwarebazaar": mb_result,
        "tags": tags,
    }


@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}
