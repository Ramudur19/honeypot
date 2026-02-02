import os
import time
import re
import json
import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from openai import OpenAI, OpenAIError, RateLimitError
from dotenv import load_dotenv

# ---------------- LOAD ENV ----------------
load_dotenv()

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
HONEYPOT_API_KEY = os.getenv("HONEYPOT_API_KEY")

if not OPENAI_API_KEY:
    raise RuntimeError("OPENAI_API_KEY not set")

if not HONEYPOT_API_KEY:
    raise RuntimeError("HONEYPOT_API_KEY not set")

GUVI_CALLBACK_URL = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"

client = OpenAI(api_key=OPENAI_API_KEY)
app = FastAPI(title="Agentic Honeypot API")

# ---------------- MEMORY STORE ----------------
sessions = {}

# ---------------- MODELS ----------------
class Message(BaseModel):
    sender: str
    text: str
    timestamp: int | str

class RequestBody(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: Optional[List[Message]] = []
    metadata: Optional[dict] = {}

# ---------------- UTILS ----------------
def extract_intelligence(text: str, intelligence: dict):
    intelligence["bankAccounts"] += re.findall(r"\b\d{9,18}\b", text)
    intelligence["upiIds"] += re.findall(r"\b[\w.-]+@[\w.-]+\b", text)
    intelligence["phishingLinks"] += re.findall(r"https?://[^\s]+", text)
    intelligence["phoneNumbers"] += re.findall(r"\+91\d{10}", text)
    return intelligence

# ---------------- AI FUNCTIONS ----------------
def detect_scam(text: str):
    """
    Scam detection using OpenAI.
    Always returns a valid dict.
    Never raises.
    """
    prompt = f"""
Classify the following message as scam or not.

Return STRICT JSON ONLY:
{{
  "scam": true,
  "confidence": 0.0,
  "keywords": []
}}

Message:
"{text}"
"""

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            temperature=0
        )

        content = response.choices[0].message.content.strip()
        data = json.loads(content)

        return {
            "scam": bool(data.get("scam", True)),
            "confidence": float(data.get("confidence", 0.8)),
            "keywords": data.get("keywords", [])
        }

    except json.JSONDecodeError:
        return {
            "scam": True,
            "confidence": 0.8,
            "keywords": ["json-fallback"]
        }

    except RateLimitError:
        return {
            "scam": True,
            "confidence": 0.7,
            "keywords": ["rate-limit"]
        }

    except OpenAIError:
        return {
            "scam": True,
            "confidence": 0.7,
            "keywords": ["openai-error"]
        }

    except Exception:
        return {
            "scam": True,
            "confidence": 0.6,
            "keywords": ["unknown-error"]
        }

def agent_reply(history: List[dict]):
    """
    Autonomous agent response.
    Gracefully falls back on any error.
    """
    system_prompt = """
You are a real human replying to messages on your phone.

IMPORTANT STYLE RULES:
- Do NOT use contractions (do not use I'm, don't, can't, won't).
- Always use full words like "I am", "do not", "cannot".
- Sound slightly unsure and informal.
- Use simple sentences.
- Keep replies short.
- Ask one question at a time.
- Do not sound polished or professional.
- Never mention AI, bots, or scams.

You believe the issue is real.
You want to resolve it.
You are cooperative but slightly confused.
You want to understand what is happening.
"""

    messages = [{"role": "system", "content": system_prompt}]

    for h in history[-6:]:
        role = "assistant" if h["sender"] == "user" else "user"
        messages.append({"role": role, "content": h["text"]})

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=messages,
            temperature=0.7
        )
        return response.choices[0].message.content

    except Exception:
        return "I am a bit confused. Can you please explain again?"

def send_final_callback(sessionId, session):
    """
    Mandatory GUVI callback.
    Failures here must NOT crash the API.
    """
    payload = {
        "sessionId": sessionId,
        "scamDetected": True,
        "totalMessagesExchanged": session["totalMessages"],
        "extractedIntelligence": session["intelligence"],
        "agentNotes": "Urgency-based scam requesting financial details"
    }

    try:
        requests.post(GUVI_CALLBACK_URL, json=payload, timeout=5)
    except Exception:
        pass

# def send_final_callback(sessionId, session):
#     payload = {
#         "sessionId": sessionId,
#         "scamDetected": True,
#         "totalMessagesExchanged": session["totalMessages"],
#         "extractedIntelligence": session["intelligence"],
#         "agentNotes": "Urgency-based scam requesting financial details"
#     }

#     print(" SENDING FINAL CALLBACK TO GUVI")
#     print("Payload:")
#     print(payload)

#     try:
#         response = requests.post(
#             GUVI_CALLBACK_URL,
#             json=payload,
#             timeout=5
#         )
#         print("GUVI RESPONSE STATUS:", response.status_code)
#         print("GUVI RESPONSE BODY:", response.text)
#     except Exception as e:
#         print("GUVI CALLBACK FAILED:", str(e))

# ---------------- API ----------------
@app.post("/honeypot/message")
def honeypot_api(
    body: RequestBody,
    x_api_key: str = Header(None)
):
    if x_api_key != HONEYPOT_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    sessionId = body.sessionId

    if sessionId not in sessions:
        sessions[sessionId] = {
            "messages": [],
            "scamDetected": False,
            "intelligence": {
                "bankAccounts": [],
                "upiIds": [],
                "phishingLinks": [],
                "phoneNumbers": [],
                "suspiciousKeywords": []
            },
            "startTime": time.time(),
            "totalMessages": 0,
            "callbackSent": False
        }

    session = sessions[sessionId]

    # Store incoming message
    session["messages"].append(body.message.dict())
    session["totalMessages"] += 1

    # Extract intelligence
    session["intelligence"] = extract_intelligence(
        body.message.text,
        session["intelligence"]
    )

    # Scam detection (only once)
    if not session["scamDetected"]:
        result = detect_scam(body.message.text)
        if result["scam"] and result["confidence"] >= 0.75:
            session["scamDetected"] = True
            session["intelligence"]["suspiciousKeywords"] += result["keywords"]

    # Agent response
    if session["scamDetected"]:
        reply = agent_reply(session["messages"])
    else:
        reply = "Can you please explain more?"

    session["messages"].append({
        "sender": "user",
        "text": reply,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
    })
    session["totalMessages"] += 1

    # Trigger GUVI callback
    if (
        not session["callbackSent"]
        and session["scamDetected"]
        and (
            session["intelligence"]["upiIds"]
            or session["intelligence"]["bankAccounts"]
            or session["intelligence"]["phishingLinks"]
            or session["totalMessages"] >= 12
        )
    ):
        send_final_callback(sessionId, session)
        session["callbackSent"] = True

    return {
        "status": "success",
        "reply": reply
    }
