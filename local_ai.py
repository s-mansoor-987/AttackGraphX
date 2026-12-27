"""Opt-in local AI summary. Sends limited remediation metadata to loopback only."""
import os
import re
import httpx


def summarize(plan):
    model=os.getenv("ATTACKGRAPHX_OLLAMA_MODEL","").strip()
    if not model:
        raise RuntimeError("Local AI is not configured. Rule-based recommendations remain available.")
    if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,100}",model):
        raise RuntimeError("Invalid configured local model name.")
    # No addresses, usernames, raw banners, descriptions or secrets leave the app.
    # Only predefined priority categories and broad defensive action types.
    counts={p:sum(x.get("priority")==p for x in plan) for p in ("P1","P2","P3","Review")}
    prompt=("Write a concise defensive remediation summary for a security assessment. "
            "Use only these priority counts: "+str(counts)+". "
            "Explain prioritization, manual applicability checks, approved patching or access restriction, "
            "and post-remediation validation. Do not invent vulnerabilities, give exploit instructions, "
            "or claim compromise. Output plain text, at most 200 words.")
    try:
        with httpx.Client(timeout=60,trust_env=False,follow_redirects=False) as c:
            r=c.post("http://127.0.0.1:11434/api/generate",json={"model":model,"prompt":prompt,"stream":False,"options":{"num_predict":300}})
            r.raise_for_status()
            result=r.json().get("response")
        if not isinstance(result,str) or not result.strip():
            raise ValueError("Empty response")
        return "Optional AI-generated summary (unverified; review before use):\n"+result[:4000]
    except (httpx.HTTPError,ValueError,AttributeError):
        raise RuntimeError("Local AI model unavailable. Start Ollama and install the configured model; rule-based recommendations are still available.")
