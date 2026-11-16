from backend.services.ollama_service import analyze_text_with_ollama
import re

RANSOMWARE_PROMPT = """You are a cybersecurity expert specializing in ransomware detection and analysis. Analyze the following text (could be file hashes, behavior patterns, network indicators, or code snippets) for ransomware indicators.

TEXT TO ANALYZE:
---
{text}
---

Check for:
- Known ransomware file extensions (.encrypted, .locked, .crpt, .wallet, etc.)
- Ransom note content or demands
- Suspicious file behavior (mass file encryption patterns)
- Known ransomware variant names (Petya, WannaCry, Ryuk, Conti, etc.)
- File path patterns typical of ransomware activity
- Suspicious process execution patterns
- Network indicators of compromise (C2 servers, malicious IPs)
- Registry modification patterns typical of ransomware
- Shadow copy deletion commands or system utility abuse
- Suspicious scheduled tasks or services

Respond ONLY with valid JSON in this exact format:
{{
  "is_ransomware": true or false,
  "risk_level": "high" or "medium" or "low",
  "ransomware_family": "specific family name or 'unknown'",
  "indicators": ["specific indicator 1", "specific indicator 2"],
  "explanation": "1-2 sentence explanation of your assessment"
}}"""

# Known ransomware indicators for offline detection
RANSOMWARE_INDICATORS = {
    "extensions": r"\.(encrypted|locked|crpt|wallet|bnk|krypt|vscrypt|ttt|999|encoder|crypted|onion|support|pec|cc|ccc|crypt|odin|avast|wallet|ded|cerber|locky)",
    "families": {
        "wannacry": ["wannacry", "wanna cry", "wcry"],
        "petya": ["petya", "notpetya", "not petya"],
        "ryuk": ["ryuk", "conti"],
        "ransomware": ["ransom", "encrypt", "decrypt", "payment", "bitcoin"],
        "variants": ["locky", "cerber", "cryptowall", "cryptolocker", "teslacrypt"]
    },
    "behaviors": r"(shadow copy|vssadmin|wmic|icacls|attrib|cipher|delete|payment|bitcoin|ransom note|restore|encrypted files|encryption key)",
}

def fallback_ransomware_detection(text: str) -> dict:
    """Offline ransomware detection based on pattern matching"""
    text_lower = text.lower()
    indicators = []
    is_ransomware = False
    risk_level = "low"
    family = "unknown"
    
    # Check for suspicious file extensions
    if re.search(RANSOMWARE_INDICATORS["extensions"], text_lower):
        indicators.append("Suspicious file extensions detected")
        is_ransomware = True
        risk_level = "high"
    
    # Check for known ransomware family names
    for fam, keywords in RANSOMWARE_INDICATORS["families"].items():
        for keyword in keywords:
            if keyword in text_lower:
                indicators.append(f"Mentioned: {keyword}")
                if fam != "ransomware":
                    family = fam
                is_ransomware = True
                if risk_level == "low":
                    risk_level = "medium"
    
    # Check for suspicious behaviors
    if re.search(RANSOMWARE_INDICATORS["behaviors"], text_lower):
        indicators.append("Suspicious behavior patterns detected")
        is_ransomware = True
        if risk_level == "low":
            risk_level = "medium"
    
    # Check for ransom demands
    if re.search(r"(pay|bitcoin|ransom|demand|decrypt|restore|payment)", text_lower):
        indicators.append("Ransom-related content detected")
        is_ransomware = True
        risk_level = "high"
    
    explanation = f"{'Ransomware indicators detected.' if is_ransomware else 'No obvious ransomware indicators found.'}"
    
    return {
        "is_ransomware": is_ransomware,
        "risk_level": risk_level,
        "ransomware_family": family,
        "indicators": indicators,
        "explanation": explanation,
    }


async def analyze_ransomware(text: str) -> dict:
    prompt = RANSOMWARE_PROMPT.format(text=text[:3000])
    try:
        result = await analyze_text_with_ollama(prompt)
        return result
    except Exception as e:
        # Fallback to pattern-based detection when AI model is unavailable
        return fallback_ransomware_detection(text)
