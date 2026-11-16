from backend.services.ollama_service import analyze_text_with_ollama
import re

TEXT_PROMPT = """You are a cybersecurity expert specializing in phishing email and message detection. Analyze the following text for phishing indicators.

TEXT TO ANALYZE:
---
{text}
---

Check for:
- Urgency or fear tactics ("Your account will be suspended", "Act immediately")
- Requests for passwords, credentials, or personal info
- Suspicious or mismatched links mentioned
- Poor grammar or unusual spelling
- Impersonation of trusted brands (banks, PayPal, Google, Microsoft)
- Requests for money, gift cards, or wire transfers
- Threats or pressure tactics
- Unexpected or unsolicited contact

Respond ONLY with valid JSON in this exact format:
{{
  "is_phishing": true or false,
  "risk_level": "high" or "medium" or "low",
  "indicators": ["specific tactic 1", "specific tactic 2"],
  "explanation": "1-2 sentence explanation of your assessment"
}}"""

# Phishing detection patterns for offline analysis
PHISHING_PATTERNS = {
    "urgency": r"\b(urgent|immediately|act now|confirm|verify|update|suspended|locked|compromised|click here|hurry)\b",
    "credentials": r"\b(password|username|login|credential|secret|pin|2fa|token|verify identity|confirm identity)\b",
    "financial": r"\b(bank|paypal|amazon|apple|microsoft|google|credit card|payment|wire transfer|money|account)\b",
    "threats": r"\b(limited time|expire|action required|click link|confirm account|unusual activity|suspicious|unauthorized)\b",
    "common_brands": ["paypal", "amazon", "apple", "microsoft", "bank", "google", "facebook"]
}

def fallback_phishing_detection(text: str) -> dict:
    """Offline phishing detection based on pattern matching"""
    text_lower = text.lower()
    indicators = []
    is_phishing = False
    risk_level = "low"
    
    # Check for urgency tactics
    if re.search(PHISHING_PATTERNS["urgency"], text_lower):
        indicators.append("Urgency or fear tactics detected")
        is_phishing = True
        risk_level = "high"
    
    # Check for credential requests
    if re.search(PHISHING_PATTERNS["credentials"], text_lower):
        indicators.append("Request for credentials or sensitive information")
        is_phishing = True
        risk_level = "high"
    
    # Check for financial requests
    if re.search(PHISHING_PATTERNS["financial"], text_lower):
        indicators.append("Financial institution or payment service mentioned")
        if is_phishing:
            risk_level = "high"
        else:
            risk_level = "medium"
    
    # Check for threats
    if re.search(PHISHING_PATTERNS["threats"], text_lower):
        indicators.append("Threats or pressure tactics detected")
        is_phishing = True
        risk_level = "high"
    
    # Check for brand impersonation
    for brand in PHISHING_PATTERNS["common_brands"]:
        if brand in text_lower and any(keyword in text_lower for keyword in ["verify", "confirm", "update", "account", "suspended"]):
            indicators.append(f"Possible {brand.title()} impersonation")
            is_phishing = True
            risk_level = "high"
    
    # Check for poor indicators (generic greeting, request format)
    if re.search(r"\b(dear (user|customer|friend|sir|madam)|dear one)\b", text_lower):
        if is_phishing:
            indicators.append("Generic greeting typical of phishing")
    
    explanation = f"{'Phishing indicators detected.' if is_phishing else 'No obvious phishing indicators found.'}"
    
    return {
        "is_phishing": is_phishing,
        "risk_level": risk_level,
        "indicators": indicators,
        "explanation": explanation,
    }


async def analyze_text(text: str) -> dict:
    prompt = TEXT_PROMPT.format(text=text[:3000])
    try:
        result = await analyze_text_with_ollama(prompt)
        return result
    except Exception as e:
        # Fallback to pattern-based detection when AI model is unavailable
        return fallback_phishing_detection(text)
