import httpx
import json

OLLAMA_BASE_URL = "http://localhost:11434"
MODEL_NAME = "gemma3:4b"


async def analyze_text_with_ollama(prompt: str) -> dict:
    async with httpx.AsyncClient(timeout=90.0) as client:
        response = await client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": MODEL_NAME,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
            },
        )
        response.raise_for_status()
        data = response.json()
        content = data["message"]["content"]
        # Try to parse JSON from the content
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            # If content isn't pure JSON, try to extract JSON from it
            import re
            json_match = re.search(r'\{.*\}', content, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
            raise ValueError(f"Could not parse JSON from response: {content}")


async def analyze_image_with_ollama(prompt: str, image_base64: str) -> dict:
    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": MODEL_NAME,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt,
                        "images": [image_base64],
                    }
                ],
                "stream": False,
            },
        )
        response.raise_for_status()
        data = response.json()
        content = data["message"]["content"]
        # Try to parse JSON from the content
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            # If content isn't pure JSON, try to extract JSON from it
            import re
            json_match = re.search(r'\{.*\}', content, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
            raise ValueError(f"Could not parse JSON from response: {content}")


async def check_ollama_available() -> bool:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
            return response.status_code == 200
    except Exception:
        return False
