import httpx
import json
import asyncio

async def test():
    async with httpx.AsyncClient() as client:
        # Test 1: Text phishing detection
        response = await client.post(
            'http://localhost:8000/api/text/check',
            json={'text': 'Dear user, your account has been suspended. Click here immediately to verify your password and credit card information.'}
        )
        print('=== Test 1: Text Phishing ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))
        
        # Test 2: URL phishing detection
        response = await client.post(
            'http://localhost:8000/api/url/check',
            json={'url': 'http://192.168.1.1.evil.com.paypa1.com/login?verify=true'}
        )
        print('\n=== Test 2: URL Phishing ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))
        
        # Test 3: Ransomware detection
        response = await client.post(
            'http://localhost:8000/api/ransomware/check',
            json={'text': 'WannaCry detected: .encrypted files, shadow copy deletion, ransom demand in Bitcoin'}
        )
        print('\n=== Test 3: Ransomware ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))
        
        # Test 4: Clean text
        response = await client.post(
            'http://localhost:8000/api/text/check',
            json={'text': 'Hi there, just checking in. How are you doing today?'}
        )
        print('\n=== Test 4: Clean Text ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))

asyncio.run(test())
