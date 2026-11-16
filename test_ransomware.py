import httpx
import json
import asyncio

async def test():
    async with httpx.AsyncClient() as client:
        # Test 1: WannaCry detection
        response = await client.post(
            'http://localhost:8000/api/ransomware/check',
            json={'text': 'WannaCry ransomware detected: .encrypted files, mass file encryption, shadow copy deletion, demanding payment in Bitcoin'}
        )
        print('=== Test 1: WannaCry ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))
        
        # Test 2: Locky detection
        response = await client.post(
            'http://localhost:8000/api/ransomware/check',
            json={'text': 'Locky ransomware variant detected with .locky extension and ransom note'}
        )
        print('\n=== Test 2: Locky ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))
        
        # Test 3: Clean text (no ransomware)
        response = await client.post(
            'http://localhost:8000/api/ransomware/check',
            json={'text': 'This is just a normal email about regular business activities'}
        )
        print('\n=== Test 3: Clean Text ===')
        print('Status:', response.status_code)
        data = response.json()
        print(json.dumps(data, indent=2))

asyncio.run(test())
