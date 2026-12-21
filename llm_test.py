import os
import requests
from dotenv import load_dotenv

load_dotenv()

key = os.getenv("GROQ_API_KEY")

if not key:
    raise SystemExit("GROQ_API_KEY missing from .env")

response = requests.post(
    "https://api.groq.com/openai/v1/chat/completions",
    headers={
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json"
    },
    json={
        "model": "openai/gpt-oss-120b",
        "messages": [
            {
                "role": "user",
                "content": "Reply exactly: ULTRON AI CONNECTION SUCCESSFUL"
            }
        ],
        "max_tokens": 100
    },
    timeout=45
)

if response.status_code != 200:
    print("API error:", response.status_code)
    print(response.text[:1000])
    raise SystemExit(1)

data = response.json()
print(data["choices"][0]["message"]["content"])
