
import os
from dotenv import load_dotenv
from google import genai

load_dotenv()

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError("GEMINI_API_KEY is missing from .env")

client = genai.Client(
    api_key=api_key,
    http_options={
        "timeout": 15000
    }
)


def generate_ai_investigation(investigation_data: dict):

    prompt = f"""
Analyze this cybersecurity incident.

Evidence:
{investigation_data}

Provide:
1. Incident summary
2. Attack analysis
3. Risk assessment
4. Defensive recommendations

Use only the supplied evidence.
Clearly distinguish facts from hypotheses.
"""

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt
    )

    if not response.text:
        raise ValueError("Gemini returned an empty response")

    return {
        "ai_investigation": response.text
    }
