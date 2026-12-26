
import os
import json
from dotenv import load_dotenv
from google import genai

load_dotenv()

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError("GEMINI_API_KEY is missing from .env")

client = genai.Client(
    api_key=api_key,
    http_options={
        "timeout": 60000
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


def generate_ai_recommendations(investigation_data: dict):

    prompt = f"""
You are a defensive cybersecurity analyst.

Analyse the following incident evidence and generate up to
5 practical defensive response recommendations.

INCIDENT EVIDENCE:
{json.dumps(investigation_data, indent=2, default=str)}

IMPORTANT RULES:
1. Use only the supplied evidence.
2. Do not invent facts, IP addresses, affected systems, or attack details.
3. Recommend defensive actions only.
4. Do not claim that an attack is confirmed unless the evidence proves it.
5. Do not recommend destructive or irreversible actions.
6. If evidence is insufficient, recommend further investigation.
7. Every recommendation must be reviewed by a human analyst.
8. Do not execute any action.

Return ONLY valid JSON in exactly this structure:

{{
    "recommendations": [
        {{
            "recommendation": "A clear defensive action",
            "priority": "high",
            "reason": "Explain which supplied evidence supports this action."
        }}
    ]
}}

Priority must be one of: low, medium, high.

Return between 1 and 5 recommendations.
"""

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt
    )

    if not response.text:
        raise ValueError("Gemini returned an empty recommendation response")

    try:
        result = json.loads(response.text)
    except json.JSONDecodeError as error:
        raise ValueError(
            "Gemini returned invalid JSON for recommendations"
        ) from error

    recommendations = result.get("recommendations")

    if not isinstance(recommendations, list) or not recommendations:
        raise ValueError("Gemini did not return valid recommendations")

    validated_recommendations = []

    for item in recommendations[:5]:

        if not isinstance(item, dict):
            continue

        recommendation = item.get("recommendation")
        priority = item.get("priority")
        reason = item.get("reason")

        if not isinstance(recommendation, str) or not recommendation.strip():
            continue

        if priority not in ["low", "medium", "high"]:
            priority = "medium"

        if not isinstance(reason, str):
            reason = "Review the incident evidence before taking action."

        validated_recommendations.append({
            "recommendation": recommendation.strip(),
            "priority": priority,
            "reason": reason.strip()
        })

    if not validated_recommendations:
        raise ValueError("No valid recommendations could be generated")

    return {
        "total_recommendations": len(validated_recommendations),
        "recommendations": validated_recommendations
    }
