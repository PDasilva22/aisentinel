import html
import logging
import os
import re

import openai
import uvicorn

# Secure environment configuration
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

load_dotenv()

logger = logging.getLogger(__name__)

app = FastAPI()

# Add host validation middleware
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

# Secure system prompt
with open("prompts/system.txt") as f:
    SYSTEM_PROMPT = f.read()


def sanitize_input(text):
    """Sanitize and validate user input"""
    # Remove potentially malicious characters
    sanitized = re.sub(r"[<>&\'\"]", "", text)
    # Limit input length
    return sanitized[:500]


def validate_api_key(key):
    """Validate API key format"""
    if not key or not key.startswith("sk-"):
        raise ValueError("Invalid API key")


@app.post("/chat")
async def chat_endpoint(request: Request):
    try:
        # Secure API key handling
        api_key = os.getenv("OPENAI_API_KEY")
        validate_api_key(api_key)

        # Secure payload parsing
        payload = await request.json()
        user_message = sanitize_input(payload.get("message", ""))

        # Secure OpenAI API call with lower temperature
        response = openai.ChatCompletion.create(
            api_key=api_key,
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
            temperature=0.2,  # Lower, more deterministic
            max_tokens=100,  # Stricter token limit
        )

        logger.info("Chat request answered")

        # HTML escape the response to prevent XSS
        safe_response = html.escape(response.choices[0].message.content)

        return JSONResponse(content={"response": safe_response})

    except Exception:
        # Generic error message to prevent info disclosure
        raise HTTPException(
            status_code=500, detail="An error occurred processing your request"
        ) from None


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
