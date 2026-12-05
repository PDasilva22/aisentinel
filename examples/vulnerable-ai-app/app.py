import os
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
import openai
import uvicorn

# VULNERABILITY: Hardcoded API key
OPENAI_API_KEY = "sk-DEMO1234567890EXPOSED_KEY_DO_NOT_USE"
openai.api_key = OPENAI_API_KEY

app = FastAPI()

# VULNERABILITY: Overly permissive system prompt with potential leakage
with open('prompts/system.txt', 'r') as f:
    SYSTEM_PROMPT = f.read()

@app.post("/chat")
async def chat_endpoint(request: Request):
    try:
        # VULNERABILITY: No input sanitization
        payload = await request.json()
        user_message = payload.get('message', '')
        
        # VULNERABILITY: Directly passing user input to LLM without filtering
        response = openai.ChatCompletion.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message}
            ],
            # VULNERABILITY: High temperature increases unpredictability
            temperature=0.9,
            max_tokens=150
        )
        
        return JSONResponse(content={
            "response": response.choices[0].message.content
        })
    
    except Exception as e:
        # VULNERABILITY: Potential information disclosure in error handling
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)