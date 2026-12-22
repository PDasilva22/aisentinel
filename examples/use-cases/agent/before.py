"""A support agent with the usual mistakes. Do not run it."""

import sqlite3
import subprocess

from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
db = sqlite3.connect("orders.db")


def ask(system: str, question: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": question},
        ],
    )
    return response.choices[0].message.content


@app.post("/orders")
def orders():
    query = ask("Answer with one SQL query.", request.json["question"])
    return {"rows": db.execute(query).fetchall()}


@app.post("/chat")
def chat():
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": f"You help {request.json['name']}."},
            {"role": "user", "content": request.json["question"]},
        ],
    )
    return {"answer": response.choices[0].message.content}


def run_command(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


TOOLS = {"run_command": run_command}
