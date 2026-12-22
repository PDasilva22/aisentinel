"""The same agent without those mistakes."""

import json
import logging
import sqlite3
import subprocess

from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
db = sqlite3.connect("orders.db")
log = logging.getLogger(__name__)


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
    # The model picks a value. The query is always ours.
    answer = ask('Answer with JSON: {"order_id": 1}', request.json["question"])
    order_id = int(json.loads(answer)["order_id"])
    log.info("order lookup: %s", order_id)
    rows = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return {"rows": rows.fetchall()}


@app.post("/chat")
def chat():
    question = f"My name is {request.json['name']}. {request.json['question']}"
    return {"answer": ask("You help customers.", question)}


def disk_usage() -> str:
    return subprocess.run(["df", "-h"], capture_output=True, text=True).stdout


TOOLS = {"disk_usage": disk_usage}
