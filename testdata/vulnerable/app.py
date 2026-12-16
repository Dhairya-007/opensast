"""Intentionally vulnerable. See README.md."""
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run_command():
    # Command injection: user input reaches a shell.
    cmd = request.args.get("cmd", "")
    return subprocess.check_output(cmd, shell=True)


@app.route("/eval")
def evaluate():
    # Remote code execution: user input reaches exec().
    exec(request.args.get("code", ""))
    return "done"


@app.route("/user")
def get_user():
    # SQL injection: user input concatenated into a query.
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


@app.route("/load", methods=["POST"])
def load():
    # Insecure deserialization: pickle on untrusted bytes.
    return str(pickle.loads(request.data))


if __name__ == "__main__":
    # Debug mode in production exposes the Werkzeug console.
    app.run(host="0.0.0.0", debug=True)
