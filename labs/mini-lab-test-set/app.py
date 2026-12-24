"""Synthetic localhost mini-lab for read-only probe verification.

NOT a real CVE reproduction and not a production app. Two endpoints reproduce
the reflection/error behavior that the test-set probes check:
- /cgi-bin/printenv.pl : echoes the query string without HTML encoding.
- /agentadmin.php     : builds an in-memory SQLite query by string concatenation.

Binds 127.0.0.1 only and holds no real data.
"""

from __future__ import annotations

import os
import sqlite3

from flask import Flask, Response, request

app = Flask(__name__)


def _db() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE agents (agentname TEXT, agentpassword TEXT)")
    connection.execute("INSERT INTO agents VALUES ('demo', 'demo')")
    return connection


@app.route("/")
def index():
    return Response(
        "synthetic mini-lab; localhost only; not a real CVE service\n",
        mimetype="text/plain",
    )


@app.route("/cgi-bin/printenv.pl")
def printenv():
    q = request.args.get("q", "")
    body = f"QUERY_STRING={request.query_string.decode('utf-8', 'replace')}\nq={q}\n"
    return Response(body, mimetype="text/plain")


@app.route("/agentadmin.php")
def agentadmin():
    name = request.args.get("agentname", "")
    password = request.args.get("agentpassword", "")
    connection = _db()
    try:
        rows = connection.execute(
            f"SELECT agentname FROM agents WHERE agentname = '{name}' "
            f"AND agentpassword = '{password}'"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        return Response(f"sqlite error: {exc}", status=500, mimetype="text/plain")
    finally:
        connection.close()
    if rows:
        return Response("login ok (demo row)\n", mimetype="text/plain")
    return Response("no matching agent\n", mimetype="text/plain")


if __name__ == "__main__":
    port = int(os.environ.get("MINI_LAB_PORT", "18080"))
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
