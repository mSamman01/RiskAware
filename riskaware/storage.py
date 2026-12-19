"""Assessment history in a local SQLite file."""
import json
import sqlite3


def _connect(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS assessments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        source TEXT NOT NULL,
        score REAL,
        data TEXT NOT NULL,
        ai_summary TEXT)""")
    return conn


def save(db_path, assessment):
    with _connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO assessments (created_at, source, score, data) VALUES (?, ?, ?, ?)",
            (assessment["created_at"], assessment["source"], assessment["score"], json.dumps(assessment)))
        return cur.lastrowid


def get(db_path, assessment_id):
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
    if not row:
        return None
    data = json.loads(row["data"])
    data["id"] = row["id"]
    data["ai_summary"] = row["ai_summary"]
    return data


def history(db_path, limit=100):
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT id, created_at, source, score, data FROM assessments "
                            "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        statuses = {x["control_id"]: x["status"] for x in json.loads(r["data"])["results"]}
        out.append({"id": r["id"], "created_at": r["created_at"], "source": r["source"],
                    "score": r["score"], "statuses": statuses})
    return out


def set_ai_summary(db_path, assessment_id, text):
    with _connect(db_path) as conn:
        conn.execute("UPDATE assessments SET ai_summary = ? WHERE id = ?", (text, assessment_id))
