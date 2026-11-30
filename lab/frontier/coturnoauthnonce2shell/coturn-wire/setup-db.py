#!/usr/bin/env python3
"""Create a minimal coturn SQLite DB with one OAuth kid for the lab server."""
import base64
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT.parent / "coturn-src-vuln"
SCHEMA = SRC / "schema.sql"

KID = "lab-kid"
IKM = base64.b64encode(bytes(range(32))).decode("ascii")
REALM = "lab.example"


def main(path: str) -> None:
    db = Path(path)
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.executescript(SCHEMA.read_text())
    con.execute(
        "insert into oauth_key (kid,ikm_key,timestamp,lifetime,as_rs_alg,realm) "
        "values (?,?,?,?,?,?)",
        (KID, IKM, 0, 0, "A128GCM", REALM),
    )
    con.commit()
    rows = con.execute("select kid,ikm_key,timestamp,lifetime,as_rs_alg,realm from oauth_key").fetchall()
    print("DB_READY", db, rows)


if __name__ == "__main__":
    main(sys.argv[1])
