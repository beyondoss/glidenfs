#!/usr/bin/env python3
"""Insert rows one transaction each and record an id only after its COMMIT was
acknowledged. ledger.py ACKED STOPFILE"""
import os
import sys
import time

import psycopg

acked = open(sys.argv[1], "a", buffering=1)
conn = None
while not os.path.exists(sys.argv[2]):
    try:
        if conn is None:
            conn = psycopg.connect("host=127.0.0.1 user=postgres password=x", autocommit=True, connect_timeout=5)
        row = conn.execute("insert into ledger(body) values (repeat('x', 500)) returning id").fetchone()
        print(row[0], file=acked)
    except psycopg.Error as e:
        # Postgres is down, restarting or recovering: not acknowledged.
        print(e, file=sys.stderr)
        conn = None
        time.sleep(0.5)
