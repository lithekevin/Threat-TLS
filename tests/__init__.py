"""Run with: python -m unittest"""
import os
import tempfile

folder = tempfile.TemporaryDirectory()  # keeps the tests away from the real results
os.environ["THREAT_TLS_DB"] = f"sqlite:///{folder.name}/test.db"  # read when db.py is imported
