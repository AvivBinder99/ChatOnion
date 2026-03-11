#!/usr/bin/env python3
"""
  node_middle.py — Middle Node  (port 9002)
  יודע: Entry שלח, Exit הבא
  לא יודע: מקור, נמען, תוכן
"""
import asyncio, logging, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from relay_core import RelayServer, MIDDLE_PORT

logging.basicConfig(level=logging.INFO,
    format="  %(asctime)s %(name)s %(message)s", datefmt="%H:%M:%S")

class MiddleNode(RelayServer):
    def __init__(self):
        super().__init__("Middle-Bravo", "middle", MIDDLE_PORT)

if __name__ == "__main__":
    asyncio.run(MiddleNode().serve_forever())
