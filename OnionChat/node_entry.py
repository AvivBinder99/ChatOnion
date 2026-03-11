#!/usr/bin/env python3
"""
  node_entry.py — Entry Node  (port 9001)
  יודע: IP של client + IP של Middle
  לא יודע: תוכן ההודעה, נמען סופי
"""
import asyncio, logging, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from relay_core import RelayServer, ENTRY_PORT

logging.basicConfig(level=logging.INFO,
    format="  %(asctime)s %(name)s %(message)s", datefmt="%H:%M:%S")

class EntryNode(RelayServer):
    def __init__(self):
        super().__init__("Entry-Alpha", "entry", ENTRY_PORT)

if __name__ == "__main__":
    asyncio.run(EntryNode().serve_forever())
