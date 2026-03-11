#!/usr/bin/env python3
"""
  node_exit.py — Exit Node  (port 9003)
  יודע: תוכן ההודעה + נמען  (לא המקור)
  רושם הודעות שנמסרו ומציג בטרמינל
"""
import asyncio, json, logging, sys, os
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from relay_core import RelayServer, EXIT_PORT, send_msg

logging.basicConfig(level=logging.INFO,
    format="  %(asctime)s %(name)s %(message)s", datefmt="%H:%M:%S")


class ExitNode(RelayServer):
    def __init__(self):
        super().__init__("Exit-Charlie", "exit", EXIT_PORT)
        self.delivered: list = []

    async def _on_deliver(
        self, circuit_id: str, payload_hex: str,
        destination: str, writer
    ) -> None:
        # parse inner payload
        try:
            raw = payload_hex
            # ייתכן string JSON ישיר
            if raw.startswith("{"):
                inner = json.loads(raw)
            else:
                inner = json.loads(bytes.fromhex(raw).decode())
            if isinstance(inner, str):
                inner = json.loads(inner)
            sender  = inner.get("sender", "?")
            text    = inner.get("text",   "")
            circuit = inner.get("circuit", circuit_id)
        except Exception as e:
            sender, text, circuit = "?", f"[parse error: {e}]", circuit_id

        ts = datetime.now().strftime("%H:%M:%S")
        print(f"\n  [{ts}] 📬 EXIT DELIVERY")
        print(f"  ├─ sender:  {sender}")
        print(f"  ├─ circuit: {circuit_id[:16]}...")
        print(f"  └─ text:    {text}\n")

        self.delivered.append({"time": ts, "sender": sender,
                                "text": text, "circuit": circuit_id})
        self.log.info(f"📬 {sender!r}: {text[:60]!r}")

        await send_msg(writer, json.dumps({
            "type":       "DELIVERED",
            "circuit_id": circuit_id,
            "payload":    payload_hex,
            "sender":     sender,
        }).encode())


if __name__ == "__main__":
    asyncio.run(ExitNode().serve_forever())
