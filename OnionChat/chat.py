#!/usr/bin/env python3
"""
=============================================================================
  chat.py — OnionChat
=============================================================================
  הפעלה:
    טרמינל 1:  python relay.py
    טרמינל 2:  python chat.py
    טרמינל 3:  python chat.py

  כל משתמש מזין:
    - שם משתמש
    - פורט הקשבה שלו
    - כתובת הצד השני (IP:PORT)
=============================================================================
"""

import asyncio, json, os, sys, threading
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypto import (gen_x25519, derive_key, encrypt,
                    x_to_hex, x_from_hex, ed_from_hex, verify,
                    send_msg, recv_msg)

ENTRY  = ("127.0.0.1", 9001)
MIDDLE = ("127.0.0.1", 9002)
EXIT   = ("127.0.0.1", 9003)
RELAYS = [ENTRY, MIDDLE, EXIT]
NAMES  = ["Entry", "Middle", "Exit"]


# =============================================================================
#  InboxServer — מקבל הודעות נכנסות מה-Exit
# =============================================================================

class InboxServer:
    def __init__(self, username: str, port: int):
        self.username = username
        self.port     = port

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle, "0.0.0.0", self.port)

    async def _handle(self, reader, writer):
        try:
            raw = await recv_msg(reader)
            msg = json.loads(raw)

            if msg.get("type") == "MESSAGE":
                payload = msg["payload"]
                try:
                    # payload הוא hex של JSON
                    inner = json.loads(bytes.fromhex(payload).decode())
                    if isinstance(inner, str):
                        inner = json.loads(inner)
                    sender = inner.get("sender", "?")
                    text   = inner.get("text", "")
                    ts     = inner.get("time", datetime.now().strftime("%H:%M:%S"))
                except Exception as e:
                    sender, text, ts = "?", f"[error: {e}]", ""

                # שלח ACK ל-Exit
                await send_msg(writer, json.dumps({"type": "ACK"}).encode())

                # הצג הודעה (נקה שורת prompt)
                sys.stdout.write(f"\r  \033[92m{sender}\033[0m [{ts}]: {text}\n")
                sys.stdout.write(f"  [{self.username}] → ")
                sys.stdout.flush()

        except Exception:
            pass
        finally:
            try: writer.close(); await writer.wait_closed()
            except: pass


# =============================================================================
#  Send — בנה מעגל ושלח
# =============================================================================

async def build_circuit(circuit_id: str) -> list:
    """KEY_EXCHANGE עם 3 relay nodes. מחזיר [entry_key, middle_key, exit_key]."""
    keys = []
    for i, (host, port) in enumerate(RELAYS):
        # GET_INFO
        r, w = await asyncio.open_connection(host, port)
        await send_msg(w, json.dumps({"type": "GET_INFO"}).encode())
        info = json.loads(await recv_msg(r))
        w.close(); await w.wait_closed()

        # KEY_EXCHANGE
        cli_priv, cli_pub = gen_x25519()
        cli_hex = x_to_hex(cli_pub)

        r, w = await asyncio.open_connection(host, port)
        await send_msg(w, json.dumps({
            "type":       "KEY_EXCHANGE",
            "circuit_id": circuit_id,
            "client_pub": cli_hex,
        }).encode())
        ke = json.loads(await recv_msg(r))
        w.close(); await w.wait_closed()

        if ke.get("type") != "KEY_EXCHANGE_OK":
            raise ValueError(f"KEY_EXCHANGE נכשל עם {NAMES[i]}")

        # אמת Ed25519
        node_pub_bytes = bytes.fromhex(ke["node_pub"])
        ed_pub = ed_from_hex(info["ed25519_pub"])
        if not verify(ed_pub, bytes.fromhex(ke["signature"]),
                      node_pub_bytes + bytes.fromhex(cli_hex)):
            raise ValueError(f"⚠️  חתימת {NAMES[i]} לא תקינה — MITM?")

        keys.append(derive_key(cli_priv, x_from_hex(ke["node_pub"])))
    return keys


def wrap_onion(sender: str, text: str, circuit_id: str,
               keys: list, recipient_addr: str) -> bytes:
    """עוטף ב-3 שכבות AES-256-GCM."""
    content = json.dumps({
        "sender": sender,
        "text":   text,
        "time":   datetime.now().strftime("%H:%M:%S"),
    }).encode()

    # שכבה פנימית — exit → נמען אמיתי
    layer = json.dumps({
        "next_hop": f"deliver://{recipient_addr}",
        "payload":  content.hex(),
    }).encode()
    layer = encrypt(layer, keys[2])

    # שכבה אמצעית
    layer = encrypt(json.dumps({
        "next_hop": f"{EXIT[0]}:{EXIT[1]}",
        "payload":  layer.hex(),
    }).encode(), keys[1])

    # שכבה חיצונית
    layer = encrypt(json.dumps({
        "next_hop": f"{MIDDLE[0]}:{MIDDLE[1]}",
        "payload":  layer.hex(),
    }).encode(), keys[0])

    return layer


async def send_message(sender: str, text: str, recipient_addr: str) -> bool:
    circuit_id = os.urandom(8).hex()
    try:
        keys = await build_circuit(circuit_id)
    except Exception as e:
        sys.stdout.write(f"\r  ❌ {e}\n"); sys.stdout.flush()
        return False

    packet = wrap_onion(sender, text, circuit_id, keys, recipient_addr)

    try:
        r, w = await asyncio.open_connection(*ENTRY)
        await send_msg(w, json.dumps({
            "type":       "RELAY",
            "circuit_id": circuit_id,
            "payload":    packet.hex(),
        }).encode())
        resp = json.loads(await recv_msg(r))
        w.close(); await w.wait_closed()
    except Exception as e:
        sys.stdout.write(f"\r  ❌ שליחה: {e}\n"); sys.stdout.flush()
        return False

    return resp.get("type") == "DELIVERED"


# =============================================================================
#  Main
# =============================================================================

async def _send_and_print(username, text, peer_addr):
    ok = await send_message(username, text, peer_addr)
    ts = datetime.now().strftime("%H:%M:%S")
    if ok:
        sys.stdout.write(f"\r  \033[94m{username}\033[0m [{ts}]: {text}  ✓\n")
    else:
        sys.stdout.write(f"\r  ❌ לא נמסר\n")
    sys.stdout.write(f"  [{username}] → ")
    sys.stdout.flush()


async def main():
    print("""
  ╔══════════════════════════════════════════════╗
  ║         OnionChat 🧅                         ║
  ║   Onion Routing אמיתי — AES-256-GCM × 3     ║
  ╚══════════════════════════════════════════════╝
""")

    username = input("  שם משתמש: ").strip()
    my_port  = int(input("  פורט הקשבה שלך (למשל 6001): ").strip())

    # בדוק שה-relay עובד
    try:
        r, w = await asyncio.open_connection(*ENTRY)
        await send_msg(w, json.dumps({"type": "GET_INFO"}).encode())
        await recv_msg(r)
        w.close(); await w.wait_closed()
    except Exception:
        print("\n  ❌ relay לא זמין — הפעל קודם: python relay.py")
        return

    inbox = InboxServer(username, my_port)
    try:
        await inbox.start()
    except OSError as e:
        print(f"\n  ❌ לא ניתן להאזין על פורט {my_port}: {e}")
        return

    peer_addr = input(f"\n  כתובת הנמען (IP:PORT, למשל 127.0.0.1:6002): ").strip()

    print(f"""
  ✅ מאזין על פורט {my_port}
  📡 שולח ל-{peer_addr}
  🔒 Entry:9001 → Middle:9002 → Exit:9003

  הקלד הודעה + Enter    |    /quit לניתוק
  ─────────────────────────────────────────────
""")

    loop = asyncio.get_event_loop()

    def input_thread():
        while True:
            try:
                sys.stdout.write(f"  [{username}] → ")
                sys.stdout.flush()
                text = sys.stdin.readline()
                if not text:
                    break
                text = text.strip()
                if not text:
                    continue
                if text == "/quit":
                    os._exit(0)
                asyncio.run_coroutine_threadsafe(
                    _send_and_print(username, text, peer_addr), loop
                )
            except (EOFError, KeyboardInterrupt):
                os._exit(0)

    threading.Thread(target=input_thread, daemon=True).start()

    try:
        async with inbox._server:
            await inbox._server.serve_forever()
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n  להתראות! 👋")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n  להתראות! 👋")
