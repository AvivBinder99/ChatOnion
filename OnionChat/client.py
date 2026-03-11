#!/usr/bin/env python3
"""
=============================================================================
  client.py — OnionChat CLI Client
=============================================================================
  לקוח אינטרקטיבי שבונה מעגל Onion אמיתי דרך 3 שרתים.

  הפעלה:
    python client.py [username]
    python client.py Alice

  env vars (Docker):
    ENTRY_HOST, MIDDLE_HOST, EXIT_HOST
=============================================================================
"""

import asyncio
import json
import logging
import os
import sys
from datetime import datetime
from typing import List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from relay_core import (
    gen_x25519, derive_key, encrypt, pub_to_hex,
    send_msg, recv_msg,
    ENTRY_ADDR, MIDDLE_ADDR, EXIT_ADDR,
)
from dht_service import build_dht_network, get_dht_stats
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

logging.basicConfig(
    level=logging.INFO,
    format="  %(asctime)s [Client] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("client")

NODES = [
    {"name": "Entry-Alpha",  "addr": ENTRY_ADDR,  "role": "entry"},
    {"name": "Middle-Bravo", "addr": MIDDLE_ADDR, "role": "middle"},
    {"name": "Exit-Charlie", "addr": EXIT_ADDR,   "role": "exit"},
]


# ── DHT ────────────────────────────────────────────────────────────────────

def init_dht():
    relay_configs = [
        {"name": n["name"], "host": n["addr"][0], "port": n["addr"][1]}
        for n in NODES
    ]
    dht_nodes, client_dht = build_dht_network(relay_configs)
    stats = get_dht_stats(dht_nodes, client_dht)
    log.info(
        f"DHT: {stats['network_size']} nodes, "
        f"{stats['routing_table_size']} routing peers"
    )
    return client_dht


# ── Key Exchange ────────────────────────────────────────────────────────────

async def get_info(host: str, port: int) -> dict:
    r, w = await asyncio.open_connection(host, port)
    try:
        await send_msg(w, json.dumps({"type": "GET_INFO"}).encode())
        return json.loads(await recv_msg(r))
    finally:
        w.close(); await w.wait_closed()


async def key_exchange(host: str, port: int,
                       x25519_pub_hex: str, ed25519_pub_hex: str,
                       circuit_id: str) -> bytes:
    cli_priv, cli_pub = gen_x25519()
    cli_pub_hex = pub_to_hex(cli_pub)

    r, w = await asyncio.open_connection(host, port)
    try:
        await send_msg(w, json.dumps({
            "type": "KEY_EXCHANGE", "circuit_id": circuit_id,
            "client_pub": cli_pub_hex,
        }).encode())
        resp = json.loads(await recv_msg(r))
    finally:
        w.close(); await w.wait_closed()

    if resp.get("type") != "KEY_EXCHANGE_OK":
        raise ValueError(f"KEY_EXCHANGE נכשל: {resp}")

    node_pub_bytes = bytes.fromhex(resp["node_pub"])
    ed_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ed25519_pub_hex))
    try:
        ed_pub.verify(
            bytes.fromhex(resp["signature"]),
            node_pub_bytes + bytes.fromhex(cli_pub_hex)
        )
        log.info("  ✓ Ed25519 אומת")
    except Exception:
        raise ValueError("❌ חתימת Ed25519 לא תקינה — MITM?")

    node_pub   = X25519PublicKey.from_public_bytes(node_pub_bytes)
    shared_key = derive_key(cli_priv, node_pub)
    log.info(f"  🔑 key={shared_key.hex()[:12]}...")
    return shared_key


async def build_circuit(circuit_id: str) -> List[bytes]:
    log.info(f"בונה מעגל {circuit_id[:12]}...")
    keys = []
    for node in NODES:
        host, port = node["addr"]
        log.info(f"  ← {node['name']}")
        info = await get_info(host, port)
        key  = await key_exchange(host, port,
                                  info["x25519_pub"], info["ed25519_pub"],
                                  circuit_id)
        keys.append(key)
        log.info(f"  ✓ {node['name']} מוכן")
    return keys


# ── Onion Wrapping ──────────────────────────────────────────────────────────

def wrap_onion(text: str, sender: str,
               circuit_id: str, keys: List[bytes]) -> bytes:
    inner = json.dumps({
        "sender": sender, "text": text,
        "circuit": circuit_id,
        "time": datetime.now().strftime("%H:%M:%S"),
    })
    layer0 = json.dumps({
        "next_hop": "deliver://recipient.onion",
        "payload": inner,
    }).encode()
    layer0 = encrypt(layer0, keys[2])

    layer1 = json.dumps({
        "next_hop": f"{EXIT_ADDR[0]}:{EXIT_ADDR[1]}",
        "payload": layer0.hex(),
    }).encode()
    layer1 = encrypt(layer1, keys[1])

    layer2 = json.dumps({
        "next_hop": f"{MIDDLE_ADDR[0]}:{MIDDLE_ADDR[1]}",
        "payload": layer1.hex(),
    }).encode()
    return encrypt(layer2, keys[0])


# ── Send ────────────────────────────────────────────────────────────────────

async def send_message(text: str, sender: str,
                       keys: List[bytes], circuit_id: str) -> dict:
    packet = wrap_onion(text, sender, circuit_id, keys)
    log.info(f"שולח {len(packet)}B ל-Entry...")

    r, w = await asyncio.open_connection(*ENTRY_ADDR)
    try:
        await send_msg(w, json.dumps({
            "type": "RELAY", "circuit_id": circuit_id,
            "payload": packet.hex(),
        }).encode())
        resp = json.loads(await recv_msg(r))
    finally:
        w.close(); await w.wait_closed()

    if resp.get("type") == "DELIVERED":
        return resp
    raise ValueError(f"שגיאה: {resp.get('reason', resp.get('type'))}")


# ── Interactive Chat ────────────────────────────────────────────────────────

async def chat_loop(username: str) -> None:
    print(f"""
  ╔══════════════════════════════════════════╗
  ║  OnionChat CLI  🧅                       ║
  ║  משתמש: {username:<32}║
  ║  Entry:{ENTRY_ADDR[1]}  Middle:{MIDDLE_ADDR[1]}  Exit:{EXIT_ADDR[1]}       ║
  ║  /quit | /newcircuit                     ║
  ╚══════════════════════════════════════════╝
""")

    # DHT init
    log.info("מאתחל DHT...")
    init_dht()

    print("  ⏳ בונה מעגל Onion...")
    try:
        circuit_id = os.urandom(8).hex()
        keys = await build_circuit(circuit_id)
        print(f"  ✅ מוכן!  circuit={circuit_id}\n")
    except ConnectionRefusedError:
        print("\n  ❌ לא ניתן להתחבר — ודא שה-nodes פועלים:")
        print("     python node_entry.py / node_middle.py / node_exit.py\n")
        return
    except ValueError as e:
        print(f"\n  ❌ {e}\n"); return

    while True:
        try:
            text = input(f"  [{username}] → ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); break

        if not text:
            continue
        if text == "/quit":
            break
        elif text == "/newcircuit":
            print("  ⏳ מעגל חדש...")
            try:
                circuit_id = os.urandom(8).hex()
                keys = await build_circuit(circuit_id)
                print(f"  ✅ circuit={circuit_id}\n")
            except Exception as e:
                print(f"  ❌ {e}\n")
        else:
            try:
                cid  = os.urandom(8).hex()
                keys = await build_circuit(cid)
                await send_message(text, username, keys, cid)
                print("  ✅ נמסר\n")
            except Exception as e:
                print(f"  ❌ {e}\n")

    print("  להתראות! 👋")


if __name__ == "__main__":
    username = (sys.argv[1] if len(sys.argv) > 1
                else input("  שם משתמש: ").strip() or "User")
    asyncio.run(chat_loop(username))
