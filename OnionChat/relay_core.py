#!/usr/bin/env python3
"""
=============================================================================
  relay_core.py — קוד משותף לכל צמתי ה-Relay
=============================================================================
  מכיל:
    - פרימיטיבים קריפטוגרפיים (X25519, AES-256-GCM, Ed25519, HKDF)
    - TCP framing protocol (length-prefixed)
    - מחלקת RelayServer הבסיסית שכל node יורש ממנה

  env vars (לשימוש ב-Docker):
    LISTEN_HOST   — כתובת הקשבה  (ברירת מחדל: 0.0.0.0)
    ENTRY_HOST    — כתובת Entry  (ברירת מחדל: 127.0.0.1)
    MIDDLE_HOST   — כתובת Middle (ברירת מחדל: 127.0.0.1)
    EXIT_HOST     — כתובת Exit   (ברירת מחדל: 127.0.0.1)
=============================================================================
"""

import asyncio
import json
import logging
import os
import struct
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# =============================================================================
#  הגדרות גלובליות
# =============================================================================

MAX_MSG_BYTES = 64 * 1024
HKDF_INFO     = b"onion-routing-key-derivation"

ENTRY_PORT  = 9001
MIDDLE_PORT = 9002
EXIT_PORT   = 9003

# env vars — מאפשרים override ב-Docker
LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0")
ENTRY_ADDR  = (os.getenv("ENTRY_HOST",  "127.0.0.1"), ENTRY_PORT)
MIDDLE_ADDR = (os.getenv("MIDDLE_HOST", "127.0.0.1"), MIDDLE_PORT)
EXIT_ADDR   = (os.getenv("EXIT_HOST",   "127.0.0.1"), EXIT_PORT)


# =============================================================================
#  פרימיטיבים קריפטוגרפיים
# =============================================================================

def gen_x25519() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key()


def gen_ed25519() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def derive_key(our_priv: X25519PrivateKey, their_pub: X25519PublicKey) -> bytes:
    """X25519 ECDH → HKDF-SHA256 → 32 bytes AES key."""
    shared = our_priv.exchange(their_pub)
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=None, info=HKDF_INFO,
    ).derive(shared)


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """AES-256-GCM — nonce(12B) + ciphertext + tag(16B)."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(data: bytes, key: bytes) -> bytes:
    """AES-256-GCM decrypt. זורק InvalidTag אם הנתונים פגומים."""
    return AESGCM(key).decrypt(data[:12], data[12:], None)


def pub_to_hex(pub: X25519PublicKey) -> str:
    return pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def ed_pub_to_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def sign(priv: Ed25519PrivateKey, data: bytes) -> bytes:
    return priv.sign(data)


def verify(pub: Ed25519PublicKey, sig: bytes, data: bytes) -> bool:
    try:
        pub.verify(sig, data)
        return True
    except Exception:
        return False


# =============================================================================
#  TCP Framing
# =============================================================================

async def send_msg(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


async def recv_msg(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = struct.unpack(">I", header)[0]
    if length > MAX_MSG_BYTES:
        raise ValueError(f"הודעה גדולה מדי: {length}B")
    return await reader.readexactly(length)


# =============================================================================
#  RelayServer — מחלקת בסיס
# =============================================================================

class RelayServer:
    """
    שרת Relay בסיסי. Entry / Middle / Exit יורשים ממנו.
    מטפל ב: GET_INFO, KEY_EXCHANGE, RELAY
    """

    def __init__(self, name: str, role: str, port: int):
        self.name = name
        self.role = role
        self.host = LISTEN_HOST
        self.port = port
        self.log  = logging.getLogger(f"[{name}]")

        self.ed_priv, self.ed_pub = gen_ed25519()
        self.x_priv,  self.x_pub  = gen_x25519()
        self.circuits: Dict[str, bytes] = {}
        self._server: Optional[asyncio.Server] = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_connection, self.host, self.port
        )
        self.log.info(f"מאזין על {self.host}:{self.port}  role={self.role}")

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def serve_forever(self) -> None:
        await self.start()
        print(f"""
  ╔══════════════════════════════════════════╗
  ║  OnionChat Node: {self.name:<22}  ║
  ║  Role:  {self.role:<32}  ║
  ║  Port:  {self.port:<32}  ║
  ╚══════════════════════════════════════════╝""")
        try:
            async with self._server:
                await self._server.serve_forever()
        except (KeyboardInterrupt, asyncio.CancelledError):
            print(f"\n  {self.name} נעצר.")

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        self.log.info(f"חיבור מ-{peer[0]}:{peer[1]}")
        try:
            while True:
                try:
                    raw = await recv_msg(reader)
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                except ValueError as e:
                    self.log.warning(f"framing: {e}")
                    break
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue

                msg_type = msg.get("type", "")
                if msg_type == "GET_INFO":
                    await self._handle_get_info(writer)
                elif msg_type == "KEY_EXCHANGE":
                    await self._handle_key_exchange(msg, writer)
                elif msg_type == "RELAY":
                    await self._handle_relay(msg, writer)
                else:
                    await send_msg(writer, json.dumps({
                        "type": "ERROR", "reason": f"UNKNOWN:{msg_type}"
                    }).encode())
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_get_info(self, writer: asyncio.StreamWriter) -> None:
        await send_msg(writer, json.dumps({
            "type":        "NODE_INFO",
            "name":        self.name,
            "role":        self.role,
            "x25519_pub":  pub_to_hex(self.x_pub),
            "ed25519_pub": ed_pub_to_hex(self.ed_pub),
        }).encode())

    async def _handle_key_exchange(
        self, msg: dict, writer: asyncio.StreamWriter
    ) -> None:
        circuit_id       = msg["circuit_id"]
        client_pub_bytes = bytes.fromhex(msg["client_pub"])
        client_pub       = X25519PublicKey.from_public_bytes(client_pub_bytes)

        shared_key = derive_key(self.x_priv, client_pub)
        self.circuits[circuit_id] = shared_key

        our_pub_bytes = bytes.fromhex(pub_to_hex(self.x_pub))
        signature     = sign(self.ed_priv, our_pub_bytes + client_pub_bytes)

        await send_msg(writer, json.dumps({
            "type":       "KEY_EXCHANGE_OK",
            "circuit_id": circuit_id,
            "node_pub":   our_pub_bytes.hex(),
            "signature":  signature.hex(),
        }).encode())
        self.log.info(f"KEY_EXCHANGE circuit={circuit_id[:8]}... key={shared_key.hex()[:12]}...")

    async def _handle_relay(
        self, msg: dict, writer: asyncio.StreamWriter
    ) -> None:
        circuit_id = msg["circuit_id"]
        onion_data  = bytes.fromhex(msg["payload"])

        shared_key = self.circuits.get(circuit_id)
        if not shared_key:
            self.log.error(f"circuit לא נמצא: {circuit_id[:8]}...")
            await send_msg(writer, json.dumps({
                "type": "ERROR", "reason": "UNKNOWN_CIRCUIT"
            }).encode())
            return

        try:
            decrypted = decrypt(onion_data, shared_key)
        except Exception as e:
            self.log.error(f"פענוח נכשל: {e}")
            await send_msg(writer, json.dumps({
                "type": "ERROR", "reason": "DECRYPT_FAILED"
            }).encode())
            return

        # השמד מפתח מיד — forward secrecy
        del self.circuits[circuit_id]
        self.log.info(f"🔑 מפתח {circuit_id[:8]}... הושמד")

        inner      = json.loads(decrypted)
        next_hop   = inner["next_hop"]
        payload_hex = inner["payload"]

        self.log.info(f"RELAY {circuit_id[:8]}... → {next_hop}  {len(payload_hex)//2}B")

        if next_hop.startswith("deliver://"):
            await self._on_deliver(circuit_id, payload_hex, next_hop, writer)
        else:
            await self._forward(circuit_id, payload_hex, next_hop, writer)

    async def _on_deliver(
        self, circuit_id: str, payload_hex: str,
        destination: str, writer: asyncio.StreamWriter,
    ) -> None:
        """ברירת מחדל: שלח DELIVERED. Exit יעקוף זאת."""
        await send_msg(writer, json.dumps({
            "type":       "DELIVERED",
            "circuit_id": circuit_id,
            "payload":    payload_hex,
        }).encode())

    async def _forward(
        self, circuit_id: str, payload_hex: str,
        next_hop: str, writer: asyncio.StreamWriter,
    ) -> None:
        try:
            host, port_str = next_hop.rsplit(":", 1)
            port = int(port_str)
        except ValueError:
            self.log.error(f"next_hop לא תקין: {next_hop!r}")
            return
        try:
            fwd_r, fwd_w = await asyncio.open_connection(host, port)
            await send_msg(fwd_w, json.dumps({
                "type":       "RELAY",
                "circuit_id": circuit_id,
                "payload":    payload_hex,
            }).encode())
            resp_raw = await recv_msg(fwd_r)
            await send_msg(writer, resp_raw)
            fwd_w.close()
            await fwd_w.wait_closed()
            self.log.info(f"→ {next_hop} ✓")
        except ConnectionRefusedError:
            self.log.error(f"צומת {next_hop} לא זמין")
            await send_msg(writer, json.dumps({
                "type": "ERROR", "reason": f"NODE_UNREACHABLE:{next_hop}"
            }).encode())
        except OSError as e:
            self.log.error(f"שגיאת רשת → {next_hop}: {e}")
