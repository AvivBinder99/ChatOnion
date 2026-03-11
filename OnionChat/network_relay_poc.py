#!/usr/bin/env python3
"""
=============================================================================
  Network Relay PoC — Real TCP Onion Routing
  Decentralized Anonymous Messaging Application
=============================================================================

  Unlike the original onion_routing_poc.py which simulates encryption in a
  single process, this PoC runs actual TCP servers for each relay node and
  routes encrypted onion packets over the wire.

  What this demonstrates:
    1. Three relay nodes running as independent async TCP servers
    2. Telescoping circuit creation over the network (Tor-style)
    3. Real onion-wrapped messages transmitted hop-by-hop
    4. Each node only sees its own layer — verified by logging
    5. Ephemeral key destruction after relay

  Usage:
    python network_relay_poc.py

  All nodes run on localhost with different ports. In production these
  would be separate machines discovered via the DHT.

  Author: Extended from original Manus AI PoC
=============================================================================
"""

import asyncio
import json
import os
import struct
import time
import logging
from dataclasses import dataclass, field
from typing import Tuple, List, Dict, Optional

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
#  Logging
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="  %(asctime)s [%(name)-14s] %(message)s",
    datefmt="%H:%M:%S",
)

# =============================================================================
#  Crypto Primitives (shared with original PoC)
# =============================================================================

def generate_x25519_keypair() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key()

def generate_ed25519_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()

def derive_shared_key(our_priv: X25519PrivateKey, their_pub: X25519PublicKey) -> bytes:
    shared = our_priv.exchange(their_pub)
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=None, info=b"onion-routing-key-derivation",
    ).derive(shared)

def encrypt_layer(plaintext: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ct

def decrypt_layer(data: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(data[:12], data[12:], None)

def pub_to_bytes(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def pub_from_bytes(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)

def ed_pub_to_bytes(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def sign_data(priv: Ed25519PrivateKey, data: bytes) -> bytes:
    return priv.sign(data)

def verify_signature(pub: Ed25519PublicKey, sig: bytes, data: bytes) -> bool:
    try:
        pub.verify(sig, data)
        return True
    except Exception:
        return False


# =============================================================================
#  Framed TCP Protocol
# =============================================================================
# Messages are length-prefixed: [4-byte big-endian length][payload]

async def send_msg(writer: asyncio.StreamWriter, data: bytes):
    writer.write(struct.pack(">I", len(data)))
    writer.write(data)
    await writer.drain()

async def recv_msg(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = struct.unpack(">I", header)[0]
    return await reader.readexactly(length)


# =============================================================================
#  Relay Node Server
# =============================================================================

class RelayNodeServer:
    """
    An independent relay node that:
    - Listens on a TCP port
    - Accepts KEY_EXCHANGE messages to establish shared secrets
    - Accepts RELAY messages, peels one encryption layer, and forwards
      the remaining payload to the next hop
    - Destroys all keys and data after relay (ephemeral)
    """

    def __init__(self, name: str, role: str, host: str, port: int):
        self.name = name
        self.role = role
        self.host = host
        self.port = port
        self.log = logging.getLogger(name)

        # Identity keys (long-lived, used for node authentication)
        self.ed_priv, self.ed_pub = generate_ed25519_keypair()

        # Key exchange keys (one pair per circuit in production;
        # simplified here to one active circuit)
        self.x_priv, self.x_pub = generate_x25519_keypair()

        # Circuit state: maps circuit_id -> shared_key
        self.circuits: Dict[str, bytes] = {}

        self._server: Optional[asyncio.Server] = None

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_connection, self.host, self.port
        )
        self.log.info(f"Listening on {self.host}:{self.port} (role={self.role})")

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        peer = writer.get_extra_info("peername")
        self.log.info(f"Connection from {peer}")
        try:
            while True:
                try:
                    raw = await recv_msg(reader)
                except (asyncio.IncompleteReadError, ConnectionError):
                    break

                msg = json.loads(raw)
                msg_type = msg.get("type")

                if msg_type == "KEY_EXCHANGE":
                    await self._handle_key_exchange(msg, writer)
                elif msg_type == "RELAY":
                    await self._handle_relay(msg, writer)
                elif msg_type == "GET_INFO":
                    await self._handle_info(writer)
                else:
                    self.log.warning(f"Unknown message type: {msg_type}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def _handle_info(self, writer: asyncio.StreamWriter):
        """Return node's public keys and identity for circuit building."""
        info = {
            "type": "NODE_INFO",
            "name": self.name,
            "role": self.role,
            "x25519_pub": pub_to_bytes(self.x_pub).hex(),
            "ed25519_pub": ed_pub_to_bytes(self.ed_pub).hex(),
        }
        await send_msg(writer, json.dumps(info).encode())

    async def _handle_key_exchange(
        self, msg: dict, writer: asyncio.StreamWriter
    ):
        """
        Receive client's ephemeral X25519 public key, derive shared secret,
        sign our public key with Ed25519 for authentication.
        """
        circuit_id = msg["circuit_id"]
        client_pub_bytes = bytes.fromhex(msg["client_pub"])
        client_pub = pub_from_bytes(client_pub_bytes)

        # Derive shared key
        shared_key = derive_shared_key(self.x_priv, client_pub)
        self.circuits[circuit_id] = shared_key

        # Sign our public key to prove identity
        our_pub_bytes = pub_to_bytes(self.x_pub)
        signature = sign_data(self.ed_priv, our_pub_bytes + client_pub_bytes)

        response = {
            "type": "KEY_EXCHANGE_OK",
            "circuit_id": circuit_id,
            "node_pub": our_pub_bytes.hex(),
            "signature": signature.hex(),
        }
        await send_msg(writer, json.dumps(response).encode())
        self.log.info(
            f"Circuit {circuit_id[:8]}... key exchange complete "
            f"(shared_key={shared_key.hex()[:16]}...)"
        )

    async def _handle_relay(self, msg: dict, writer: asyncio.StreamWriter):
        """
        Peel one encryption layer and either forward to next hop or
        deliver to recipient.
        """
        circuit_id = msg["circuit_id"]
        onion_data = bytes.fromhex(msg["payload"])

        shared_key = self.circuits.get(circuit_id)
        if not shared_key:
            self.log.error(f"No key for circuit {circuit_id[:8]}...")
            return

        # Peel our layer
        try:
            decrypted = decrypt_layer(onion_data, shared_key)
        except Exception as e:
            self.log.error(f"Decryption failed: {e}")
            return

        inner = json.loads(decrypted)
        next_hop = inner["next_hop"]
        payload_hex = inner["payload"]

        self.log.info(
            f"Peeled layer for circuit {circuit_id[:8]}... → "
            f"next_hop={next_hop}, remaining={len(payload_hex)//2} bytes"
        )

        # Ephemeral cleanup: destroy circuit key
        del self.circuits[circuit_id]
        self.log.info(f"Circuit {circuit_id[:8]}... key DESTROYED")

        if next_hop.startswith("deliver://"):
            # We're the exit node — send delivery confirmation back
            response = {
                "type": "DELIVERED",
                "circuit_id": circuit_id,
                "payload": payload_hex,
                "delivered_to": next_hop,
            }
            await send_msg(writer, json.dumps(response).encode())
            self.log.info(f"Message delivered to {next_hop}")
        else:
            # Forward to next relay node
            host, port = next_hop.split(":")
            port = int(port)

            try:
                fwd_reader, fwd_writer = await asyncio.open_connection(host, port)
                fwd_msg = {
                    "type": "RELAY",
                    "circuit_id": circuit_id,
                    "payload": payload_hex,
                }
                await send_msg(fwd_writer, json.dumps(fwd_msg).encode())

                # Wait for response and relay it back
                resp_raw = await recv_msg(fwd_reader)
                await send_msg(writer, resp_raw)

                fwd_writer.close()
                await fwd_writer.wait_closed()
            except Exception as e:
                self.log.error(f"Forward to {next_hop} failed: {e}")


# =============================================================================
#  Client — Circuit Builder & Message Sender
# =============================================================================

class OnionClient:
    """
    The sender client that:
    1. Queries each relay for its public keys (GET_INFO)
    2. Performs telescoping key exchange with each node
    3. Wraps the message in onion layers
    4. Sends the onion packet to the entry node
    """

    def __init__(self, name: str):
        self.name = name
        self.log = logging.getLogger(f"Client-{name}")

    async def send_message(
        self,
        message: str,
        recipient_addr: str,
        relay_addrs: List[Tuple[str, int]],
    ) -> Optional[str]:
        """
        Send an onion-routed message through the given relay chain.

        Args:
            message: plaintext message
            recipient_addr: address string for the recipient
            relay_addrs: [(host, port), ...] for [entry, middle, exit]

        Returns:
            The delivered payload if successful, None otherwise.
        """
        circuit_id = os.urandom(16).hex()
        self.log.info(f"Building circuit {circuit_id[:8]}... through {len(relay_addrs)} relays")

        # Phase 1: Key exchange with each relay
        shared_keys = []
        node_infos = []

        for i, (host, port) in enumerate(relay_addrs):
            role = ["entry", "middle", "exit"][i]
            self.log.info(f"  Key exchange with {role} node at {host}:{port}")

            reader, writer = await asyncio.open_connection(host, port)

            # Get node info
            await send_msg(writer, json.dumps({"type": "GET_INFO"}).encode())
            info_raw = await recv_msg(reader)
            info = json.loads(info_raw)
            node_infos.append(info)

            # Generate ephemeral keypair for this node
            eph_priv, eph_pub = generate_x25519_keypair()
            node_pub = pub_from_bytes(bytes.fromhex(info["x25519_pub"]))

            # Send key exchange
            ke_msg = {
                "type": "KEY_EXCHANGE",
                "circuit_id": circuit_id,
                "client_pub": pub_to_bytes(eph_pub).hex(),
            }
            await send_msg(writer, json.dumps(ke_msg).encode())
            ke_resp_raw = await recv_msg(reader)
            ke_resp = json.loads(ke_resp_raw)

            # Verify Ed25519 signature
            ed_pub_bytes = bytes.fromhex(info["ed25519_pub"])
            ed_pub = Ed25519PublicKey.from_public_bytes(ed_pub_bytes)
            sig = bytes.fromhex(ke_resp["signature"])
            signed_data = bytes.fromhex(ke_resp["node_pub"]) + pub_to_bytes(eph_pub)

            if not verify_signature(ed_pub, sig, signed_data):
                self.log.error(f"Signature verification FAILED for {role} node!")
                writer.close()
                return None

            self.log.info(f"    Signature verified (Ed25519) ✓")

            # Derive shared key
            shared_key = derive_shared_key(eph_priv, node_pub)
            shared_keys.append(shared_key)
            self.log.info(
                f"    Shared key established: {shared_key.hex()[:16]}..."
            )

            writer.close()
            await writer.wait_closed()

        # Phase 2: Build the onion
        self.log.info(f"Wrapping message in {len(shared_keys)} encryption layers...")

        # Start with the raw message bytes — this is what the exit node delivers
        current_payload = message.encode()

        # Wrap from inside out: exit key, then middle, then entry
        for i in range(len(relay_addrs) - 1, -1, -1):
            if i == len(relay_addrs) - 1:
                # Exit node: next_hop is the recipient
                next_hop = recipient_addr
            else:
                next_hop_host, next_hop_port = relay_addrs[i + 1]
                next_hop = f"{next_hop_host}:{next_hop_port}"

            layer = json.dumps({
                "next_hop": next_hop,
                "payload": current_payload.hex(),
            }).encode()

            current_payload = encrypt_layer(layer, shared_keys[i])

            role = ["entry", "middle", "exit"][i]
            self.log.info(
                f"  Layer {len(relay_addrs) - i} ({role}): "
                f"{len(current_payload)} bytes"
            )

        # Phase 3: Send to entry node
        entry_host, entry_port = relay_addrs[0]
        self.log.info(f"Sending onion packet to entry node at {entry_host}:{entry_port}")

        reader, writer = await asyncio.open_connection(entry_host, entry_port)
        relay_msg = {
            "type": "RELAY",
            "circuit_id": circuit_id,
            "payload": current_payload.hex(),
        }
        await send_msg(writer, json.dumps(relay_msg).encode())

        # Wait for delivery confirmation
        resp_raw = await recv_msg(reader)
        resp = json.loads(resp_raw)

        writer.close()
        await writer.wait_closed()

        if resp.get("type") == "DELIVERED":
            delivered_msg = bytes.fromhex(resp["payload"]).decode()
            self.log.info(f"Message delivered! Decrypted: \"{delivered_msg}\"")
            return delivered_msg
        else:
            self.log.error(f"Delivery failed: {resp}")
            return None


# =============================================================================
#  Demo Runner
# =============================================================================

async def run_network_demo():
    print()
    print("=" * 72)
    print("  NETWORK RELAY PoC — Real TCP Onion Routing")
    print("  Each relay node is an independent TCP server")
    print("=" * 72)
    print()

    # Create three relay nodes on different ports
    entry  = RelayNodeServer("Entry-Alpha",   "entry",  "127.0.0.1", 9001)
    middle = RelayNodeServer("Middle-Bravo",  "middle", "127.0.0.1", 9002)
    exit_n = RelayNodeServer("Exit-Charlie",  "exit",   "127.0.0.1", 9003)

    # Start all servers
    await entry.start()
    await middle.start()
    await exit_n.start()

    # Give servers a moment to bind
    await asyncio.sleep(0.1)

    print()
    print("-" * 72)
    print("  Relay nodes running. Sending onion-routed message...")
    print("-" * 72)
    print()

    # Create a client and send a message
    client = OnionClient("Alice")
    message = (
        "Hello Bob! This message was routed through 3 independent TCP relay "
        "nodes. Each one only peeled its own encryption layer."
    )

    delivered = await client.send_message(
        message=message,
        recipient_addr="deliver://bob.onion:4242",
        relay_addrs=[
            ("127.0.0.1", 9001),  # entry
            ("127.0.0.1", 9002),  # middle
            ("127.0.0.1", 9003),  # exit
        ],
    )

    print()
    print("=" * 72)
    print("  RESULT")
    print("=" * 72)
    print(f"  Original:  \"{message}\"")
    print(f"  Delivered: \"{delivered}\"")
    print(f"  Match:     {message == delivered}")
    print()

    # Verify all circuit keys are destroyed
    print("  Ephemeral key verification:")
    for node in [entry, middle, exit_n]:
        has_keys = len(node.circuits) > 0
        status = "LEAKED (ERROR!)" if has_keys else "ALL DESTROYED ✓"
        print(f"    {node.name:20s} → {status}")

    print()
    print("=" * 72)
    print()

    # Cleanup
    await entry.stop()
    await middle.stop()
    await exit_n.stop()

    return message == delivered


# =============================================================================
#  Multi-message demo showing circuit reuse independence
# =============================================================================

async def run_multi_message_demo():
    print()
    print("=" * 72)
    print("  MULTI-MESSAGE DEMO — Independent Circuits")
    print("=" * 72)
    print()

    entry  = RelayNodeServer("Entry-Alpha",   "entry",  "127.0.0.1", 9011)
    middle = RelayNodeServer("Middle-Bravo",  "middle", "127.0.0.1", 9012)
    exit_n = RelayNodeServer("Exit-Charlie",  "exit",   "127.0.0.1", 9013)

    await entry.start()
    await middle.start()
    await exit_n.start()
    await asyncio.sleep(0.1)

    messages = [
        ("Alice", "Message 1: The eagle has landed."),
        ("Carol", "Message 2: Meet at the usual place."),
        ("Dave",  "Message 3: Operation successful."),
    ]

    relays = [
        ("127.0.0.1", 9011),
        ("127.0.0.1", 9012),
        ("127.0.0.1", 9013),
    ]

    results = []
    for sender_name, msg in messages:
        # Each relay needs fresh key exchange keys per circuit
        # In production, nodes would have per-circuit ephemeral keys.
        # For this demo, we regenerate the node's X25519 keys between messages.
        for node in [entry, middle, exit_n]:
            node.x_priv, node.x_pub = generate_x25519_keypair()

        client = OnionClient(sender_name)
        delivered = await client.send_message(
            message=msg,
            recipient_addr=f"deliver://bob.onion:4242",
            relay_addrs=relays,
        )
        results.append((msg, delivered, msg == delivered))
        print()

    print("=" * 72)
    print("  MULTI-MESSAGE RESULTS")
    print("=" * 72)
    for original, delivered, match in results:
        status = "✓" if match else "✗"
        print(f"  [{status}] \"{original[:50]}...\"")
    print(f"\n  All passed: {all(m for _, _, m in results)}")
    print("=" * 72)

    await entry.stop()
    await middle.stop()
    await exit_n.stop()

    return all(m for _, _, m in results)


# =============================================================================
#  Entry point
# =============================================================================

if __name__ == "__main__":
    start = time.time()

    print("\n" + "█" * 72)
    print("█  OnionChat — Network Relay Proof of Concept")
    print("█  Real TCP servers • Real onion encryption • Real relay forwarding")
    print("█" * 72)

    ok1 = asyncio.run(run_network_demo())
    ok2 = asyncio.run(run_multi_message_demo())

    elapsed = time.time() - start
    print(f"\n  Total time: {elapsed:.3f}s")
    print(f"  All tests passed: {ok1 and ok2}")
    print()
