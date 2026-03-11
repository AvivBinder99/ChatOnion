#!/usr/bin/env python3
"""crypto.py — X25519 + AES-256-GCM + Ed25519 + TCP framing"""
import os, struct, asyncio
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def gen_x25519():
    p = X25519PrivateKey.generate(); return p, p.public_key()

def gen_ed25519():
    p = Ed25519PrivateKey.generate(); return p, p.public_key()

def derive_key(our_priv, their_pub):
    shared = our_priv.exchange(their_pub)
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=b"onion-key").derive(shared)

def encrypt(pt: bytes, key: bytes) -> bytes:
    n = os.urandom(12); return n + AESGCM(key).encrypt(n, pt, None)

def decrypt(data: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(data[:12], data[12:], None)

def sign(priv, data: bytes) -> bytes: return priv.sign(data)

def verify(pub, sig: bytes, data: bytes) -> bool:
    try: pub.verify(sig, data); return True
    except: return False

def x_to_hex(pub) -> str:
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw).hex()

def ed_to_hex(pub) -> str:
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw).hex()

def x_from_hex(h: str): return X25519PublicKey.from_public_bytes(bytes.fromhex(h))
def ed_from_hex(h: str): return Ed25519PublicKey.from_public_bytes(bytes.fromhex(h))

MAX_MSG = 256 * 1024

async def send_msg(w, data: bytes):
    w.write(struct.pack(">I", len(data)) + data); await w.drain()

async def recv_msg(r) -> bytes:
    h = await r.readexactly(4)
    n = struct.unpack(">I", h)[0]
    if n > MAX_MSG: raise ValueError(f"הודעה גדולה מדי: {n}B")
    return await r.readexactly(n)

# Aliases for relay_node.py and chat.py compatibility
def x_pub_to_hex(pub) -> str:   return x_to_hex(pub)
def ed_pub_to_hex(pub) -> str:  return ed_to_hex(pub)
def x_pub_to_bytes(pub) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def x_pub_from_bytes(raw: bytes): return X25519PublicKey.from_public_bytes(raw)
def ed_pub_from_bytes(raw: bytes): return Ed25519PublicKey.from_public_bytes(raw)
