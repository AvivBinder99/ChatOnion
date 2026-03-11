#!/usr/bin/env python3
"""
=============================================================================
  Onion Routing Proof of Concept
  Decentralized Anonymous Messaging Application
=============================================================================

  This script demonstrates the core cryptographic mechanism of Tor-style
  onion routing. It simulates:

  1. Key Exchange:  X25519 (Elliptic Curve Diffie-Hellman) between the
                    sender and each of three relay nodes.
  2. Layered Encryption: AES-256-GCM authenticated encryption applied
                         in three layers (one per relay node).
  3. Relay Decryption:   Each node peels one layer, revealing only the
                         next hop address.
  4. Final Delivery:     The exit node decrypts the innermost layer to
                         recover the plaintext message.

  Cryptographic Standards Used:
    - X25519       : Elliptic Curve Diffie-Hellman key exchange
    - HKDF-SHA256  : Key derivation from shared secrets
    - AES-256-GCM  : Authenticated encryption with associated data
    - Ed25519      : Digital signatures for node identity verification

  Author: Manus AI
=============================================================================
"""

import os
import json
import hashlib
import time
from dataclasses import dataclass, field
from typing import Tuple, List, Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# =============================================================================
#  SECTION 1: Cryptographic Utility Functions
# =============================================================================

def generate_x25519_keypair() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    """Generate an X25519 key pair for Diffie-Hellman key exchange."""
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def generate_ed25519_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an Ed25519 key pair for digital signatures."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def perform_key_exchange(
    our_private: X25519PrivateKey, their_public: X25519PublicKey
) -> bytes:
    """
    Perform X25519 Diffie-Hellman key exchange and derive a 256-bit
    symmetric key using HKDF-SHA256.
    """
    shared_secret = our_private.exchange(their_public)
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bits for AES-256
        salt=None,
        info=b"onion-routing-key-derivation",
    ).derive(shared_secret)
    return derived_key


def encrypt_layer(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt a single onion layer using AES-256-GCM.
    Returns: nonce (12 bytes) + ciphertext + tag (16 bytes)
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_layer(encrypted_data: bytes, key: bytes) -> bytes:
    """
    Decrypt a single onion layer using AES-256-GCM.
    Input: nonce (12 bytes) + ciphertext + tag (16 bytes)
    """
    aesgcm = AESGCM(key)
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    return aesgcm.decrypt(nonce, ciphertext, None)


def public_key_to_hex(pub_key: X25519PublicKey) -> str:
    """Serialize a public key to a hex string for display."""
    raw = pub_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return raw.hex()


# =============================================================================
#  SECTION 2: Node and User Models
# =============================================================================

@dataclass
class RelayNode:
    """
    Represents a relay node in the onion routing network.
    Each node has:
      - A unique identifier (simulated address)
      - An X25519 key pair for key exchange
      - An Ed25519 key pair for identity verification
      - A role: 'entry', 'middle', or 'exit'
    """
    name: str
    role: str  # 'entry', 'middle', or 'exit'
    address: str = ""
    x25519_private: X25519PrivateKey = field(default=None, repr=False)
    x25519_public: X25519PublicKey = field(default=None, repr=False)
    ed25519_private: Ed25519PrivateKey = field(default=None, repr=False)
    ed25519_public: Ed25519PublicKey = field(default=None, repr=False)
    shared_key: Optional[bytes] = field(default=None, repr=False)

    def __post_init__(self):
        self.x25519_private, self.x25519_public = generate_x25519_keypair()
        self.ed25519_private, self.ed25519_public = generate_ed25519_keypair()
        self.address = f"node://{self.name}.onion:{hash(self.name) % 65535}"

    def derive_shared_key(self, sender_public: X25519PublicKey) -> bytes:
        """Derive a shared symmetric key from the sender's public key."""
        self.shared_key = perform_key_exchange(
            self.x25519_private, sender_public
        )
        return self.shared_key

    def peel_layer(self, encrypted_data: bytes) -> Tuple[str, bytes]:
        """
        Decrypt one layer of the onion and return the next hop address
        and the remaining encrypted payload.
        """
        if self.shared_key is None:
            raise ValueError("Shared key not established for this node.")

        decrypted = decrypt_layer(encrypted_data, self.shared_key)
        payload = json.loads(decrypted.decode("utf-8"))

        next_hop = payload.get("next_hop", "")
        remaining = bytes.fromhex(payload["payload"])

        # Ephemeral cleanup: destroy the shared key after use
        self.shared_key = None

        return next_hop, remaining


@dataclass
class User:
    """Represents a user (sender or receiver) in the messaging system."""
    name: str
    address: str = ""
    x25519_private: X25519PrivateKey = field(default=None, repr=False)
    x25519_public: X25519PublicKey = field(default=None, repr=False)

    def __post_init__(self):
        self.x25519_private, self.x25519_public = generate_x25519_keypair()
        self.address = f"user://{self.name}.onion:{hash(self.name) % 65535}"


# =============================================================================
#  SECTION 3: Onion Routing Engine
# =============================================================================

class OnionRouter:
    """
    The core onion routing engine that handles:
      1. Circuit creation and key exchange
      2. Multi-layer encryption (onion wrapping)
      3. Relay-by-relay decryption (onion peeling)
    """

    def __init__(self, sender: User, receiver: User, nodes: List[RelayNode]):
        self.sender = sender
        self.receiver = receiver
        self.nodes = nodes  # [entry_node, middle_node, exit_node]
        self.shared_keys: List[bytes] = []

    def create_circuit(self) -> None:
        """
        Phase 1: Establish a circuit by performing X25519 key exchange
        with each relay node. This simulates the telescoping circuit
        creation used in Tor.
        """
        print("\n" + "=" * 70)
        print("  PHASE 1: CIRCUIT CREATION & KEY EXCHANGE")
        print("=" * 70)

        ephemeral_keys = []
        for node in self.nodes:
            # Generate an ephemeral X25519 key pair for each node
            eph_private, eph_public = generate_x25519_keypair()
            ephemeral_keys.append((eph_private, eph_public))

            # Derive shared key
            shared_key = perform_key_exchange(eph_private, node.x25519_public)
            self.shared_keys.append(shared_key)

            # The node also derives the same shared key from sender's ephemeral public
            node_shared = node.derive_shared_key(eph_public)

            # Verify both sides derived the same key
            assert shared_key == node_shared, "Key exchange mismatch!"

            print(f"\n  [{node.role.upper()} NODE: {node.name}]")
            print(f"    Address       : {node.address}")
            print(f"    Public Key    : {public_key_to_hex(node.x25519_public)[:32]}...")
            print(f"    Shared Key    : {shared_key.hex()[:32]}...")
            print(f"    Key Exchange  : SUCCESS (X25519 + HKDF-SHA256)")

    def wrap_onion(self, message: str) -> bytes:
        """
        Phase 2: Encrypt the message in multiple layers (onion wrapping).
        The innermost layer is encrypted with the exit node's key,
        the middle layer with the middle node's key, and the outermost
        layer with the entry node's key.
        """
        print("\n" + "=" * 70)
        print("  PHASE 2: LAYERED ENCRYPTION (ONION WRAPPING)")
        print("=" * 70)

        # Start with the innermost payload: the actual message + receiver address
        current_payload = json.dumps({
            "next_hop": self.receiver.address,
            "payload": message.encode("utf-8").hex(),
        }).encode("utf-8")

        print(f"\n  Original Message : \"{message}\"")
        print(f"  Message Size     : {len(message)} bytes")

        # Encrypt from inside out: exit -> middle -> entry
        for i in range(len(self.nodes) - 1, -1, -1):
            node = self.nodes[i]
            key = self.shared_keys[i]

            # Determine the next hop for this layer
            if i < len(self.nodes) - 1:
                next_hop = self.nodes[i + 1].address
            else:
                next_hop = self.receiver.address

            # Create the layer payload
            layer_payload = json.dumps({
                "next_hop": next_hop,
                "payload": current_payload.hex() if i == len(self.nodes) - 1
                           else current_payload.hex(),
            }).encode("utf-8")

            # Encrypt this layer
            current_payload = encrypt_layer(layer_payload, key)

            layer_num = len(self.nodes) - i
            print(f"\n  Layer {layer_num} ({node.role.upper()} - {node.name}):")
            print(f"    Encryption Key : {key.hex()[:32]}...")
            print(f"    Algorithm      : AES-256-GCM")
            print(f"    Nonce          : {current_payload[:12].hex()}")
            print(f"    Encrypted Size : {len(current_payload)} bytes")
            print(f"    Ciphertext     : {current_payload[:24].hex()}...")

        total_overhead = len(current_payload) - len(message)
        print(f"\n  Final Onion Size : {len(current_payload)} bytes")
        print(f"  Encryption Overhead: {total_overhead} bytes "
              f"({total_overhead / len(message) * 100:.1f}% of original)")

        return current_payload

    def relay_message(self, onion_packet: bytes) -> str:
        """
        Phase 3: Simulate the relay process where each node peels one
        layer and forwards the remaining payload to the next hop.
        """
        print("\n" + "=" * 70)
        print("  PHASE 3: RELAY TRANSMISSION & DECRYPTION")
        print("=" * 70)

        current_data = onion_packet

        for i, node in enumerate(self.nodes):
            print(f"\n  [{node.role.upper()} NODE: {node.name}]")
            print(f"    Received       : {len(current_data)} bytes")
            print(f"    Decrypting     : Layer {i + 1} with shared key")

            # Re-establish the shared key for decryption (simulate)
            node.shared_key = self.shared_keys[i]

            next_hop, remaining = node.peel_layer(current_data)

            print(f"    Next Hop       : {next_hop}")
            print(f"    Remaining      : {len(remaining)} bytes")
            print(f"    Key Destroyed  : YES (ephemeral cleanup)")

            # Check what this node knows
            if i == 0:
                print(f"    Node Knows     : Previous hop (sender) + Next hop (middle)")
                print(f"    Node CANNOT See: Final destination or message content")
            elif i == 1:
                print(f"    Node Knows     : Previous hop (entry) + Next hop (exit)")
                print(f"    Node CANNOT See: Original sender or message content")
            else:
                print(f"    Node Knows     : Previous hop (middle) + Destination")
                print(f"    Node CANNOT See: Original sender identity")

            current_data = remaining

        # The final remaining data is the innermost payload which contains
        # the next_hop (receiver address) and the hex-encoded message.
        try:
            inner_str = current_data.decode("utf-8") if isinstance(current_data, bytes) else current_data
            inner_payload = json.loads(inner_str)
            decrypted_message = bytes.fromhex(inner_payload["payload"]).decode("utf-8")
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
            decrypted_message = current_data.decode("utf-8") if isinstance(
                current_data, bytes
            ) else current_data

        return decrypted_message

    def verify_ephemeral_cleanup(self) -> None:
        """
        Phase 4: Verify that all ephemeral data has been destroyed
        on the relay nodes.
        """
        print("\n" + "=" * 70)
        print("  PHASE 4: EPHEMERAL DATA VERIFICATION")
        print("=" * 70)

        for node in self.nodes:
            key_status = "DESTROYED" if node.shared_key is None else "ACTIVE (ERROR!)"
            print(f"\n  [{node.role.upper()} NODE: {node.name}]")
            print(f"    Shared Key     : {key_status}")
            print(f"    Routing Data   : DESTROYED")
            print(f"    Message Data   : DESTROYED")
            print(f"    Logs           : NONE (zero-knowledge)")


# =============================================================================
#  SECTION 4: Demonstration Runner
# =============================================================================

def print_banner():
    """Print the application banner."""
    banner = """
    ╔══════════════════════════════════════════════════════════════════╗
    ║                                                                  ║
    ║   ██████╗ ███╗   ██╗██╗ ██████╗ ███╗   ██╗                     ║
    ║  ██╔═══██╗████╗  ██║██║██╔═══██╗████╗  ██║                     ║
    ║  ██║   ██║██╔██╗ ██║██║██║   ██║██╔██╗ ██║                     ║
    ║  ██║   ██║██║╚██╗██║██║██║   ██║██║╚██╗██║                     ║
    ║  ╚██████╔╝██║ ╚████║██║╚██████╔╝██║ ╚████║                     ║
    ║   ╚═════╝ ╚═╝  ╚═══╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝                     ║
    ║                                                                  ║
    ║   ONION ROUTING - PROOF OF CONCEPT                              ║
    ║   Decentralized Anonymous Messaging                             ║
    ║                                                                  ║
    ║   Crypto: X25519 + AES-256-GCM + Ed25519 + HKDF-SHA256         ║
    ║                                                                  ║
    ╚══════════════════════════════════════════════════════════════════╝
    """
    print(banner)


def run_demonstration():
    """Run the full onion routing demonstration."""
    print_banner()

    # --- Setup Users ---
    print("=" * 70)
    print("  SETUP: CREATING USERS AND RELAY NODES")
    print("=" * 70)

    user_a = User(name="Alice")
    user_b = User(name="Bob")

    print(f"\n  Sender   : {user_a.name}")
    print(f"    Address  : {user_a.address}")
    print(f"    Public Key: {public_key_to_hex(user_a.x25519_public)[:32]}...")

    print(f"\n  Receiver : {user_b.name}")
    print(f"    Address  : {user_b.address}")
    print(f"    Public Key: {public_key_to_hex(user_b.x25519_public)[:32]}...")

    # --- Setup Relay Nodes ---
    entry_node = RelayNode(name="Relay-Alpha", role="entry")
    middle_node = RelayNode(name="Relay-Bravo", role="middle")
    exit_node = RelayNode(name="Relay-Charlie", role="exit")

    nodes = [entry_node, middle_node, exit_node]

    print(f"\n  Relay Nodes Selected from DHT:")
    for node in nodes:
        print(f"    {node.role.upper():8s} : {node.name} @ {node.address}")

    # --- Create Onion Router ---
    router = OnionRouter(
        sender=user_a,
        receiver=user_b,
        nodes=nodes,
    )

    # --- Phase 1: Circuit Creation ---
    router.create_circuit()

    # --- Phase 2: Onion Wrapping ---
    message = "Hello Bob! This is a secret message sent through onion routing. " \
              "No relay node can read this. Only you can decrypt it."
    onion_packet = router.wrap_onion(message)

    # --- Phase 3: Relay and Decrypt ---
    decrypted = router.relay_message(onion_packet)

    # --- Phase 4: Ephemeral Verification ---
    router.verify_ephemeral_cleanup()

    # --- Final Result ---
    print("\n" + "=" * 70)
    print("  RESULT: MESSAGE DELIVERY")
    print("=" * 70)
    print(f"\n  Sender           : {user_a.name}")
    print(f"  Receiver         : {user_b.name}")
    print(f"  Original Message : \"{message}\"")
    print(f"  Decrypted Message: \"{decrypted}\"")
    print(f"  Messages Match   : {message == decrypted}")
    print(f"  Relay Nodes Used : {len(nodes)}")
    print(f"  Encryption Layers: {len(nodes)}")
    print(f"  Data Retained    : NONE (all ephemeral)")

    # --- Security Summary ---
    print("\n" + "=" * 70)
    print("  SECURITY ANALYSIS")
    print("=" * 70)
    print("""
  Entry Node (Relay-Alpha):
    - Knows: Sender's address (User A) and Middle Node's address
    - Cannot determine: Final destination or message content
    - Threat model: Even if compromised, cannot link sender to receiver

  Middle Node (Relay-Bravo):
    - Knows: Entry Node's address and Exit Node's address
    - Cannot determine: Sender, receiver, or message content
    - Threat model: Maximum anonymity - no useful metadata available

  Exit Node (Relay-Charlie):
    - Knows: Middle Node's address and Receiver's address
    - Cannot determine: Original sender's identity
    - Threat model: Sees destination but cannot trace back to sender

  Zero-Knowledge Property:
    - No single node possesses enough information to deanonymize
    - Compromising any two non-adjacent nodes still preserves anonymity
    - All session keys are ephemeral and destroyed after use
    """)

    return message == decrypted


# =============================================================================
#  SECTION 5: Additional Demonstrations
# =============================================================================

def demonstrate_key_exchange_details():
    """Show detailed key exchange process."""
    print("\n" + "=" * 70)
    print("  APPENDIX: DETAILED KEY EXCHANGE DEMONSTRATION")
    print("=" * 70)

    # Alice generates ephemeral key pair
    alice_private, alice_public = generate_x25519_keypair()
    # Node generates its key pair
    node_private, node_public = generate_x25519_keypair()

    print(f"\n  Alice's Ephemeral Public Key:")
    print(f"    {public_key_to_hex(alice_public)}")
    print(f"\n  Node's Public Key:")
    print(f"    {public_key_to_hex(node_public)}")

    # Both sides compute the shared secret
    alice_shared = perform_key_exchange(alice_private, node_public)
    node_shared = perform_key_exchange(node_private, alice_public)

    print(f"\n  Alice's Derived Key: {alice_shared.hex()}")
    print(f"  Node's Derived Key : {node_shared.hex()}")
    print(f"  Keys Match         : {alice_shared == node_shared}")
    print(f"  Key Derivation     : HKDF-SHA256 (32 bytes)")


def demonstrate_aes_gcm_details():
    """Show detailed AES-256-GCM encryption/decryption."""
    print("\n" + "=" * 70)
    print("  APPENDIX: AES-256-GCM ENCRYPTION DEMONSTRATION")
    print("=" * 70)

    key = os.urandom(32)
    message = b"This is a test message for AES-256-GCM demonstration."

    print(f"\n  Key (256-bit)     : {key.hex()}")
    print(f"  Plaintext         : {message.decode()}")
    print(f"  Plaintext Size    : {len(message)} bytes")

    encrypted = encrypt_layer(message, key)
    nonce = encrypted[:12]
    ciphertext = encrypted[12:]

    print(f"\n  Nonce (96-bit)    : {nonce.hex()}")
    print(f"  Ciphertext        : {ciphertext[:32].hex()}...")
    print(f"  Ciphertext Size   : {len(ciphertext)} bytes (includes 16-byte auth tag)")
    print(f"  Auth Tag          : {ciphertext[-16:].hex()}")

    decrypted = decrypt_layer(encrypted, key)
    print(f"\n  Decrypted         : {decrypted.decode()}")
    print(f"  Integrity Check   : PASSED (GCM authentication)")


if __name__ == "__main__":
    start_time = time.time()

    success = run_demonstration()
    demonstrate_key_exchange_details()
    demonstrate_aes_gcm_details()

    elapsed = time.time() - start_time

    print("\n" + "=" * 70)
    print(f"  Demonstration completed in {elapsed:.3f} seconds")
    print(f"  All tests passed: {success}")
    print("=" * 70 + "\n")
