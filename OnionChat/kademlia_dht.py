#!/usr/bin/env python3
"""
=============================================================================
  Kademlia-Style DHT — Decentralized Node Discovery
  Decentralized Anonymous Messaging Application
=============================================================================

  Implements a simplified Kademlia Distributed Hash Table for relay node
  discovery. In production, this is how clients find Entry/Middle/Exit
  nodes without any central directory.

  What this demonstrates:
    1. XOR-based distance metric for node proximity
    2. k-bucket routing table with k=3 (configurable)
    3. Node lookup via iterative closest-node queries
    4. STORE/FIND_VALUE for publishing and discovering relay nodes
    5. Node joining and bootstrap from known seed nodes
    6. Random node selection for circuit building

  This is a local simulation — all nodes run in-process. In production,
  each node would be a separate networked process using the relay PoC's
  TCP protocol.

  Usage:
    python kademlia_dht.py

=============================================================================
"""

import os
import hashlib
import random
import time
import bisect
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Set
from collections import OrderedDict


# =============================================================================
#  Constants
# =============================================================================

ID_BITS = 160          # SHA-1 sized IDs (160-bit), same as Kademlia spec
K = 3                  # Replication factor / bucket size
ALPHA = 3              # Concurrency parameter for lookups
KEY_SPACE = 2 ** ID_BITS


# =============================================================================
#  Node Identity
# =============================================================================

@dataclass
class NodeInfo:
    """Public identity of a node in the network."""
    node_id: int
    address: str          # host:port
    role: str             # "relay" (can be entry/middle/exit)
    x25519_pub_hex: str   # Public key for key exchange
    ed25519_pub_hex: str  # Public key for identity verification

    def __hash__(self):
        return hash(self.node_id)

    def __eq__(self, other):
        return isinstance(other, NodeInfo) and self.node_id == other.node_id

    def id_hex(self) -> str:
        return f"{self.node_id:040x}"


def generate_node_id(address: str) -> int:
    """Generate a 160-bit node ID from address using SHA-1."""
    return int(hashlib.sha1(address.encode()).hexdigest(), 16)


def xor_distance(a: int, b: int) -> int:
    """XOR distance metric — the core of Kademlia routing."""
    return a ^ b


def bit_length(n: int) -> int:
    """Number of bits needed to represent n (0 → 0)."""
    return n.bit_length() if n > 0 else 0


# =============================================================================
#  K-Bucket
# =============================================================================

class KBucket:
    """
    A single k-bucket holding up to K nodes.
    Nodes are ordered by last-seen time (most recent at the end).
    """

    def __init__(self, range_lower: int, range_upper: int, k: int = K):
        self.range_lower = range_lower
        self.range_upper = range_upper
        self.k = k
        self.nodes: OrderedDict[int, NodeInfo] = OrderedDict()

    def covers(self, node_id: int) -> bool:
        return self.range_lower <= node_id < self.range_upper

    def is_full(self) -> bool:
        return len(self.nodes) >= self.k

    def add_node(self, node: NodeInfo) -> bool:
        """
        Add or refresh a node. Returns True if added/refreshed.
        If bucket is full and node is new, returns False (would need
        to ping least-recently-seen in production).
        """
        if node.node_id in self.nodes:
            # Move to end (most recently seen)
            self.nodes.move_to_end(node.node_id)
            return True
        elif not self.is_full():
            self.nodes[node.node_id] = node
            return True
        return False

    def remove_node(self, node_id: int):
        self.nodes.pop(node_id, None)

    def get_nodes(self) -> List[NodeInfo]:
        return list(self.nodes.values())

    def __len__(self):
        return len(self.nodes)

    def __repr__(self):
        return f"KBucket([{self.range_lower:040x}, {self.range_upper:040x}), {len(self)} nodes)"


# =============================================================================
#  Routing Table
# =============================================================================

class RoutingTable:
    """
    Kademlia routing table with 160 k-buckets.
    Each bucket covers a specific range of XOR distances from our node.
    """

    def __init__(self, own_id: int, k: int = K):
        self.own_id = own_id
        self.k = k
        # Start with a single bucket covering the entire key space
        self.buckets: List[KBucket] = [
            KBucket(0, KEY_SPACE, k)
        ]

    def _bucket_for(self, node_id: int) -> KBucket:
        """Find the bucket responsible for the given node ID."""
        for bucket in self.buckets:
            if bucket.covers(node_id):
                return bucket
        raise RuntimeError(f"No bucket found for {node_id:040x}")

    def _split_bucket(self, bucket: KBucket):
        """Split a full bucket that covers our own ID."""
        midpoint = (bucket.range_lower + bucket.range_upper) // 2
        lower = KBucket(bucket.range_lower, midpoint, self.k)
        upper = KBucket(midpoint, bucket.range_upper, self.k)

        for node in bucket.get_nodes():
            target = lower if lower.covers(node.node_id) else upper
            target.add_node(node)

        idx = self.buckets.index(bucket)
        self.buckets[idx:idx + 1] = [lower, upper]

    def add_node(self, node: NodeInfo) -> bool:
        """Add a node to the routing table."""
        if node.node_id == self.own_id:
            return False

        bucket = self._bucket_for(node.node_id)
        if bucket.add_node(node):
            return True

        # Bucket is full — split if it covers our own ID
        if bucket.covers(self.own_id) and len(self.buckets) < ID_BITS:
            self._split_bucket(bucket)
            return self.add_node(node)

        return False

    def find_closest(self, target_id: int, count: int = K) -> List[NodeInfo]:
        """Find the `count` closest nodes to `target_id` by XOR distance."""
        all_nodes = []
        for bucket in self.buckets:
            all_nodes.extend(bucket.get_nodes())

        all_nodes.sort(key=lambda n: xor_distance(n.node_id, target_id))
        return all_nodes[:count]

    def get_all_nodes(self) -> List[NodeInfo]:
        nodes = []
        for bucket in self.buckets:
            nodes.extend(bucket.get_nodes())
        return nodes

    @property
    def node_count(self) -> int:
        return sum(len(b) for b in self.buckets)

    def stats(self) -> str:
        non_empty = [b for b in self.buckets if len(b) > 0]
        return (
            f"RoutingTable(own={self.own_id:040x}, "
            f"buckets={len(self.buckets)}, "
            f"non_empty={len(non_empty)}, "
            f"nodes={self.node_count})"
        )


# =============================================================================
#  DHT Node (local simulation)
# =============================================================================

class DHTNode:
    """
    A single node in the Kademlia DHT network.
    Maintains a routing table and a local key-value store.
    """

    # Shared network reference for simulation (in production this would be TCP)
    _network: Dict[int, 'DHTNode'] = {}

    def __init__(self, address: str, role: str = "relay"):
        self.node_id = generate_node_id(address)
        self.address = address
        self.role = role
        self.x25519_pub_hex = os.urandom(32).hex()  # Simulated
        self.ed25519_pub_hex = os.urandom(32).hex()  # Simulated

        self.routing_table = RoutingTable(self.node_id)
        self.storage: Dict[int, List[NodeInfo]] = {}  # key → list of values

        # Register in the simulated network
        DHTNode._network[self.node_id] = self

    @property
    def info(self) -> NodeInfo:
        return NodeInfo(
            node_id=self.node_id,
            address=self.address,
            role=self.role,
            x25519_pub_hex=self.x25519_pub_hex,
            ed25519_pub_hex=self.ed25519_pub_hex,
        )

    # -- RPC handlers (simulated as direct method calls) --

    def rpc_ping(self, sender: NodeInfo) -> bool:
        """Handle a PING request. Update routing table with sender."""
        self.routing_table.add_node(sender)
        return True

    def rpc_find_node(self, sender: NodeInfo, target_id: int) -> List[NodeInfo]:
        """Handle FIND_NODE: return our closest nodes to the target."""
        self.routing_table.add_node(sender)
        return self.routing_table.find_closest(target_id, K)

    def rpc_store(self, sender: NodeInfo, key: int, value: NodeInfo):
        """Handle STORE: save a key-value pair."""
        self.routing_table.add_node(sender)
        if key not in self.storage:
            self.storage[key] = []
        # Avoid duplicates
        existing_ids = {n.node_id for n in self.storage[key]}
        if value.node_id not in existing_ids:
            self.storage[key].append(value)

    def rpc_find_value(
        self, sender: NodeInfo, key: int
    ) -> Tuple[Optional[List[NodeInfo]], List[NodeInfo]]:
        """
        Handle FIND_VALUE: return the value if we have it,
        otherwise return closest nodes (same as FIND_NODE).
        """
        self.routing_table.add_node(sender)
        if key in self.storage:
            return self.storage[key], []
        return None, self.routing_table.find_closest(key, K)

    # -- Client operations --

    def _call_rpc(self, dest_node_id: int, method: str, **kwargs):
        """Simulate an RPC call to another node."""
        target_node = DHTNode._network.get(dest_node_id)
        if target_node is None:
            return None
        return getattr(target_node, f"rpc_{method}")(sender=self.info, **kwargs)

    def bootstrap(self, seed_nodes: List[NodeInfo]):
        """Join the network via known seed nodes."""
        for seed in seed_nodes:
            self.routing_table.add_node(seed)

        # Perform a lookup for our own ID to populate routing table
        self.lookup_node(self.node_id)

    def lookup_node(self, target_id: int) -> List[NodeInfo]:
        """
        Iterative node lookup (Kademlia FIND_NODE).
        Queries progressively closer nodes until convergence.
        """
        closest = self.routing_table.find_closest(target_id, K)
        if not closest:
            return []

        queried: Set[int] = {self.node_id}
        best = sorted(closest, key=lambda n: xor_distance(n.node_id, target_id))

        while True:
            # Pick ALPHA unqueried nodes from the best list
            to_query = [n for n in best if n.node_id not in queried][:ALPHA]
            if not to_query:
                break

            improved = False
            for node in to_query:
                queried.add(node.node_id)
                result = self._call_rpc(
                    node.node_id, "find_node", target_id=target_id
                )
                if result is None:
                    continue

                for found in result:
                    if found.node_id not in queried and found.node_id != self.node_id:
                        self.routing_table.add_node(found)
                        best.append(found)
                        improved = True

            best = sorted(
                {n.node_id: n for n in best}.values(),
                key=lambda n: xor_distance(n.node_id, target_id),
            )[:K]

            if not improved:
                break

        return best

    def store_value(self, key: int, value: NodeInfo):
        """Store a value at the K closest nodes to the key."""
        closest = self.lookup_node(key)
        for node in closest:
            self._call_rpc(node.node_id, "store", key=key, value=value)

    def find_value(self, key: int) -> Optional[List[NodeInfo]]:
        """Find a value in the DHT."""
        closest = self.routing_table.find_closest(key, K)
        queried: Set[int] = {self.node_id}

        # Check our own storage first
        if key in self.storage:
            return self.storage[key]

        for node in closest:
            if node.node_id in queried:
                continue
            queried.add(node.node_id)

            result = self._call_rpc(
                node.node_id, "find_value", key=key
            )
            if result is None:
                continue

            values, closer_nodes = result
            if values is not None:
                return values

            for cn in closer_nodes:
                if cn.node_id not in queried:
                    closest.append(cn)

        return None

    def select_circuit_nodes(self, count: int = 3) -> List[NodeInfo]:
        """
        Select random relay nodes for building an onion circuit.
        Ensures nodes are distinct and geographically/topologically
        diverse (simulated by maximizing XOR distance between selected nodes).
        """
        all_nodes = self.routing_table.get_all_nodes()
        if len(all_nodes) < count:
            # Fall back to DHT lookup for more nodes
            random_target = random.randint(0, KEY_SPACE - 1)
            found = self.lookup_node(random_target)
            for n in found:
                if n.node_id != self.node_id:
                    all_nodes.append(n)

        # Deduplicate
        seen = set()
        unique = []
        for n in all_nodes:
            if n.node_id not in seen and n.node_id != self.node_id:
                seen.add(n.node_id)
                unique.append(n)

        if len(unique) < count:
            raise ValueError(
                f"Not enough nodes in network (need {count}, have {len(unique)})"
            )

        # Select diverse nodes: pick first randomly, then maximize distance
        selected = [random.choice(unique)]
        remaining = [n for n in unique if n.node_id != selected[0].node_id]

        while len(selected) < count:
            # Pick the node that maximizes minimum XOR distance to all selected
            best = max(
                remaining,
                key=lambda n: min(
                    xor_distance(n.node_id, s.node_id) for s in selected
                ),
            )
            selected.append(best)
            remaining = [n for n in remaining if n.node_id != best.node_id]

        return selected


# =============================================================================
#  Demonstration
# =============================================================================

def run_dht_demo():
    print()
    print("=" * 72)
    print("  KADEMLIA DHT — Decentralized Node Discovery Demo")
    print("=" * 72)

    # Reset network
    DHTNode._network.clear()

    # Create a network of 20 relay nodes
    print("\n  Creating 20 relay nodes...")
    nodes = []
    for i in range(20):
        addr = f"relay-{i:02d}.onion:{9000 + i}"
        node = DHTNode(address=addr, role="relay")
        nodes.append(node)
        print(f"    Node {i:2d}: {addr}  ID={node.node_id:040x}")

    # Bootstrap: first node is the seed, others join through it
    print(f"\n  Bootstrapping network (seed: {nodes[0].address})...")
    seed_info = nodes[0].info

    for i, node in enumerate(nodes[1:], 1):
        node.bootstrap([seed_info])
        # Also learn about a few random existing nodes
        if i > 1:
            random_seed = random.choice(nodes[:i])
            node.bootstrap([random_seed.info])

    # Print routing table stats
    print("\n  Routing table sizes after bootstrap:")
    for i, node in enumerate(nodes):
        rt = node.routing_table
        print(f"    Node {i:2d}: {rt.node_count} peers in {len(rt.buckets)} buckets")

    # Publish node info to DHT (so others can discover us)
    print("\n  Publishing all nodes to DHT...")
    relay_key = generate_node_id("relay-nodes-directory")
    for node in nodes:
        node.store_value(relay_key, node.info)

    # Discover relay nodes from a random client's perspective
    print("\n  Client discovering relay nodes via DHT...")
    client = DHTNode(address="client-alice.onion:8000", role="client")
    client.bootstrap([seed_info])

    discovered = client.find_value(relay_key)
    if discovered:
        print(f"    Discovered {len(discovered)} relay nodes:")
        for n in discovered[:8]:
            print(f"      {n.address}  ID={n.id_hex()[:16]}...")
        if len(discovered) > 8:
            print(f"      ... and {len(discovered) - 8} more")
    else:
        print("    No nodes discovered!")

    # Select circuit nodes
    print("\n  Selecting circuit nodes (maximizing diversity)...")
    try:
        circuit = client.select_circuit_nodes(3)
        roles = ["ENTRY", "MIDDLE", "EXIT"]
        for role_name, node in zip(roles, circuit):
            dist = xor_distance(node.node_id, client.node_id)
            print(f"    {role_name:6s}: {node.address}  "
                  f"distance={dist:040x}")

        # Verify all nodes are distinct
        ids = [n.node_id for n in circuit]
        assert len(set(ids)) == 3, "Circuit nodes must be distinct!"
        print("\n    Circuit nodes are distinct: ✓")

        # Measure XOR distances between circuit nodes
        d01 = xor_distance(circuit[0].node_id, circuit[1].node_id)
        d12 = xor_distance(circuit[1].node_id, circuit[2].node_id)
        d02 = xor_distance(circuit[0].node_id, circuit[2].node_id)
        print(f"    Inter-node distances (higher = more diverse):")
        print(f"      Entry↔Middle : {d01:040x}")
        print(f"      Middle↔Exit  : {d12:040x}")
        print(f"      Entry↔Exit   : {d02:040x}")

    except ValueError as e:
        print(f"    Error: {e}")

    # Demonstrate node lookup convergence
    print("\n  Node lookup convergence test:")
    target = random.randint(0, KEY_SPACE - 1)
    print(f"    Looking up target ID: {target:040x}")

    result = client.lookup_node(target)
    if result:
        closest = result[0]
        dist = xor_distance(closest.node_id, target)
        print(f"    Closest found: {closest.address}")
        print(f"    XOR distance:  {dist:040x}")
        print(f"    Bits of precision: {ID_BITS - bit_length(dist)}")

    print()
    print("=" * 72)
    print("  DHT Demo Complete")
    print("=" * 72)
    print()


def run_churn_demo():
    """Demonstrate network resilience when nodes join and leave."""
    print()
    print("=" * 72)
    print("  NODE CHURN DEMO — Resilience Under Network Changes")
    print("=" * 72)

    DHTNode._network.clear()

    # Bootstrap a 15-node network
    nodes = []
    for i in range(15):
        node = DHTNode(address=f"stable-{i:02d}.onion:{7000 + i}")
        nodes.append(node)

    seed = nodes[0].info
    for node in nodes[1:]:
        node.bootstrap([seed])

    print(f"\n  Initial network: {len(DHTNode._network)} nodes")

    # Publish relay directory
    key = generate_node_id("relay-directory")
    for node in nodes:
        node.store_value(key, node.info)

    # Client discovers nodes
    client = DHTNode(address="churn-client.onion:6000")
    client.bootstrap([seed])
    found = client.find_value(key)
    print(f"  Client discovered: {len(found) if found else 0} relays")

    # Remove 5 nodes (simulate node failure / departure)
    removed = nodes[5:10]
    for node in removed:
        del DHTNode._network[node.node_id]
    print(f"\n  Removed {len(removed)} nodes from network")
    print(f"  Network now has: {len(DHTNode._network)} nodes")

    # Client can still find nodes and build circuits
    client2 = DHTNode(address="churn-client-2.onion:6001")
    # Bootstrap from a node that's still alive
    client2.bootstrap([nodes[0].info])

    try:
        circuit = client2.select_circuit_nodes(3)
        print(f"  Client2 built circuit with {len(circuit)} nodes: ✓")
        for i, n in enumerate(circuit):
            print(f"    Node {i}: {n.address}")
    except ValueError:
        print("  Client2 could not build a circuit (network too small)")

    # Add 5 new nodes
    new_nodes = []
    for i in range(5):
        node = DHTNode(address=f"new-{i:02d}.onion:{8000 + i}")
        node.bootstrap([nodes[0].info])
        new_nodes.append(node)
        # Publish to DHT
        node.store_value(key, node.info)

    print(f"\n  Added {len(new_nodes)} new nodes")
    print(f"  Network now has: {len(DHTNode._network)} nodes")

    # Client can discover new nodes
    client3 = DHTNode(address="churn-client-3.onion:6002")
    client3.bootstrap([new_nodes[0].info])
    circuit = client3.select_circuit_nodes(3)
    print(f"  Client3 built circuit with {len(circuit)} nodes: ✓")

    print()
    print("=" * 72)
    print("  Churn Demo Complete")
    print("=" * 72)
    print()


if __name__ == "__main__":
    start = time.time()

    run_dht_demo()
    run_churn_demo()

    elapsed = time.time() - start
    print(f"  Total time: {elapsed:.3f}s")
    print()
