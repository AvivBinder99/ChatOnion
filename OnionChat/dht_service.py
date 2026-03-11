#!/usr/bin/env python3
"""
=============================================================================
  dht_service.py — DHT Node Discovery Service
=============================================================================
  מעטפת מעל kademlia_dht.py שמאפשרת לclient לגלות את כתובות
  ה-relay nodes דרך DHT במקום להיות hard-coded.

  ב-Docker: ה-containers מוצאים אחד את השני דרך DNS של Docker,
  אז ה-DHT פועל כשכבת סימולציה שמדגימה את התהליך האמיתי.

  ב-local: ה-DHT מתפקד כ-in-memory directory.
=============================================================================
"""

import os
import sys
import logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kademlia_dht import DHTNode, NodeInfo, generate_node_id

log = logging.getLogger("DHT")

# מפתח הרישום של ה-relay nodes ב-DHT
RELAY_DIRECTORY_KEY = generate_node_id("onion-relay-directory-v1")


def build_dht_network(relay_configs: list) -> tuple:
    """
    בונה רשת DHT סימולטיבית עם ה-relay nodes הנתונים.

    relay_configs: רשימה של dicts עם name, host, port, x25519_pub, ed25519_pub

    מחזיר: (dht_nodes, client_dht_node)
    """
    DHTNode._network.clear()

    dht_nodes = []
    for cfg in relay_configs:
        node = DHTNode(address=f"{cfg['host']}:{cfg['port']}", role="relay")
        # שים את המפתחות האמיתיים מה-relay
        node.x25519_pub_hex  = cfg.get("x25519_pub",  node.x25519_pub_hex)
        node.ed25519_pub_hex = cfg.get("ed25519_pub", node.ed25519_pub_hex)
        dht_nodes.append(node)

    # bootstrap
    if dht_nodes:
        seed = dht_nodes[0].info
        for n in dht_nodes[1:]:
            n.bootstrap([seed])

        # כל node מפרסם את עצמו ב-DHT
        for n in dht_nodes:
            n.store_value(RELAY_DIRECTORY_KEY, n.info)

    # client node
    client_dht = DHTNode(address="client.local:0", role="client")
    if dht_nodes:
        client_dht.bootstrap([dht_nodes[0].info])

    log.info(
        f"DHT: {len(DHTNode._network)} nodes, "
        f"routing_peers={client_dht.routing_table.node_count}"
    )
    return dht_nodes, client_dht


def discover_relays(client_dht: DHTNode) -> list:
    """
    מחפש relay nodes ב-DHT ומחזיר רשימת NodeInfo.
    """
    found = client_dht.find_value(RELAY_DIRECTORY_KEY)
    if not found:
        log.warning("DHT: לא נמצאו relay nodes!")
        return []
    log.info(f"DHT: נמצאו {len(found)} relay nodes")
    return found


def select_circuit_nodes(client_dht: DHTNode, count: int = 3) -> list:
    """
    בוחר count nodes מגוונים לבניית מעגל Onion.
    """
    try:
        nodes = client_dht.select_circuit_nodes(count)
        log.info(f"DHT: נבחרו {len(nodes)} nodes למעגל")
        return nodes
    except ValueError as e:
        log.error(f"DHT: בחירת nodes נכשלה — {e}")
        return []


def get_dht_stats(dht_nodes: list, client_dht: DHTNode) -> dict:
    """מחזיר סטטיסטיקות DHT לדשבורד."""
    return {
        "network_size":       len(DHTNode._network),
        "relay_count":        len(dht_nodes),
        "routing_table_size": client_dht.routing_table.node_count,
        "bucket_count":       len(client_dht.routing_table.buckets),
    }
