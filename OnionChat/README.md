# 🧅 OnionChat — Full Stack Onion Routing

סימולציה מלאה של רשת Tor-style עם Docker.

## ארכיטקטורה

```
Browser → http://localhost:8090
              │
    ┌─────────▼──────────┐
    │   chat-server       │  ← Engine + Web UI + DHT
    │   172.20.0.5:8090   │    (kademlia_dht.py)
    └─────────┬──────────┘
              │ AES-256-GCM × 3 layers
              ▼
    ┌──────────────────┐
    │  entry-node      │  172.20.0.2:9001  ← יודע: client + middle
    └────────┬─────────┘
             ▼
    ┌──────────────────┐
    │  middle-node     │  172.20.0.3:9002  ← יודע: entry + exit בלבד
    └────────┬─────────┘
             ▼
    ┌──────────────────┐
    │  exit-node       │  172.20.0.4:9003  ← יודע: תוכן + נמען
    └──────────────────┘
```

## קבצים

| קובץ | תפקיד |
|------|--------|
| `relay_core.py` | קריפטו + TCP framing + RelayServer base |
| `node_entry.py` | Entry node server (port 9001) |
| `node_middle.py` | Middle node server (port 9002) |
| `node_exit.py` | Exit node server (port 9003) |
| `engine.py` | מנוע מאוחד — DHT + Onion routing |
| `dht_service.py` | DHT discovery (kademlia_dht.py wrapper) |
| `chat_server.py` | HTTP server + Web UI |
| `client.py` | CLI client אינטרקטיבי |
| `onion_routing_poc.py` | ספריית קריפטו מקורית |
| `network_relay_poc.py` | relay PoC מקורי |
| `kademlia_dht.py` | Kademlia DHT מקורי |
| `chat_ui.html` | ממשק דפדפן + dashboard |

## הפעלה עם Docker

```bash
# בנה והפעל הכל
docker compose up --build

# פתח בדפדפן:
# http://localhost:8090

# לראות logs:
docker compose logs -f

# logs מ-node ספציפי:
docker compose logs -f exit-node

# CLI client בנוסף:
docker compose --profile cli up

# עצור:
docker compose down
```

## הפעלה ללא Docker

```bash
pip install cryptography

# חלון 1-3 — relay nodes
python node_entry.py
python node_middle.py
python node_exit.py

# חלון 4 — Web UI
python chat_server.py
# פתח: http://localhost:8090

# או CLI:
python client.py Alice
```

## קריפטוגרפיה

| שלב | אלגוריתם |
|-----|-----------|
| Key Exchange | X25519 ECDH |
| Key Derivation | HKDF-SHA256 |
| Encryption | AES-256-GCM × 3 שכבות |
| Authentication | Ed25519 (מניעת MITM) |
| Node Discovery | Kademlia DHT (XOR routing) |
