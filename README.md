# ChatOnion 🧅

ChatOnion is a decentralized, peer-to-peer chat application built with Python. It leverages a Kademlia Distributed Hash Table (DHT) for network discovery and routing, ensuring secure and resilient communication without a central point of failure.

## Features
* **Decentralized Architecture:** Powered by a custom Kademlia DHT implementation.
* **Peer-to-Peer Messaging:** Direct communication between nodes.
* **Cryptography:** Secure message handling (via `crypto.py`).
* **Web UI:** Includes a browser-based chat interface (`chat_ui.html`).
* **Dockerized:** Easy deployment and testing using Docker and Docker Compose.

## Getting Started

### Prerequisites
Make sure you have [Docker](https://www.docker.com/) and [Docker Compose](https://docs.docker.com/compose/) installed on your machine.

### Running the Network
1. Clone the repository:
   ```bash
   git clone [https://github.com/AvivBinder99/ChatOnion.git](https://github.com/AvivBinder99/ChatOnion.git)
   cd ChatOnion/OnionChat
