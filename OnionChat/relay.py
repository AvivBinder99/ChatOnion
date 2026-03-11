#!/usr/bin/env python3
"""
relay.py — 3 Relay Nodes: Entry(9001) Middle(9002) Exit(9003)
Exit מתחבר לנמען האמיתי ומוסר את ההודעה.
הפעלה: python relay.py
"""
import asyncio, json, logging, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypto import (gen_x25519, gen_ed25519, derive_key, encrypt, decrypt,
                    sign, x_to_hex, ed_to_hex, x_from_hex, send_msg, recv_msg)

logging.basicConfig(level=logging.INFO,
    format="  %(asctime)s [%(name)-8s] %(message)s", datefmt="%H:%M:%S")

ENTRY_PORT=9001; MIDDLE_PORT=9002; EXIT_PORT=9003

class RelayNode:
    def __init__(self, name, role, port):
        self.name=name; self.role=role; self.port=port
        self.log=logging.getLogger(name)
        self.ed_priv,self.ed_pub=gen_ed25519()
        self.x_priv,self.x_pub=gen_x25519()
        self.circuits={}
        self._server=None

    async def start(self):
        self._server=await asyncio.start_server(self._handle,"0.0.0.0",self.port)
        self.log.info(f"מאזין port {self.port}")

    async def _handle(self,reader,writer):
        try:
            while True:
                try: raw=await recv_msg(reader)
                except: break
                try: msg=json.loads(raw)
                except: break
                t=msg.get("type")
                if   t=="GET_INFO":     await self._info(writer)
                elif t=="KEY_EXCHANGE": await self._ke(msg,writer)
                elif t=="RELAY":        await self._relay(msg,writer)
        finally:
            try: writer.close(); await writer.wait_closed()
            except: pass

    async def _info(self,w):
        await send_msg(w,json.dumps({"type":"NODE_INFO","name":self.name,
            "role":self.role,"x25519_pub":x_to_hex(self.x_pub),
            "ed25519_pub":ed_to_hex(self.ed_pub)}).encode())

    async def _ke(self,msg,w):
        cid=msg["circuit_id"]
        cpb=bytes.fromhex(msg["client_pub"])
        cp=x_from_hex(msg["client_pub"])
        shared=derive_key(self.x_priv,cp)
        self.circuits[cid]=shared
        opb=bytes.fromhex(x_to_hex(self.x_pub))
        sig=sign(self.ed_priv,opb+cpb)
        await send_msg(w,json.dumps({"type":"KEY_EXCHANGE_OK","circuit_id":cid,
            "node_pub":opb.hex(),"signature":sig.hex()}).encode())
        self.log.info(f"KEY_EXCHANGE {cid[:8]}...")

    async def _relay(self,msg,w):
        cid=msg["circuit_id"]
        key=self.circuits.get(cid)
        if not key:
            await send_msg(w,json.dumps({"type":"ERROR","reason":"UNKNOWN_CIRCUIT"}).encode())
            return
        try: dec=decrypt(bytes.fromhex(msg["payload"]),key)
        except:
            await send_msg(w,json.dumps({"type":"ERROR","reason":"DECRYPT_FAILED"}).encode())
            return
        del self.circuits[cid]
        self.log.info(f"🔑 {cid[:8]}... מפתח הושמד")
        inner=json.loads(dec)
        nxt=inner["next_hop"]; payload=inner["payload"]
        self.log.info(f"RELAY {cid[:8]}... → {nxt}")
        if nxt.startswith("deliver://"):
            await self._deliver(cid,payload,nxt,w)
        else:
            host,port=nxt.rsplit(":",1)
            await self._forward(cid,payload,host,int(port),w)

    async def _deliver(self,cid,payload,dest,w):
        # dest = "deliver://host:port" — נמען אמיתי
        addr=dest.replace("deliver://","")
        host,port=addr.rsplit(":",1)
        try:
            r2,w2=await asyncio.open_connection(host,int(port))
            await send_msg(w2,json.dumps({"type":"MESSAGE","payload":payload}).encode())
            ack=await recv_msg(r2)
            w2.close(); await w2.wait_closed()
            self.log.info(f"📬 נמסר ל-{host}:{port}")
            await send_msg(w,json.dumps({"type":"DELIVERED","circuit_id":cid}).encode())
        except Exception as e:
            self.log.error(f"מסירה נכשלה: {e}")
            await send_msg(w,json.dumps({"type":"ERROR","reason":str(e)}).encode())

    async def _forward(self,cid,payload,nh,np,w):
        try:
            r2,w2=await asyncio.open_connection(nh,np)
            await send_msg(w2,json.dumps({"type":"RELAY","circuit_id":cid,"payload":payload}).encode())
            resp=await recv_msg(r2)
            await send_msg(w,resp)
            w2.close(); await w2.wait_closed()
            self.log.info(f"→ {nh}:{np} ✓")
        except Exception as e:
            self.log.error(f"העברה נכשלה: {e}")
            await send_msg(w,json.dumps({"type":"ERROR","reason":str(e)}).encode())

async def main():
    print("""
  ╔══════════════════════════════════════════════╗
  ║      OnionChat Relay Network  🧅             ║
  ╠══════════════════════════════════════════════╣
  ║  Entry  → 9001                               ║
  ║  Middle → 9002                               ║
  ║  Exit   → 9003                               ║
  ╚══════════════════════════════════════════════╝
""")
    nodes=[RelayNode("Entry","entry",ENTRY_PORT),
           RelayNode("Middle","middle",MIDDLE_PORT),
           RelayNode("Exit","exit",EXIT_PORT)]
    for n in nodes: await n.start()
    try:
        await asyncio.gather(*[n._server.serve_forever() for n in nodes])
    except (KeyboardInterrupt,asyncio.CancelledError):
        print("\n  Relay עצר.")

if __name__=="__main__":
    try: asyncio.run(main())
    except KeyboardInterrupt: pass
