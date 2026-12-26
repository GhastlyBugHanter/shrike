"""The WebSocket Repeater against a small server of its own."""
import os, socket, tempfile, threading, time, unittest
import _setup  # noqa: F401
from wsproto import ConnectionType, WSConnection
from wsproto.events import AcceptConnection, CloseConnection, RejectConnection, Request, TextMessage
from shrike.proxy.history import History
from shrike.repeater import ws
from shrike.scope.gate import Gate

ASKED = []


def serve(sock):
    while True:
        try: c, _ = sock.accept()
        except OSError: return
        w = WSConnection(ConnectionType.SERVER)
        try:
            while True:
                data = c.recv(65536)
                if not data: break
                w.receive_data(data)
                for ev in w.events():
                    if isinstance(ev, Request):
                        ASKED.append((list(ev.subprotocols), dict(ev.extra_headers)))
                        if ev.target == "/no": c.sendall(w.send(RejectConnection(status_code=403)))
                        elif ev.target == "/junk": c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
                        else:       # the greeting leaves in the same packet as the handshake
                            c.sendall(w.send(AcceptConnection(subprotocol=(ev.subprotocols or [None])[0])) + w.send(TextMessage(data='{"type":"welcome"}')))
                    elif isinstance(ev, TextMessage): c.sendall(w.send(TextMessage(data="echo " + ev.data)))
                    elif isinstance(ev, CloseConnection): c.sendall(w.send(ev.response()))
        except Exception: pass
        c.close()


class WebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = socket.create_server(("127.0.0.1", 0)); cls.port = cls.srv.getsockname()[1]
        threading.Thread(target=serve, args=(cls.srv,), daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.srv.close()

    def setUp(self):
        ASKED.clear(); self.plain = socket.create_connection
        socket.create_connection = lambda a, **k: self.plain(("127.0.0.1", a[1]), **k)      # ws.x.com is this computer
        self.dir = tempfile.TemporaryDirectory(); self.db = os.path.join(self.dir.name, "h.sqlite"); self.h = History(self.db)
        self.g = Gate(); self.g.activate("p", "x", "X", "u", [("ws.x.com", "web")]); self.g.update({"rules_read": True, "rate": 100})

    def tearDown(self): socket.create_connection = self.plain; self.h.close(); self.dir.cleanup()

    def go(self, path="/", headers=""): return ws.connect("ws://ws.x.com:%d%s" % (self.port, path), headers, self.g, self.h, "", self.db)

    def wait(self, sid, n):
        for _ in range(100):
            v = ws.view(sid)
            if len(v["messages"]) >= n: break
            time.sleep(0.05)
        return [m["text"] for m in v["messages"]]

    def test_sub_protocol_and_first_message(self):
        sid = self.go(headers="Sec-WebSocket-Protocol: actioncable-v1-json, actioncable-unsupported\nCookie: s=1")
        self.assertEqual(ASKED[0][0], ["actioncable-v1-json", "actioncable-unsupported"]); self.assertEqual(ASKED[0][1].get(b"cookie"), b"s=1")
        self.assertEqual(self.wait(sid, 1), ['{"type":"welcome"}'])
        ws.send(sid, "hi"); self.assertEqual(self.wait(sid, 3)[1:], ["hi", "echo hi"]); ws.close(sid); time.sleep(0.2)

    def test_a_quick_reply_stands_after_the_message(self):
        sid = self.go(); self.wait(sid, 1); real = ws.SESSIONS[sid]["sock"]

        class Slow:                          # the reply is here before sendall has returned
            def sendall(self, data): real.sendall(data); time.sleep(0.4)
            def close(self): real.close()
        ws.SESSIONS[sid]["sock"] = Slow(); ws.send(sid, "hi")
        self.assertEqual(self.wait(sid, 3)[1:], ["hi", "echo hi"]); ws.close(sid); time.sleep(0.2)

    def test_errors_are_told_and_saved(self):
        with self.assertRaisesRegex(ValueError, r"refused the WebSocket connection \(403\)"): self.go("/no")
        with self.assertRaisesRegex(ValueError, "not a valid WebSocket handshake"): self.go("/junk")
        self.assertEqual(self.h.db.execute("SELECT COUNT(*) FROM flows WHERE tool='ws-repeater'").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
