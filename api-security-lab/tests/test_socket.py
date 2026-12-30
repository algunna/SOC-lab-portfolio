"""A real HTTP request through Uvicorn on an ephemeral loopback socket only."""
import json
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
import uvicorn
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import Runtime, create_app

class Loopback(unittest.TestCase):
    def test_real_socket_auth_and_audit(self):
        runtime=Runtime()
        tokens=runtime.issue()
        listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        listener.bind(("127.0.0.1",0))
        port=listener.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(create_app(runtime),host="127.0.0.1",port=port,
                                              access_log=False,proxy_headers=False,log_level="error"))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[listener]},daemon=True)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        thread.start()
        try:
            deadline=time.monotonic()+8
            while not server.started and thread.is_alive() and time.monotonic()<deadline:
                time.sleep(.02)
            self.assertTrue(server.started,"loopback server failed to start")
            def get(path,actor=None):
                req=urllib.request.Request(f"http://127.0.0.1:{port}{path}")
                if actor:
                    req.add_header("Authorization","Bearer "+tokens[actor])
                try:
                    with opener.open(req,timeout=3) as response:
                        return response.status,json.loads(response.read())
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code,json.loads(exc.read())
            self.assertEqual(get("/health")[0],200)
            self.assertEqual(get("/cases")[0],401)
            self.assertEqual(get("/cases/1","analyst-a")[0],200)
            self.assertEqual(get("/cases/2","analyst-a")[0],404)
            self.assertEqual(get("/admin/audit","analyst-a")[0],403)
            status,body=get("/admin/alerts","audit-admin")
            self.assertEqual(status,200)
            self.assertEqual(len(body["alerts"]),3)
            for token in tokens.values():
                self.assertNotIn(token,json.dumps(body))
        finally:
            server.should_exit=True
            thread.join(8)
            listener.close()
            runtime.close()
        self.assertFalse(thread.is_alive(),"loopback server did not stop")

if __name__=="__main__":
    unittest.main()
