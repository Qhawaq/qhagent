# Mock of the future server API: mTLS, CN == agent_id, heartbeat / jobs / results.
import json, ssl, sys, os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
T = os.environ.get("QH_T", "/tmp/qhtest"); P = T + "/pki"
pending = [json.load(open(f)) for f in sys.argv[1:]]
log = open(T + "/server_rx.jsonl", "a")
class H(BaseHTTPRequestHandler):
    def cn(self):
        subj = dict(x[0] for x in self.connection.getpeercert()["subject"]); return subj.get("commonName")
    def reply(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/api/v1/agent/jobs":
            aid = parse_qs(u.query).get("agent_id",[""])[0]
            if aid != self.cn(): return self.reply(403)
            global pending; out, pending = pending, []
            return self.reply(200, json.dumps(out).encode())
        self.reply(404)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if body.get("agent_id") != self.cn(): return self.reply(403)
        kind = self.path.rsplit("/",1)[-1]
        log.write(json.dumps({"kind": kind, "cn": self.cn(), "body": body})+"\n"); log.flush()
        self.reply(204)
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(P+"/server.pem", P+"/server.key")
ctx.load_verify_locations(P+"/ca.pem"); ctx.verify_mode = ssl.CERT_REQUIRED; ctx.minimum_version = ssl.TLSVersion.TLSv1_2
srv = HTTPServer(("127.0.0.1", int(os.environ.get("QH_PORT", "8443"))), H); srv.socket = ctx.wrap_socket(srv.socket, server_side=True); srv.serve_forever()
