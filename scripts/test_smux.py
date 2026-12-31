"""Exercise the local converter with synthetic VLESS queries and Mihomo YAML."""
import argparse
import base64
import json
from urllib.parse import urlencode
from urllib.request import build_opener, ProxyHandler
import yaml

port = argparse.ArgumentParser()
port.add_argument("--port", type=int, default=25500)
endpoint = "http://127.0.0.1:%d/sub?" % port.parse_args().port
client = build_opener(ProxyHandler({}))
uid = "11111111-1111-4111-8111-111111111111"
opts = {"enabled": True, "protocol": "h2mux", "padding": True, "statistic": False,
        "only-tcp": True, "max-connections": 2, "min-streams": 4,
        "brutal-opts": {"enabled": False, "up": 10, "down": 20}}
cases = [opts, None, {"enabled": False}, {"enabled": True, "protocol": "yamux", "max-streams": 8},
         dict(opts, protocol="smux"), dict(opts, protocol="invalid"), dict(opts, **{"max-streams": 5})]
rows = []
for i, case in enumerate(cases):
    row = dict(name=f"TestMux{i}", type="vless", uuid=uid, server=f"test{i}.example.org",
               port=443, tls=True, network="tcp")
    if case:
        row["smux"] = case
    rows.append(row)
source = "proxies:\n" + "".join("  - " + json.dumps(r) + "\n" for r in rows)
uri = "vless://%s@test.example.org:443?security=tls&type=tcp&smux=true&smux-protocol=yamux&smux-only-tcp=true#TestMux" % uid
for src in ("data:text/plain;base64," + base64.b64encode(source.encode()).decode(), uri):
    q = urlencode(dict(target="clash", url=src, list="true", insert="false"))
    with client.open(endpoint + q, timeout=20) as res:
        nodes = {r["server"]: r.get("smux") for r in yaml.safe_load(res)["proxies"]}
    if src == uri:
        assert nodes["test.example.org"] == {"enabled": True, "protocol": "yamux", "only-tcp": True}, nodes
    else:
        for i, case in enumerate(cases):
            assert nodes[rows[i]["server"]] == (case if i < 5 else None), nodes
print("Mihomo smux checks passed")
