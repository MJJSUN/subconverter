"""Smoke-test generated profiles against a running converter with synthetic nodes.

Requires PyYAML. For offline Mihomo checks, provide a data directory containing
Country.mmdb with --data-dir. Use --config to exercise standalone bases.
"""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import yaml

from test_singbox import subscription


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=25500)
    parser.add_argument("--mihomo", default="mihomo")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--config", default="")
    args = parser.parse_args()
    client = build_opener(ProxyHandler({}))

    def profile(target, ua="profile-test"):
        query = urlencode(dict(target=target, url=subscription(), insert="false", config=args.config))
        req = Request(f"http://127.0.0.1:{args.port}/sub?{query}", headers={"User-Agent": ua})
        with client.open(req, timeout=60) as response:
            body = response.read().decode()
            assert "{%" not in body and "{{" not in body
            return body

    for target in ("clashr", "quan", "mellow"):
        try:
            profile(target)
        except HTTPError as exc:
            assert exc.code == 400 and b"Invalid target" in exc.read()
        else:
            raise AssertionError(target)
    print("PASS retired targets", flush=True)

    clash = profile("clash")
    config = yaml.safe_load(clash)
    assert config["proxies"] and config["proxy-groups"] and config["rules"]
    assert config["external-controller"].startswith("127.0.0.1:")
    if not args.config:
        assert config["tcp-concurrent"] and config["unified-delay"]
        assert config["dns"]["enhanced-mode"] == "fake-ip"
        assert config["dns"]["proxy-server-nameserver"]
    assert yaml.safe_load(profile("auto", "mihomo/1.19"))["proxies"] == config["proxies"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "clash.yaml"
        path.write_text(clash, encoding="utf8")
        subprocess.run([args.mihomo, "-t", "-d", str(args.data_dir or tmp), "-f", str(path)], check=True)
    print("PASS Mihomo", flush=True)
    assert "http_clients" in json.loads(profile("auto", "sing-box/1.14"))
    print("PASS sing-box UA", flush=True)

    for target in ("loon", "surge", "surfboard"):
        body = profile(target)
        for name in ("General", "Proxy", "Proxy Group", "Rule"):
            assert body.count(f"[{name}]") == 1, (target, name)
        assert not re.search(r"(?im)^\s*(?:\[(?:MITM|Script|.*Rewrite)\]|ca-(?:p12|passphrase)\s*=)", body)
        key = "doh-server" if target == "loon" else "encrypted-dns-server"
        assert re.search(rf"(?m)^{key}\s*=\s*https://", body)
        assert "ss.example.org" in body.split("[Proxy]\n")[1].split("\n[")[0]
        assert re.search(r"(?m)^FINAL,.+", body)
        print("PASS", target, flush=True)

    qx = profile("quanx")
    for section in ("general", "dns", "policy", "server_local", "filter_local"):
        assert qx.count(f"[{section}]") == 1, section
    assert "reality-base64-pubkey=" in qx and "reality-hex-shortid=010203" in qx
    assert re.search(r"(?im)^final,", qx)
    assert not re.search(r"(?im)^\s*(?:\[(?:mitm|rewrite_.*|task_local)\]|(?:reflected_routes|geo_location_checker)\s*=)", qx)
    for ua in ("Quantumult%20X", "Quantumult X", "QuantumultX"):
        assert "[server_local]" in profile("auto", ua + "/1.9.1")
    print("PASS Quantumult X", flush=True)

    ss = json.loads(profile("sssub"))
    assert len(ss) == 1 and ss[0]["server"] == "ss.example.org"
    assert ss[0]["proxy_apps"] == {"enabled": False, "bypass": True, "android_list": []}
    print("PASS SS Android", flush=True)


if __name__ == "__main__":
    main()
