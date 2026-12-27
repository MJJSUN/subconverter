"""Check generated sing-box 1.14+ profiles using only synthetic nodes."""
import argparse
import base64
import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener


def subscription():
    uuid = "45d4df1e-8b81-4fb0-a521-90a4b7af4910"
    pbk = "A" * 43
    ss = base64.urlsafe_b64encode(b"aes-128-gcm:fixture").decode().rstrip("=")
    return "|".join([
        f"ss://{ss}@ss.example.org:443#HK-test",
        f"vless://{uuid}@vision.example.org:443?security=reality&type=tcp&"
        f"pbk={pbk}&sid=010203&sni=example.org&fp=chrome&flow=xtls-rprx-vision#JP-test",
        f"vless://{uuid}@ws.example.org:443?security=tls&type=ws&path=%2Fws&sni=example.org#SG-test",
        "trojan://fixture@trojan.example.org:443?security=tls&sni=example.org#US-test",
    ])


def verify(profile, nodes_only):
    outbounds = profile["outbounds"]
    tags = {item["tag"] for item in outbounds}
    assert len(tags) == len(outbounds), "duplicate outbound tag"
    assert {"shadowsocks", "vless", "trojan"} <= {item["type"] for item in outbounds}
    assert any(item.get("flow") == "xtls-rprx-vision" for item in outbounds)
    assert any(item.get("transport", {}).get("type") == "ws" for item in outbounds)
    if nodes_only:
        assert "route" not in profile and "inbounds" not in profile
        return
    route = profile["route"]
    assert route["final"] in tags
    assert route["default_http_client"] in {c["tag"] for c in profile["http_clients"]}
    assert "independent_cache" not in profile["dns"]
    assert not any("sniff" in inbound for inbound in profile["inbounds"])
    rules = route["rules"]
    assert [rule.get("action") for rule in rules[:2]] == ["sniff", "hijack-dns"]
    assert rules[1]["protocol"] == "dns"
    sets = {item["tag"] for item in route["rule_set"]}
    for rule in rules + profile["dns"]["rules"]:
        refs = rule.get("rule_set", [])
        assert set([refs] if isinstance(refs, str) else refs) <= sets
        if "outbound" in rule:
            assert rule["outbound"] in tags
    for outbound in outbounds:
        assert set(outbound.get("outbounds", [])) <= tags


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=25500)
    parser.add_argument("--sing-box", default="sing-box")
    parser.add_argument("--config", action="append", help="extra external config in the converter")
    args = parser.parse_args()
    client = build_opener(ProxyHandler({}))
    cases = [("default", {}), ("list", {"list": "true"})]
    cases.extend((config, {"config": config}) for config in args.config or ["config/ACL4SSR.ini"])
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "profile.json"
        for name, options in cases:
            query = urlencode(dict(target="singbox", url=subscription(), insert="false", **options))
            with client.open(f"http://127.0.0.1:{args.port}/sub?{query}", timeout=60) as res:
                path.write_bytes(res.read())
            verify(json.loads(path.read_bytes()), name == "list")
            result = subprocess.run([args.sing_box, "check", "-c", str(path)], capture_output=True, text=True)
            output = result.stdout + result.stderr
            if result.returncode or "deprecated" in output.lower():
                raise RuntimeError(f"{name}: {output}")
            print("PASS", name, flush=True)


if __name__ == "__main__":
    main()
