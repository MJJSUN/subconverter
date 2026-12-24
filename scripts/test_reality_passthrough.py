"""Exercise a local subconverter using synthetic subscriptions. Requires PyYAML."""

import argparse
import base64
import json
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import yaml


FLAG = "support-x25519mlkem768"
KEY = "A" * 43
UUID = "45d4df1e-8b81-4fb0-a521-90a4b7af4910"
CASES = [
    # input, expected, REALITY, short ID
    (True, True, True, "010203"),
    (False, False, True, "ab0123"),
    (None, None, True, "010203"),
    (True, None, False, ""),
    (True, True, True, ""),
    ("invalid", None, True, "ff1234"),
]


def inputs():
    proxies, links = [], []
    for i, (value, _, reality, sid) in enumerate(CASES):
        host = f"node{i}.example.org"
        proxy = dict(name=f"TestReality{i}", type="vless", server=host, port=443,
                     uuid=UUID, network="tcp", tls=True, servername="example.com")
        proxy["client-fingerprint"] = "firefox"
        query = dict(type="tcp", encryption="none", security="tls",
                     sni="example.com", fp="firefox")
        if reality:
            opts = {"public-key": KEY}
            query.update(security="reality", pbk=KEY, flow="xtls-rprx-vision")
            proxy["flow"] = query["flow"]
            if sid:
                opts["short-id"] = query["sid"] = sid
            if value is not None:
                opts[FLAG] = value
            proxy["reality-opts"] = opts
        if value is not None:
            query[FLAG] = str(value).lower()
        proxies.append(proxy)
        links.append(f"vless://{UUID}@{host}:443?{urlencode(query)}#{proxy['name']}")
    # One subscription exercises reuse of parser state across different nodes.
    source = "proxies:\n" + "".join("  - " + json.dumps(p) + "\n" for p in proxies)
    return {"yaml": "data:text/plain;base64," + base64.b64encode(source.encode()).decode(),
            "uri": "|".join(links)}


def verify(body, target):
    result = {}
    if target == "mixed":
        if not body.startswith(b"vless://"):
            body = base64.b64decode(body + b"===")
        for link in body.decode().splitlines():
            parsed = urlsplit(link)
            if parsed.hostname:
                result[parsed.hostname] = parse_qs(parsed.query, keep_blank_values=True)
    else:
        config = yaml.safe_load(body)
        for proxy in config.get("proxies", config.get("Proxy", [])):
            result[proxy["server"]] = proxy
    for i, (_, expected, reality, sid) in enumerate(CASES):
        host = f"node{i}.example.org"
        assert host in result, (target, host, "missing node")
        node = result[host]
        if target == "mixed":
            assert node.get(FLAG) == (None if expected is None else [str(expected).lower()]), (host, FLAG)
            assert node["security"] == (["reality"] if reality else ["tls"])
            if reality:
                assert node["pbk"] == [KEY] and node.get("sid", [""]) == [sid]
                assert node["fp"] == ["firefox"] and node["flow"] == ["xtls-rprx-vision"]
        else:
            opts = node.get("reality-opts", {})
            assert FLAG not in node
            if expected is None:
                assert FLAG not in opts, (host, "unexpected flag")
            else:
                assert opts.get(FLAG) is expected, (host, "wrong or missing boolean")
            if reality:
                assert opts["public-key"] == KEY and opts.get("short-id", "") == sid, (host, "REALITY IDs")
                assert node["client-fingerprint"] == "firefox" and node["flow"] == "xtls-rprx-vision"
            else:
                assert not opts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=25500)
    args = parser.parse_args()
    client = build_opener(ProxyHandler({}))
    for kind, source in inputs().items():
        for target, app in [("clash", True), ("clash", False), ("mixed", False)]:
            params = dict(target=target, url=source, insert="false", sort="true")
            if app:
                params["config"] = "config/ACL4SSR.ini"
            else:
                params["list"] = "true"
            req = Request(f"http://127.0.0.1:{args.port}/sub?" + urlencode(params),
                          headers={"User-Agent": "HR-Client/1.0.0"})
            with client.open(req, timeout=35) as response:
                verify(response.read(), target)
            print("PASS", kind, "->", target, "app" if app else "list", len(CASES), flush=True)


if __name__ == "__main__":
    main()
