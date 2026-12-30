"""Check advertising selectors and actual rules on a running local converter (PyYAML)."""
import argparse
import json
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, ProxyHandler

import yaml

from test_singbox import subscription, verify


BLOCK = "🛑 全球拦截"
ADS = "⛔️ 广告拦截"
GUARD = "🚫 运营劫持"
NODES = "🔰 节点选择"
AD_DOMAIN = "googleadservices.com"
GUARD_DOMAIN = "17gouwuba.com"


def check_groups(groups):
    assert groups[BLOCK] == ["REJECT", "DIRECT", NODES]
    assert groups[ADS] == [BLOCK, "🎯 全球直连", NODES]
    assert groups[GUARD][0] == "REJECT"
    assert NODES in groups


def check_rules(lines):
    for domain, group in [(AD_DOMAIN, ADS), (GUARD_DOMAIN, GUARD)]:
        # Some domains occur in both lists. The first matching rule wins.
        matched = next(line for line in lines if line.startswith(f"DOMAIN-SUFFIX,{domain},"))
        assert matched.split(",")[2] == group, matched


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=25500)
    args = parser.parse_args()
    client = build_opener(ProxyHandler({}))
    base = f"http://127.0.0.1:{args.port}"

    def fetch(path):
        with client.open(base + path, timeout=30) as res:
            return res.read().decode()

    def profile(target, **options):
        return fetch("/sub?" + urlencode(dict(target=target, url=subscription(), insert="false", **options)))

    for name in ["ACL4SSR", "ACL4SSR_Mini"]:
        clash = yaml.safe_load(profile("clash", config=f"config/{name}.ini", new_name="true"))
        groups = {g["name"]: g["proxies"] for g in clash["proxy-groups"]}
        assert "🚀 节点选择" in groups
        if name == "ACL4SSR":
            for group in ["📺 哔哩哔哩", "💬 Ai平台", "🎮 Steam", "📢 谷歌🇨🇳"]:
                assert group in groups and "🚀 节点选择" in groups[group], group
            assert "DOMAIN-SUFFIX,cst.wdnmd.be,🎯 全球直连" in clash["rules"]
        for group in [BLOCK, "🍃 应用净化"] if name == "ACL4SSR" else [BLOCK]:
            assert groups[group] == ["REJECT", "DIRECT", "🚀 节点选择"]
            assert any(rule.endswith("," + group) for rule in clash["rules"])
        print("PASS", name)

    box = json.loads(profile("singbox"))
    verify(box, False)
    check_groups({g["tag"]: g["outbounds"] for g in box["outbounds"] if g["type"] == "selector"})
    rules = box["route"]["rules"]
    for domain, group in [(AD_DOMAIN, ADS), (GUARD_DOMAIN, GUARD)]:
        rule = next(r for r in rules if domain in r.get("domain_suffix", []))
        assert rule["outbound"] == group
    assert not any("category-ads" in str(r) for r in box["dns"]["rules"])
    print("PASS sing-box")

    surf = profile("surfboard").splitlines()
    check_groups({s.split(" = ")[0]: s.split(" = select,")[1].split(",")
                  for s in surf if " = select," in s})
    check_rules(surf)
    print("PASS Surfboard")

    qx = profile("quanx").splitlines()
    check_groups({s.split(",", 1)[0][7:]: s.split(", ")[1:] for s in qx if s.startswith("static=")})
    lines = []
    for line in qx:
        if "/getruleset?" in line and any("tag=" + name in line for name in (GUARD, ADS)):
            # Test the generated resource locally, even when the public prefix is configured.
            query = urlsplit(line.split(",", 1)[0]).query
            lines.extend(fetch("/getruleset?" + query).splitlines())
    check_rules(lines)
    assert "[policy]" not in profile("quanx", list="true")
    print("PASS Quantumult X rules, nodes-only subscription")


if __name__ == "__main__":
    main()
