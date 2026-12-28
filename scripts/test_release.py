"""Run the packaged executable on loopback, without modifying release files."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener


def main():
    client = build_opener(ProxyHandler({}))
    with tempfile.TemporaryDirectory() as root:
        package = Path(root) / "subconverter"
        shutil.copytree("subconverter", package)
        exe = package / ("subconverter.exe" if os.name == "nt" else "subconverter")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        pref = (package / "pref.example.toml").read_text(encoding="utf8")
        assert 'listen = "0.0.0.0"' in pref and "port = 25500" in pref
        pref = pref.replace('listen = "0.0.0.0"', 'listen = "127.0.0.1"')
        (package / "pref.toml").write_text(pref.replace("port = 25500", f"port = {port}"), encoding="utf8")
        base = f"http://127.0.0.1:{port}"
        process = subprocess.Popen([str(exe)], cwd=package)
        try:
            for _ in range(80):
                if process.poll() is not None:
                    raise RuntimeError(f"subconverter exited with code {process.returncode}")
                try:
                    with client.open(base + "/version", timeout=2) as reply:
                        version = reply.read().decode().strip()
                    break
                except URLError:
                    time.sleep(0.25)
            else:
                raise TimeoutError("subconverter did not start")
            assert version.startswith("subconverter v"), version
            params = urlencode(dict(target="sssub", insert="false",
                                   url="ss://YWVzLTEyOC1nY206Zml4dHVyZQ@ss.example.org:443#test"))
            with client.open(base + "/sub?" + params, timeout=15) as reply:
                nodes = json.load(reply)
            assert len(nodes) == 1 and nodes[0]["server"] == "ss.example.org"
            print(f"PASS {version} startup and subscription conversion")
        finally:
            process.kill()
            process.wait(timeout=10)


if __name__ == "__main__":
    main()
