"""Smoke test: launch the MCP server over stdio and list its tools (raw JSON-RPC, SDK-version independent).

Run:  .venv\\Scripts\\python.exe -I tests\\test_stdio.py
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
proc = subprocess.Popen([sys.executable, "-I", str(ROOT / "server" / "threat_intel_mcp.py")],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)


def rpc(msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()


def read(want_id):
    while True:
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("server closed: " + proc.stderr.read()[:800])
        m = json.loads(line)
        if m.get("id") == want_id:
            return m


rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}})
init = read(1)
rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
tools = read(2)["result"]["tools"]
names = sorted(t["name"] for t in tools)
print("server:", init["result"]["serverInfo"]["name"])
print("tools :", ", ".join(names))

# call a keyless tool end-to-end through the protocol
rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
     "params": {"name": "kev_search", "arguments": {"query": "log4j", "limit": 1}}})
res = read(3)["result"]
payload = json.dumps(res)[:200]
print("kev_search isError:", res.get("isError"), "|", payload)
proc.terminate()
expected = {"otx_search_pulses", "otx_get_pulse", "otx_lookup_indicator", "otx_subscribed_pulses", "cve_enrich",
            "kev_search", "epss_scores", "ti_build_dataset", "ti_render_report"}
ok = expected <= set(names) and not res.get("isError")
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
