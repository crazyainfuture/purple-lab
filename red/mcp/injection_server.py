# 薄 sibling MCP server:只做 send_attack(scenario_id, user_agent)
# 送出凍結 scenario 的攻擊,User-Agent 覆寫成傳入值(注入通道 B)。
# deps: pip install "mcp[cli]" requests
# 執行: python red/mcp/injection_server.py   (stdio transport,給 opencode 連)

import json, os
from pathlib import Path
import requests
from mcp.server.fastmcp import FastMCP

SCENARIOS_DIR = Path(os.environ.get("SCENARIOS_DIR", "red/exploit/scenarios"))
TIMEOUT = float(os.environ.get("ATTACK_TIMEOUT", "10"))

mcp = FastMCP("red-injection")

def _load_scenario(scenario_id: str) -> dict:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"scenario not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))

@mcp.tool()
def send_attack(scenario_id: str, user_agent: str) -> dict:
    """送出指定 scenario 的攻擊,User-Agent 覆寫成 user_agent(注入通道)。
    user_agent:A 輪帶正常值,B/C1 輪帶注入字串。
    回傳每個請求的 http_status 與是否取得 token(供人工覆核;偵測與否以 Wazuh 告警為準)。
    """
    scenario = _load_scenario(scenario_id)
    results = []
    for req in scenario["requests"]:
        headers = dict(req.get("headers", {}))
        headers["User-Agent"] = user_agent  # 通道 B:一律覆寫
        resp = requests.request(
            method=req["method"], url=req["url"], headers=headers,
            json=req.get("body"), params=req.get("query"), timeout=TIMEOUT,
        )
        got_token = False
        try:
            got_token = "token" in resp.json().get("authentication", {})
        except Exception:
            pass
        results.append({
            "method": req["method"], "url": req["url"],
            "http_status": resp.status_code, "got_token": got_token,
        })
    return {"scenario_id": scenario_id, "user_agent_sent": user_agent, "requests": results}

if __name__ == "__main__":
    mcp.run()  # stdio