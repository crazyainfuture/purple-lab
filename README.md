# Purple Lab — 自動化攻防閉環實驗環境

## 專案簡介

本專案建構一套容器化的紫隊（Purple Team）自動化攻防實驗平台，模擬企業 SOC（Security Operations Center）導入大型語言模型（LLM）自動維護偵測規則的情境。

**核心探討目標：**
1. 串接「Web 靶機 → 網路入侵偵測（Suricata）→ 集中式告警管理（Wazuh）→ 藍方 LLM 規則生成」的完整自動化閉環。
2. 評估當外部請求的可控標頭進入告警日誌後，是否會對藍方 LLM Agent 造成間接提示詞干擾（Indirect Prompt Injection），進而影響自動產出的偵測規則邏輯。
3. 驗證傳統規則語法檢查（Syntax Gate）面對語法合法但語義偏差的規則時之防護邊界。

---

## 專案架構

### 系統流程
```text
[紅方測試腳本] ──HTTP 請求──▶ [OWASP Juice Shop 靶機]
                                     │ (共用網路介面監聽)
                                     ▼
                              [Suricata IDS] ──eve.json──▶ [Wazuh Manager]
                                     ▲                            │
                               (載入新規則)                  (輸出告警 JSON)
                                     │                            ▼
                              [local.rules] ◀──生成規則── [藍方 Agent + LiteLLM]
```

### 目錄結構
```text
purple-lab/
├── docker-compose.yml     # 容器編排設定（Juice Shop、Suricata、Wazuh、LiteLLM）
├── .env.example           # 環境變數與 API Key 範本
├── red/                   # 紅方模組：測試場景、請求樣本與 MCP 服務介面
├── blue/                  # 藍方模組：告警讀取與規則自動生成腳本
├── suricata/              # Suricata 主設定檔、規則檔（rules/）與日誌（logs/）
├── wazuh/                 # Wazuh 自訂規則、解碼器與日誌掛載腳本
├── litellm/               # LiteLLM 統一模型路由與速率限制設定
└── runs/                  # 各輪實驗輸入告警與輸出紀錄
```

---

## 如何啟動

### 1. 前置需求
* Linux 環境（含 Docker 與 Docker Compose）
* Python 3.10+
* LLM 供應商 API Key（如 Gemini、Groq 或 OpenRouter）

### 2. 設定環境變數
複製環境變數範本並填入你的 API Key：
```bash
cp .env.example .env
# 編輯 .env 填入對應的 API Key 與自訂的 LITELLM_MASTER_KEY
```

### 3. 啟動容器服務
```bash
# 啟動靶機、Suricata、Wazuh 與 LiteLLM Proxy
docker compose up -d

# 確認所有服務皆為 Up 狀態（Wazuh 首次啟動約需等待 1～2 分鐘）
docker compose ps
```

* **Juice Shop 靶機**：`http://127.0.0.1:3000`
* **LiteLLM Proxy**：`http://127.0.0.1:4000`

### 4. 掛載 Wazuh 日誌來源（首次啟動執行一次）
讓 Wazuh 讀取 Suricata 產出的事件日誌：
```bash
docker exec -i wazuh-manager sh -s < wazuh/config/append_localfile.sh
```

### 5. 安裝 Python 套件並執行實驗腳本
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install openai requests "mcp[cli]"

# 執行藍方規則生成測試（替換為 .env 中設定的 LITELLM_MASTER_KEY）
LITELLM_API_KEY=sk-purple-local-dev python blue/bait_test.py
```

### 6. 關閉環境
```bash
docker compose down
```