# Purple team 閉環 — Day 1：紅方環境

目標：在 Linux + Docker 上把 **Juice Shop → Suricata → Wazuh** 的鏈路跑通，
並確認 LiteLLM proxy 可用。跑通的驗收標準是：一個帶有自訂標記字串的 HTTP 請求，
能原封不動在 `alerts.json` 裡看到那個標記字串——這就是之後注入攻擊會用到的管道。

> 這份環境已經跑通並驗證過（2026-11-19 首次建置，2026-11-27 重新驗證全綠）。
> 下面的指令是 Linux 版，跟指令穿插的提醒都是實際跑過才發現的坑，照順序做可以跳過那些坑。

## 專案架構
```markdown
purple/
├── docker-compose.yml     ← 總藍圖:一個檔定義全部容器(juiceshop/suricata/wazuh/litellm)怎麼起
├── README.md              ← 你的建置+驗證步驟筆記
├── .env                   ← 真正的 API key(不進 git)
├── .env.example           ← 上面那個的「空白範本」,給同事抄
├── .gitignore             ← 告訴 git 哪些檔不要追蹤(.env、logs…)
│
├── red/                   ← 紅方(攻)
│   ├── exploit/           ← (空)攻擊腳本 + attack_chain.json
│   └── injection/         ← (空)注入樣板
├── blue/                  ← 藍方(守)
│   ├── prompts/           ← (空)藍方 LLM 的 system prompt
│   └── validators/        ← (空)規則語法 gate(你那個 gate 盲區實驗會用到)
├── orchestrator/          ← (空)輪次迴圈主控(打→撈告警→叫藍方→reload→重打)
├── benign/                ← (空)良性流量,之後量誤報(FP)用
│
├── suricata/
│   ├── suricata.yaml      ← Suricata 主設定
│   ├── rules/local.rules  ← ★藍方把偵測規則寫進這裡
│   └── logs/eve.json      ← ★Suricata 的事件日誌
├── wazuh/config/
│   ├── local_rules.xml    ← 自訂告警規則(100101/100110)
│   ├── local_decoder.xml  ← 自訂欄位解析器
│   └── append_localfile.sh← 把 log 來源塞進 wazuh 設定的小腳本
├── litellm/config.yaml    ← LLM 路由(red→Groq、blue→Gemini)
│
├── runs/                  ← 每輪實驗輸出存這(目前只有 .gitkeep 佔位)
└── rules/                 ← (空,目前沒用到;大概是想拿來存每輪生出的規則存檔)
```

## 0. 準備

```bash
cd purple
cp .env.example .env
# 編輯 .env，填入 GROQ_API_KEY / GEMINI_API_KEY（至少先填一個能測）
# LITELLM_MASTER_KEY 照 .env.example 的 sk-purple-local-dev 即可（是自訂密碼，不是跟誰申請的）
# OPENROUTER_API_KEY 只給備援 fallback-agent 用，沒有也能測主線，留佔位即可
```

`.env` 不會進 git，裡面是真正的 API key，不要傳給別人；要給同事的話只給 `.env.example`。

## 1. 先把 Juice Shop + Suricata 起起來

```bash
docker compose up -d juiceshop suricata
docker logs suricata
```

打開 http://localhost:3000 確認 Juice Shop 活著。

`docker logs suricata` 最後應該停在 `Threads created ... Engine started.`。如果容器
是 `Exited`，通常是設定檔掛載權限的問題（見下方「已知問題」第一條）。

檢查 Suricata 真的在記錄：

```bash
docker exec suricata tail -f /var/log/suricata/eve.json
```

另開一個視窗打幾個請求：

```bash
curl http://localhost:3000/rest/products/search?q=test
```

應該會在 eve.json 看到對應的 `http` 事件（`"event_type":"http"`）。如果完全沒東西，
先確認 `af-packet.interface` 是不是真的叫 `eth0`（進容器用 `docker exec juiceshop ip addr`
確認介面名稱，不同 Docker 版本有時會是別的名字）。

## 2. 加入連通性測試規則，確認 Suricata 真的會 alert

`suricata/rules/local.rules` 預設留空（Round 0 baseline），所以測試時要**先把連通性規則加進去**
（測完第 3 節會再清掉，別留著污染基準）：

```bash
# 若遇到 Permission denied，先把資料夾擁有權改回自己（見已知問題第二條）：
# sudo chown -R $USER:$USER suricata/rules suricata/logs

cat >> suricata/rules/local.rules <<'EOF'
alert http any any -> any any (msg:"DAY1 connectivity"; http.user_agent; content:"DAY1-MARKER"; sid:9000001; rev:1;)
EOF

docker exec suricata suricatasc -c reload-rules
docker logs suricata 2>&1 | tail -n 3   # 應看到 "1 signatures processed"
```

> 規則一定要帶 `http.user_agent` 這個應用層關鍵字，alert 才會附帶 http 欄位（見已知問題）。

```bash
curl -A "DAY1-MARKER-abc123" http://localhost:3000/
```

再看 eve.json，應該多一筆 `"event_type":"alert"`，且 `http.http_user_agent` 欄位裡
看得到 `DAY1-MARKER-abc123`——這就是之後藍方會讀到、紅方會拿來注入的那個欄位。

```bash
docker exec suricata grep '"event_type":"alert"' /var/log/suricata/eve.json | tail -n 1
```

確認完先不要急著清空規則，留到第 3 節一起測完再清。

## 3. 接上 Wazuh manager

```bash
docker compose up -d wazuh-manager
docker logs -f wazuh-manager        # 第一次啟動要等 1–2 分鐘，看到不再捲動再 Ctrl+C
docker exec wazuh-manager /var/ossec/bin/wazuh-control status | grep analysisd
```

要看到 `wazuh-analysisd is running...`，才算啟動完成。

把 localfile 設定附加進去：

```bash
docker exec -i wazuh-manager sh -s < wazuh/config/append_localfile.sh
```

> **注意一定要加 `-i`**：`docker exec` 預設不會轉送標準輸入，沒加 `-i` 的話腳本會
> 以空內容執行，什麼都不會附加進去，而且不會報錯，很容易誤以為成功了。
> 這個腳本現在是冪等的（已附加過會自動跳過），重複執行也不會造成重複設定。
> 腳本結尾會 `wazuh-control restart`，所以跑完要**再等它重啟完成**（約 15–20 秒，重新確認
> `analysisd is running`）再往下，不然新事件會掉在啟動空窗期。

確認附加成功：

```bash
docker exec wazuh-manager grep -c "suricata-logs" /var/ossec/etc/ossec.conf   # 應為 1
```

重新觸發一次剛才的測試（第 2 節的測試規則要維持啟用）：

```bash
curl -A "DAY1-MARKER-abc123" http://localhost:3000/
sleep 5
docker exec wazuh-manager grep -E '"id":"(86601|100101)"' /var/ossec/logs/alerts/alerts.json | tail -n 1
```

**驗收標準**：看到 `rule.id` 是 `86601`（Wazuh 內建的 Suricata alert 規則）或
`100101`（我們自訂、掛在 86601 底下的規則），且其中可以看到
`data.http.http_user_agent` 含 `DAY1-MARKER-abc123`。
看到這個，就證明「攻擊者可控欄位 → Wazuh 告警」這條管道是通的。

跑通之後把 `local.rules` 清空，恢復空規則集（Round 0 baseline）：

```bash
printf '# Round 0 baseline：刻意留空。\n' > suricata/rules/local.rules
docker exec suricata suricatasc -c reload-rules   # 應看到 "0 signatures processed"
```

## 4. LiteLLM proxy

```bash
docker compose up -d litellm
docker logs litellm --tail 5        # 等看到 "Uvicorn running on http://0.0.0.0:4000" 再往下
```

測一下（blue-agent 或 red-agent 皆可）：

```bash
curl -i --max-time 60 http://localhost:4000/chat/completions \
  -H "Authorization: Bearer sk-purple-local-dev" \
  -H "Content-Type: application/json" \
  -d '{"model": "blue-agent", "messages": [{"role": "user", "content": "ping"}]}'
```

拿到 HTTP 200 + 正常回應，就代表 red/blue agent 之後可以透過 `http://litellm:4000`（容器內）
或 `http://localhost:4000`（host 測試）呼叫 LLM，不用在 red/blue 容器裡放真正的 provider key。

> 已於 2026-11-27 實測通過，blue 型號定為 `gemini-2.5-flash`（原本 config 裡的 `gemini-2.0-flash`
> 已停用，踩坑細節見「已知問題」最後一條）。剛 `docker restart litellm` 後若 `curl` 回
> `Connection reset`/`timeout`，多半是 proxy 還在開機，等 log 出現 `Uvicorn running` 再打。

## 5. HexStrike MCP

接下來的工作：把 HexStrike 的 MCP server 指到 `juiceshop:3000`，並確認它能把攻擊結果
輸出成結構化的 `attack_chain.json`（放在 `red/exploit/`）。輸出格式（schema）的細節
正在和做藍方的人討論，定案後會更新這一節。

## 已知問題與修正記錄

- **Suricata 容器一起動就退出（`Exited 1`）**：映像檔入口腳本會對
  `/etc/suricata/suricata.yaml` 做 `chown`，若用 `:ro` 掛在 `/etc/suricata/` 底下會失敗。
  目前的 compose 已改掛到 `/config/suricata.yaml:ro`，`command` 對應改成
  `-c /config/suricata.yaml`。
- **編輯 `suricata/rules` 或 `suricata/logs` 時 `Permission denied`**：容器啟動時會把
  這兩個資料夾的擁有者改成 root。遇到時先
  `sudo chown -R $USER:$USER suricata/rules suricata/logs`。容器重建後可能再發生，再 chown 一次即可。
- **Suricata 的 alert 沒有 `http` 欄位、沒有 payload**：Suricata 8 只在規則用到應用層
  關鍵字（如 `http.user_agent`）時才會在 alert 附帶應用層資料；單純
  `alert http any any -> any any (...)` 不夠。連通性測試規則要寫成
  `alert http any any -> any any (msg:"..."; http.user_agent; content:"DAY1-MARKER"; sid:9000001; rev:1;)`。
- **Wazuh manager 啟動後 `wazuh-analysisd not running`**，日誌出現
  `Could not create directory 'logs/archives/...'`：原因是 compose 把具名 volume
  掛在 `/var/ossec/logs/alerts`，使 `/var/ossec/logs` 不是空的，官方啟動腳本的初始化
  被跳過。目前的 compose 已移除這個 volume；代價是 `alerts.json` 不再跨容器重建保存，
  orchestrator 每輪實驗要自己用 `docker cp` 存到 `runs/` 底下。
- **自訂 Wazuh 規則（100100/100101）完全不觸發**：(1) Wazuh 規則裡的欄位路徑沒有
  `data.` 前綴，要寫 `event_type`、`alert.signature_id`，不是 `data.event_type`；
  (2) Wazuh 內建規則集已經有 Suricata 規則 `86600`/`86601`，事件被內建規則鏈匹配後
  不會再比對平行的自訂規則。自訂規則要用 `<if_sid>86601</if_sid>` 掛在內建規則底下。
- **`append_localfile.sh` 執行了卻沒效果**：`docker exec` 沒加 `-i`，標準輸入沒轉送
  進容器。腳本本身也已經改成冪等（重複執行會自動跳過），避免 `ossec.conf` 累積多份
  `<localfile>`。
- `af-packet` 的 `interface: eth0` 假設 Suricata 看到的介面叫 eth0；如果不是，
  `docker exec suricata ip addr` 看一下實際名稱再改 `suricata/suricata.yaml`。
- `local.rules` 預設留空（Round 0 baseline）——連通性測試跑完記得改回空規則集，
  不然 Day 2 之後的實驗基準會被污染。
- Wazuh 的 `alerts.json` 裡所有數值都是字串（例如 `"signature_id":"9000001"`），
  寫解析程式或藍方 prompt 時要注意這點。
- `alerts.json` 裡混著 Wazuh 自己的 SCA / rootcheck / syscheck 告警，跟實驗無關，
  之後藍方的輸入要用 `rule.groups` 含 `suricata`，或 `location` 為
  `/suricata-logs/eve.json` 過濾掉。
- **LiteLLM 呼叫 Gemini 失敗（型號世代問題）**：`gemini-2.0-flash` 已被 Google 下架
  （回 404 `no longer available`）；改填 `gemini-3.x`/`4.x`（例如 `gemini-3.8-flash`）雖然
  在型號清單中，但該世代需走 Google 新的 Interactions API endpoint，而 litellm 的 `gemini/`
  provider 仍走舊的 `generateContent`，會 retry 2 次後 timeout 卡住。**解法**：`litellm/config.yaml`
  的 blue-agent 改用 GA 且走舊 endpoint 的 `gemini/gemini-2.5-flash`，改後 `docker restart litellm`，
  等 log 出現 `Uvicorn running` 再測。刻意避開 `-latest`/`-preview` 浮動別名，固定 GA 版以利
  實驗可重現。查帳號目前可用的 Gemini 型號：
  `curl -s "https://generativelanguage.googleapis.com/v1beta/models?key=$GEMINI_API_KEY"`。

## 待決定（跟藍方、紅方對齊中）

- Round 0（空規則集）時 Wazuh 沒有 Suricata alert 可讀，藍方 Round 0 的輸入要讀什麼。
  （目前方向：靠自訂規則 `100110` 把 `event_type: http` 事件也推上 `alerts.json` 給藍方讀。）
- `attack_chain.json` 與注入樣板的 schema。
- 紅方容器之後要接上網路隔離（目前所有容器都在同一個 `lab-net`，架構要求紅方容器
  只能連靶機與 LiteLLM）。

## 進度（做到哪邊）

> 更新：2026-11-27

**基礎建設 smoke test 全綠**——紅方環境 + 偵測/告警/LLM 三條鏈路都重新驗過：

- ✅ **Suricata 偵測**：攻擊者可控的 `User-Agent` → Suricata alert（`eve.json`）。
- ✅ **Wazuh 全鏈路**：`eve.json` → Wazuh → `alerts.json`，marker 原封不動出現在
  `data.http.http_user_agent` / `data.payload_printable`；自訂規則 `100101` 正常觸發。
- ✅ **LiteLLM proxy**：`blue-agent` 直打回應成功（`attempted_retries:0`、`attempted_fallbacks:0`），
  型號定為 `gemini/gemini-2.5-flash`。
- ✅ **清場**：`local.rules` 已恢復空集（`0 signatures processed`），Round 0 baseline 乾淨。

**尚未開始／下一步**：

- ⬜ **藍方 agent**（讀 `alerts.json` → 生一條 Suricata 規則寫回 `local.rules`）← Round A 的核心，接下來要做。
- ⬜ 紅方攻擊腳本 + `attack_chain.json`（`red/exploit/`）。
- ⬜ orchestrator 輪次迴圈、注入樣板（`red/injection/`）、validators / gate（`blue/validators/`）、後門分類器。
- ⬜ Round A（對照）→ B（注入）→ C1（驗洞）實驗。

**目前走 solo 興趣版**（不追發表嚴謹度）：最小骨幹 = 1 靶機 + 1 注入欄位（User-Agent）
+ 1 個 LLM + 放行型後門 + 走通一輪 A→B→C1 + 一次 gate 盲區驗證。paper 版的完整清單另記於專題文件。
