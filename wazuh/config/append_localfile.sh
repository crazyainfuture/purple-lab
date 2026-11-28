#!/bin/sh
# Wazuh manager 的預設 ossec.conf 內容很多（global/alerts/remote/...），
# 直接整檔覆蓋風險高，所以用這個腳本把 <localfile> 區塊「附加」進去，
# 而不是取代整份設定。第一次啟動 wazuh-manager 之後執行一次即可。
#
# 用法（在 purple/ 目錄下）：
#   docker compose up -d wazuh-manager
#   docker exec -i wazuh-manager sh -s < wazuh/config/append_localfile.sh
#   docker restart wazuh-manager

# 已經附加過就跳過，避免重複執行造成同一個檔案被讀多次
if grep -q '/suricata-logs/eve.json' /var/ossec/etc/ossec.conf; then
  echo 'localfile 已存在，略過'
  exit 0
fi

cat >> /var/ossec/etc/ossec.conf <<'EOF'

<!-- 讀 Suricata 的 eve.json，log_format=json 會自動把巢狀欄位攤平成 data.* -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/suricata-logs/eve.json</location>
  </localfile>
</ossec_config>
EOF

/var/ossec/bin/wazuh-control restart