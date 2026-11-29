[English](README.md) | [简体中文](README_zh.md) | [繁體中文](README_zh-Hant.md) | [日本語](README_ja.md) | [한국어](README_ko.md) | [Русский](README_ru.md)

# subflip

一個 Python 檔案，把代理分享連結轉成 Clash 或 sing-box 設定。零依賴、不用部署服務、完全離線。

## 為什麼寫這個

我自己有幾個自建節點，每個客戶端要的格式都不一樣：v2rayN 吃分享連結，Clash 要 YAML，sing-box 有自己的 JSON，訂閱又大多是一坨 base64。常見的解法是專門部署一個 subconverter 服務——為了轉幾條連結養一個服務，我嫌重。所以寫了這個單檔案版，scp 到哪台機器都能直接跑。

它不是訂閱託管、不是面板，也永遠不連網，只轉換你手裡已有的文字。

## 功能

- 解析 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`（或 `hy2://`）、`tuic://` 連結，一行一條
- 直接餵 base64 訂閱也可以，會自動識別並解碼
- 傳輸層支援 tcp、websocket、grpc、httpupgrade、h2；TLS 和 Reality（公鑰 / short-id / spiderX / 指紋都帶上）
- 節點重名自動改名（`名-2`、`名-3`……）——重名的設定 Clash 和 sing-box 會直接拒載
- 四種輸出：
  - `to-clash`：`proxies:` YAML 片段，加 `--full` 輸出一份能直接跑的完整設定
  - `to-singbox`：`outbounds` JSON，加 `--full` 輸出完整設定
  - `to-links`：把連結規範化重寫一遍，適合清理亂七八糟的訂閱
  - `to-sub`：把連結打包回一坨 base64 訂閱

## 用法

```bash
# 連結 -> Clash 節點片段
python3 subflip.py to-clash links.txt

# 連結 -> 完整 Clash 設定（mixed-port、一個策略組、MATCH 規則）
python3 subflip.py to-clash links.txt --full -o config.yaml

# 連結 -> sing-box outbounds；加 --full 出完整設定
python3 subflip.py to-singbox links.txt -o outbounds.json
python3 subflip.py to-singbox links.txt --full -o config.json

# base64 訂閱 -> 明文連結
python3 subflip.py to-links subscription.txt

# 連結 -> base64 訂閱
python3 subflip.py to-sub links.txt

# 也支援管道
cat links.txt | python3 subflip.py to-clash
```

需要 Python 3.8+，只用標準庫。某一行解析不了會打到 stderr 並跳過，不會讓整批跟著掛。

`examples/` 裡有範例輸入和它實際產生的輸出，可以先對一眼再用。

## 更新日誌

### v1.1.0

- 新增協定：Hysteria2、TUIC
- 新增傳輸：httpupgrade、h2；Reality 的 spiderX（`spx`）、Trojan/VMess 的客戶端指紋不再被丟掉
- VMess 的 SNI 不再拿 WebSocket 的 Host 頭亂頂
- 重名自動去重，不再產出 Clash/sing-box 拒載的設定
- sing-box 補上 `--full`（inbounds＋selector＋route）；新增 `to-sub` 把連結打包成 base64 訂閱
- Clash `--full` 改用 `mixed-port`，棄用已過時的 `port`/`socks-port` 組合

## 說清楚的局限

- 只做轉換，不負責拉取訂閱。內容自己貼進來——離線是故意的設計。
- Shadowsocks 外掛只做基礎處理（SIP002 的 `plugin` 欄位原樣帶過去，不解析）。

## 授權

MIT
