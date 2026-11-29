[English](README.md) | [简体中文](README_zh.md) | [繁體中文](README_zh-Hant.md) | [日本語](README_ja.md) | [한국어](README_ko.md) | [Русский](README_ru.md)

# subflip

プロキシの共有リンクを Clash または sing-box の設定に変換する、Python ファイル1つだけのツール。依存関係なし、サーバー不要、完全オフラインで動作します。

## なぜ作ったか

自前でいくつかノードを運用していると、クライアントごとに欲しい形式がバラバラです。v2rayN は共有リンク、Clash は YAML、sing-box は独自の JSON、そしてサブスクリプションの大半は base64 の塊。よくある解決策は subconverter サービスを丸ごとデプロイすることですが、リンクを数本変換するためだけにサービスを常駐させるのは重すぎます。そこで、どのマシンにも scp してそのまま実行できる単一ファイル版を作りました。

これはサブスクリプションのホスティングでもパネルでもなく、ネットワークに一切触れません。手元にあるテキストを変換するだけです。

## 機能

- `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`（`hy2://` も可）、`tuic://` リンクを1行1件で解析
- base64 のサブスクリプションをそのまま渡しても、自動で判別してデコード
- トランスポート：tcp、websocket、grpc、httpupgrade、h2。TLS と Reality（公開鍵 / short-id / spiderX / フィンガープリント included）
- ノード名が重複した場合は自動でリネーム（`名前-2`、`名前-3`…）— 重複した名前の設定は Clash / sing-box が読み込みを拒否します
- 出力は4種類：
  - `to-clash`：`proxies:` YAML ブロック。`--full` で実行可能な完全な設定に
  - `to-singbox`：`outbounds` JSON。`--full` で完全な設定に
  - `to-links`：共有リンクを正規化して書き直す（乱れたサブスクリプションの整理に）
  - `to-sub`：リンクを1つの base64 サブスクリプションに梱包

## 使い方

```bash
# リンク -> Clash の proxies ブロック
python3 subflip.py to-clash links.txt

# リンク -> 完全な Clash 設定（mixed-port、プロキシグループ1つ、MATCH ルール）
python3 subflip.py to-clash links.txt --full -o config.yaml

# リンク -> sing-box outbounds。--full で完全な設定
python3 subflip.py to-singbox links.txt -o outbounds.json
python3 subflip.py to-singbox links.txt --full -o config.json

# base64 サブスクリプション -> 平文リンク
python3 subflip.py to-links subscription.txt

# リンク -> base64 サブスクリプション
python3 subflip.py to-sub links.txt

# パイプも使えます
cat links.txt | python3 subflip.py to-clash
```

Python 3.8+、標準ライブラリのみ。解析できない行は stderr に報告してスキップするので、1本の不良リンクで全体が止まることはありません。

`examples/` にサンプル入力と実際の出力があります。

## 変更履歴

### v1.1.0

- 新プロトコル：Hysteria2 と TUIC
- 新トランスポート：httpupgrade と h2。Reality の spiderX（`spx`）と Trojan/VMess のクライアントフィンガープリントが落ちなくなりました
- VMess の SNI を WebSocket の Host ヘッダーで勝手に補完しなくなりました
- 名前の重複を自動で解消し、Clash/sing-box が拒否する設定を出さなくなりました
- sing-box に `--full`（inbounds + selector + route）を追加。新コマンド `to-sub` でリンクを base64 サブスクリプションに梱包
- Clash の `--full` は廃止予定の `port`/`socks-port` から `mixed-port` に変更

## 正直な制限

- 変換するだけで、取得はしません。サブスクリプションの中身は自分で貼ってください。オフラインなのは意図した設計です。
- Shadowsocks のプラグインは最小限の扱いです（SIP002 の `plugin` 文字列を解釈せずそのまま引き継ぎます）。

## ライセンス

MIT
