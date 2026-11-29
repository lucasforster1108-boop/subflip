[English](README.md) | [简体中文](README_zh.md) | [繁體中文](README_zh-Hant.md) | [日本語](README_ja.md) | [한국어](README_ko.md) | [Русский](README_ru.md)

# subflip

One Python file that flips proxy share links into Clash or sing-box configs. No server, no dependencies, works offline.

## Why I wrote this

I run a few self-hosted nodes, and every client wants a different format. v2rayN eats share links, Clash wants YAML, sing-box wants its own JSON, and half the subscriptions out there are just base64 blobs. The usual fix is deploying a whole subconverter service, which felt like renting a truck to move a chair. So I wrote the converter I actually needed: a single file I can scp anywhere and run.

It is not a subscription host, not a panel, and it never touches the network. It just converts text you already have.

## What it does

- Parses `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://` (or `hy2://`) and `tuic://` links, one per line
- Feeding it a base64 subscription blob works too — it detects and decodes it first
- Transports: tcp, websocket, grpc, httpupgrade, h2; TLS and Reality (public key / short id / spiderX / fingerprint included)
- Duplicate node names are renamed automatically (`name-2`, `name-3`, …) — Clash and sing-box refuse configs with duplicate names
- Outputs:
  - `to-clash` — a `proxies:` YAML block, or a complete runnable config with `--full`
  - `to-singbox` — an `outbounds` JSON document, or a complete runnable config with `--full`
  - `to-links` — normalized share links (handy for cleaning up a messy subscription)
  - `to-sub` — the links packed back into a single base64 subscription blob

## Usage

```bash
# links -> Clash proxies block
python3 subflip.py to-clash links.txt

# links -> complete Clash config (mixed port, one proxy group, MATCH rule)
python3 subflip.py to-clash links.txt --full -o config.yaml

# links -> sing-box outbounds, or a complete config with --full
python3 subflip.py to-singbox links.txt -o outbounds.json
python3 subflip.py to-singbox links.txt --full -o config.json

# a base64 subscription -> plain links
python3 subflip.py to-links subscription.txt

# links -> one base64 subscription blob
python3 subflip.py to-sub links.txt

# stdin works too
cat links.txt | python3 subflip.py to-clash
```

Python 3.8+, standard library only. If a line can't be parsed it gets reported on stderr and skipped — one rotten link doesn't kill the batch.

See `examples/` for sample input and the exact output it produces.

## Changelog

### v1.1.0

- New protocols: Hysteria2 and TUIC
- New transports: httpupgrade and h2; Reality spiderX (`spx`) and Trojan/VMess client fingerprints are no longer dropped
- VMess SNI is no longer silently filled from the WebSocket Host header
- Duplicate names are de-duplicated instead of producing configs Clash/sing-box reject
- sing-box gained `--full` (inbounds + selector + route); new `to-sub` command packs links into a base64 subscription
- Clash `--full` now uses `mixed-port` instead of the deprecated `port`/`socks-port` pair

## Honest limits

- It converts, it doesn't fetch. Paste the subscription content yourself; the tool stays offline on purpose.
- Shadowsocks plugin support is basic (SIP002 `plugin` string is carried over, not interpreted).

## License

MIT
