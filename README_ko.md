[English](README.md) | [简体中文](README_zh.md) | [繁體中文](README_zh-Hant.md) | [日本語](README_ja.md) | [한국어](README_ko.md) | [Русский](README_ru.md)

# subflip

프록시 공유 링크를 Clash 또는 sing-box 설정으로 바꿔 주는 Python 파일 하나로 된 도구. 의존성 없음, 서버 불필요, 완전 오프라인.

## 왜 만들었나

직접 운영하는 노드가 몇 개 있는데, 클라이언트마다 원하는 형식이 다릅니다. v2rayN은 공유 링크를, Clash는 YAML을, sing-box는 자체 JSON을 원하고, 구독은 대부분 base64 덩어리입니다. 흔한 해법은 subconverter 서비스를 통째로 배포하는 것인데, 링크 몇 개 변환하자고 서비스를 상주시키는 건 너무 무겁다고 느꼈습니다. 그래서 어느 머신에든 scp해서 바로 실행할 수 있는 단일 파일 버전을 만들었습니다.

이건 구독 호스팅도, 패널도 아니고, 네트워크에 절대 손대지 않습니다. 이미 손에 있는 텍스트만 변환합니다.

## 기능

- `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`(`hy2://`도 가능), `tuic://` 링크를 한 줄에 하나씩 파싱
- base64 구독 덩어리를 그대로 넣어도 자동으로 알아채고 디코딩
- 전송 방식: tcp, websocket, grpc, httpupgrade, h2. TLS와 Reality(공개 키 / short-id / spiderX / 지문 포함)
- 노드 이름이 중복되면 자동으로 이름 변경(`이름-2`, `이름-3`…) — 이름이 중복된 설정은 Clash와 sing-box가 로드를 거부합니다
- 출력 4가지:
  - `to-clash`: `proxies:` YAML 블록, `--full`을 붙이면 바로 실행 가능한 전체 설정
  - `to-singbox`: `outbounds` JSON, `--full`을 붙이면 전체 설정
  - `to-links`: 링크를 정규화해서 다시 쓰기(엉망인 구독 정리에 유용)
  - `to-sub`: 링크를 base64 구독 덩어리 하나로 다시 묶기

## 사용법

```bash
# 링크 -> Clash proxies 블록
python3 subflip.py to-clash links.txt

# 링크 -> 전체 Clash 설정(mixed-port, 프록시 그룹 1개, MATCH 규칙)
python3 subflip.py to-clash links.txt --full -o config.yaml

# 링크 -> sing-box outbounds, --full이면 전체 설정
python3 subflip.py to-singbox links.txt -o outbounds.json
python3 subflip.py to-singbox links.txt --full -o config.json

# base64 구독 -> 평문 링크
python3 subflip.py to-links subscription.txt

# 링크 -> base64 구독
python3 subflip.py to-sub links.txt

# 파이프도 됩니다
cat links.txt | python3 subflip.py to-clash
```

Python 3.8+, 표준 라이브러리만 사용. 파싱할 수 없는 줄은 stderr에 보고하고 건너뛰므로, 나쁜 링크 하나 때문에 전체가 멈추지 않습니다.

`examples/`에 샘플 입력과 실제 출력이 있습니다.

## 변경 기록

### v1.1.0

- 새 프로토콜: Hysteria2, TUIC
- 새 전송 방식: httpupgrade, h2. Reality의 spiderX(`spx`)와 Trojan/VMess 클라이언트 지문이 더 이상 누락되지 않음
- VMess의 SNI를 WebSocket Host 헤더로 임의로 채우지 않음
- 중복 이름을 자동 정리해 Clash/sing-box가 거부하는 설정을 만들지 않음
- sing-box에 `--full`(inbounds + selector + route) 추가. 링크를 base64 구독으로 묶는 `to-sub` 명령 추가
- Clash `--full`이 구식 `port`/`socks-port` 조합 대신 `mixed-port` 사용

## 솔직한 한계

- 변환만 합니다. 구독을 가져오지는 않습니다. 내용은 직접 붙여 넣으세요. 오프라인인 건 의도한 설계입니다.
- Shadowsocks 플러그인은 기본만 처리합니다(SIP002 `plugin` 문자열을 해석하지 않고 그대로 전달).

## 라이선스

MIT
