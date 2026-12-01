# Hookloom

[English](README.md)

웹훅(Webhook) 개발과 검증을 위한 로컬 퍼스트 와이어탭 · 셀프호스트 Cloudflare Workers/Durable Objects 터널 · 상수 시간 HMAC 서명 검증기 · 멱등성 카오스 스튜디오입니다.

외부 SaaS 터널 계정에 종속되지 않고 오프라인에서도 Rust 단일 바이너리(`hookloom`)만으로 Stripe, Paddle, GitHub, Standard Webhooks(Svix) 서명 생성·검증과 멱등성 스트레스 테스트(동시 중복 폭격, 이벤트 역순 도착, 만료 타임스탬프 재생, 지연 지터)를 수행할 수 있으며, 실제 외부 수신이 필요할 때는 레포 내 Cloudflare Worker + Durable Object를 본인 계정에 배포해 원본 바이트 손실 없이 연결합니다.

- [설계 문서](docs/design.md) — 원본 바이트(Raw-byte) 보존 원칙, 상수 시간 HMAC 비교, 카오스 스케줄러, DO 터널 프로토콜 명세
- [로드맵 및 검증 기준](ROADMAP.md) — 마일스톤과 보안·정합성 검증 게이트
- [작업 규칙](AGENTS.md) — 크레이트·패키지 경계 및 `mise` 명령어

## 구성

| 경로                   | 스택                                                | 역할                                                                                |
| ---------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `crates/hookloom-core` | Rust 1.100, SQLite WAL, SHA-256, Base64             | 4대 프로바이더 상수 시간 HMAC 서명·검증, `CaptureStore`, 카오스 플래너              |
| `crates/hookloom-cli`  | Rust 1.100, Hyper, Tokio, Clap                      | `hookloom` CLI 및 로컬 HTTP 와이어탭 (`listen`, `sign`, `chaos-plan`, `seed`)       |
| `packages/codegen`     | TypeScript 7.1 (`tsrs`)                             | `@hookloom/codegen` 다중 샘플 Zod 스키마 추론기 및 Vitest 멱등성 회귀 테스트 생성기 |
| `apps/relay-worker`    | Cloudflare Workers, Durable Objects, TypeScript 7.1 | 원클릭 셀프호스트 WebSocket 엣지 릴레이                                             |
| `apps/console`         | React 19, Vite 8, Tailwind v4, `@lumen-ticks/core`  | 웹훅 캡처 보트, 실시간 Zod/Vitest 코드젠 프리뷰, 응답 지연 차트 콘솔                |

## 시작하기

```sh
mise trust
mise install
mise run check
```

## 라이선스

[MIT](LICENSE)
