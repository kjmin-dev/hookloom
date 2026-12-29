# Webhook Testkit

[English](README.md)

웹훅(Webhook) 개발과 검증을 위한 로컬 퍼스트 와이어탭 · 셀프호스트 Cloudflare Workers/Durable Objects 터널 · 상수 시간 HMAC 서명 검증기 · 멱등성 카오스 스튜디오입니다.

외부 SaaS 터널 계정에 종속되지 않고 오프라인에서도 Rust 단일 바이너리(`webhook-testkit`)만으로 Stripe, Paddle, Polar, 토스페이먼츠, 포트원, Shopify, GitHub, Standard Webhooks, Clerk(Svix), Linear, ElevenLabs 서명 생성·검증, 실제와 같은 서명된 이벤트 체인 시뮬레이션(`webhook-testkit simulate`), 멱등성 스트레스 테스트(동시 중복 폭격, 이벤트 역순 도착, 만료 타임스탬프 재생, 지연 지터)를 수행할 수 있으며, 실제 외부 수신이 필요할 때는 레포 내 Cloudflare Worker + Durable Object를 본인 계정에 배포해 원본 바이트 손실 없이 연결합니다.

- [설계 문서](docs/design.md) — 원본 바이트(Raw-byte) 보존 원칙, 상수 시간 HMAC 비교, 카오스 스케줄러, DO 터널 프로토콜 명세
- [로드맵 및 검증 기준](ROADMAP.md) — 마일스톤과 보안·정합성 검증 게이트
- [작업 규칙](AGENTS.md) — 크레이트·패키지 경계 및 `mise` 명령어

## 구성

| 경로                          | 스택                                                | 역할                                                                                                                                |
| ----------------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `crates/webhook-testkit-core` | Rust 1.100, SQLite WAL, SHA-256, Base64             | 프로바이더별 상수 시간 HMAC 서명·검증, `CaptureStore`, 카오스 플래너, 시뮬레이션 시나리오                                           |
| `crates/webhook-testkit-cli`  | Rust 1.100, Hyper, Tokio, Clap                      | `webhook-testkit` CLI 및 로컬 HTTP 와이어탭 (`listen`, `connect`, `simulate`, `chaos plan`, `chaos run`, `ci-gate`, `sign`, `seed`) |
| `packages/codegen`            | TypeScript 7.1 (`tsrs`)                             | `@webhook-testkit/codegen` 다중 샘플 Zod 스키마 추론기 및 Vitest 멱등성 회귀 테스트 생성기                                          |
| `apps/relay-worker`           | Cloudflare Workers, Durable Objects, TypeScript 7.1 | 원클릭 셀프호스트 WebSocket 엣지 릴레이                                                                                             |
| `apps/console`                | React 19, Vite 8, Tailwind v4, `@lumen-ticks/core`  | 웹훅 캡처 보트, 페이로드 편집·재서명 재전송, 실시간 Zod/Vitest 코드젠 프리뷰, 응답 지연 차트 콘솔                                   |

## 시작하기

```sh
cargo install webhook-testkit
```

Rust 1.100 이상과 C 컴파일러가 필요합니다(SQLite를 함께 빌드합니다). 이 레포를 체크아웃해서 쓸 때는 `mise trust && mise install`을 한 번 실행하고, `webhook-testkit` 대신 `cargo run -p webhook-testkit --`를 씁니다. 모든 검사는 `mise run check`로 돌립니다.

## 로컬 앱이 받는 웹훅 지켜보기

Stripe CLI(또는 다른 로컬 발신자)와 앱 사이에 와이어탭을 둡니다.

```sh
stripe listen --forward-to localhost:4242/webhooks/stripe
webhook-testkit listen --forward http://localhost:3000 --secret whsec_...
```

앱은 원본 바이트와 헤더를 그대로 받고, Stripe는 앱의 응답을 받으며, 모든 전달은 콘솔과 `chaos run`에서 쓸 수 있도록 `webhook-testkit.db`에 남습니다. `--secret`은 `stripe listen`이 출력하는 값이고, 캡처에 검증 여부를 표시하는 데만 씁니다. 릴레이도 Cloudflare 계정도 필요 없습니다.

로컬 주소로 테스트 이벤트를 보내 주는 도구는 다른 프로바이더에도 있습니다. 앱 대신 와이어탭을 가리키게 합니다.

| 프로바이더 | 명령                                                                                                                                           | `listen`의 `--secret`                |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| Polar      | `polar webhook listen http://localhost:4242/webhooks/polar`, 이어서 `polar webhook trigger order.paid`                                         | 명령이 출력하는 값(`--print-secret`) |
| GitHub     | `gh webhook forward --repo=OWNER/REPO --events=push --url=http://localhost:4242/webhooks/github --secret=dev`(확장 `cli/gh-webhook`)           | 직접 지정한 값                       |
| Shopify    | `shopify app webhook trigger --topic=orders/create --api-version=2026-10 --address=http://localhost:4242/webhooks/shopify --client-secret=dev` | 직접 지정한 값                       |

Paddle 시뮬레이터, 포트원 콘솔의 호출 테스트, 토스페이먼츠는 공개 주소로만 보내므로 아래 릴레이로 받습니다.

## 내 릴레이로 실제 웹훅 받기

릴레이 Worker를 본인 Cloudflare 계정에 배포하고 토큰을 등록합니다.

```sh
cd apps/relay-worker
pnpm exec wrangler deploy
openssl rand -hex 32 | tee /dev/stderr | pnpm exec wrangler secret put WEBHOOK_TESTKIT_RELAY_TOKEN
```

같은 토큰으로 CLI를 연결하고, 출력된 ingest URL(`https://<relay>/ingest/<endpoint>`)을 프로바이더 웹훅 주소로 등록합니다.

```sh
export WEBHOOK_TESTKIT_RELAY_TOKEN=<token>
webhook-testkit connect \
  --relay wss://webhook-testkit-relay.<account>.workers.dev \
  --endpoint stripe-dev \
  --forward http://localhost:3000/webhooks/stripe \
  --secret whsec_...
```

웹훅은 프로바이더가 보낸 바이트와 헤더 그대로 로컬 앱에 전달됩니다. `--provider`를 생략하면 서명 헤더로 프로바이더를 감지하고, 서명이 없거나 알 수 없는 요청도 HTTP 메서드·경로와 함께 `unknown`으로 기록합니다. 릴레이는 로컬 앱의 응답 코드를 프로바이더에 그대로 돌려주고, CLI는 전달 내역·응답 코드·지연 시간을 `webhook-testkit.db`에 기록합니다. `--secret`은 선택 사항으로, 캡처에 서명 검증 여부를 표시하는 용도입니다. `--forward`에는 `https://` 주소도 쓸 수 있고, 로컬 서버가 자체 서명이나 mkcert 인증서를 쓰면 `--forward-ca dev-ca.pem`을 함께 지정합니다. 라우트, 메시지 형식, 실패 시 응답 코드는 [설계 문서](docs/design.md#5-tunnel-protocol)에 정리되어 있습니다.

릴레이·CLI·HMAC 검증 타깃 전체 경로를 로컬 workerd에서 확인하려면 `mise run e2e:tunnel`을 실행합니다.

포트원은 `--provider portone`을 함께 지정합니다. 헤더만으로는 다른 Standard Webhooks 발신자와 구별되지 않습니다.

## 프로바이더 이벤트 체인 오프라인 시뮬레이션

프로바이더 계정 없이 실제와 같은 서명된 이벤트 체인을 핸들러로 보냅니다.

```sh
webhook-testkit simulate stripe subscription-lifecycle \
  --target http://localhost:3000/webhooks/stripe --secret whsec_dev
webhook-testkit simulate --list
```

한 체인의 이벤트들은 같은 고객·구독·주문·이슈 ID를 공유하고, 프로바이더 고유 메타데이터 헤더를 달며, 보내는 순간에 원본 바이트로 서명됩니다. 시나리오는 구독의 갱신·결제 실패·해지(Stripe, Paddle, Polar), 일회성 결제·카드 등록·환불·분쟁(Stripe), 카드 결제·가상계좌·취소(토스페이먼츠, 포트원), 주문과 상품 변경(Shopify), 풀 리퀘스트(GitHub)를 다루고, Standard Webhooks, Clerk, Linear, ElevenLabs도 지원합니다. 2xx가 아닌 응답이 하나라도 있으면 종료 코드 `3`으로 끝납니다. `--dry-run`은 서명된 요청을 출력만 하고, `--seed`와 `--at`으로 바이트를 재현할 수 있으며, `--db webhook-testkit.db`로 기록하면 `chaos run`으로 다시 재전송할 수 있습니다. 자세한 내용은 [설계 문서](docs/design.md#7-offline-provider-simulation)에 있습니다.

핸들러가 조회하는 사용자와 가격을 찾을 수 있도록 Stripe 이벤트를 내 백엔드에 맞춥니다.

```sh
webhook-testkit simulate stripe subscription-lifecycle \
  --target http://localhost:3000/webhooks/stripe --secret whsec_dev \
  --api-version 2025-02-24.acacia \
  --price price.json \
  --set checkout.session.completed:data.object.client_reference_id=user_1
```

`--api-version`의 기본값은 `2026-12-16.endive`이며, SDK가 고정한 버전을 지정합니다. Go와 .NET SDK는 릴리스 계열이 다른 이벤트를 거부합니다. `--price`에는 `stripe prices retrieve price_1Abc`가 출력하는 Price 객체를 파일로 지정합니다. 모든 이벤트와 API 대역이 그 가격의 ID, 금액, 통화, 청구 주기, 메타데이터를 씁니다. 금액만 바꾸려면 `--amount 9900 --currency krw`, ID만 바꾸려면 `--id price=price_1Abc`를 씁니다. 핸들러가 Stripe에서 객체를 조회한다면 `--api`를 추가하고 SDK가 `http://127.0.0.1:12111`을 쓰게 합니다.

토스페이먼츠와 포트원은 금액을 믿기 전에 결제를 조회하라고 안내합니다. `--api`는 이 조회 요청에도 답하며, 내 데이터베이스에 있는 주문의 결제로 만들 수 있습니다.

```sh
webhook-testkit simulate tosspayments virtual-account \
  --target http://localhost:3000/webhooks/tosspayments --secret <보안 키> \
  --api --order-id order-2026-0001 --amount 42000
```

시나리오에 없는 이벤트는 프로바이더에 관계없이 실제 이벤트를 `--fixture events.json`으로 보냅니다. `webhook-testkit export`가 내 캡처로 이 파일을 만들고, `stripe events list`나 `paddle simulation-run-events list … -o json` 등 [공식 도구의 출력](docs/design.md#7-offline-provider-simulation)도 그대로 읽습니다.

## 캡처를 chaos 조건으로 재전송하기

캡처한 웹훅을 핸들러에 다시 보내, 멱등하지 않으면 실패로 판정합니다.

```sh
webhook-testkit chaos run --db webhook-testkit.db \
  --target http://localhost:3000/webhooks/stripe \
  --mode duplicate-storm --copies 32 --secret whsec_...
```

캡처한 바이트를 그대로 두고 `--secret`으로 현재 시각 서명을 다시 만들어, 같은 이벤트의 사본들을 동시에 출발시킵니다. 이벤트별로 응답을 비교해서 5xx, 사본 간 응답 코드 차이, 응답 본문 차이(사본마다 새 주문 ID가 나오는 경우 등)가 있으면 발견 사항으로 보고하고 종료 코드 `3`으로 끝납니다. 나머지 사본에 `{"duplicate":true}`로 답하는 것처럼 첫 사본의 응답만 다르면 경고로 표시합니다. 재전송은 캡처된 HTTP 메서드를 유지하고, `--target`에 오리진만 주면(`http://localhost:3000`) 원래 전달된 경로로 보냅니다. 다른 모드로 `out-of-order`, `expired-timestamp`(15분 지난 서명을 받아들이면 실패), `latency-jitter`가 있고, `--json`은 전체 보고서를 출력합니다. 모드, 발견 사항, 종료 코드는 [설계 문서](docs/design.md#6-chaos-replay-executor)에 정리되어 있습니다.

## 웹훅 라우트가 깨지면 빌드 실패시키기

GitHub Actions 작업에서 설치와 빌드 단계 뒤에 추가합니다.

```yaml
- uses: kjmin-dev/webhook-testkit@v0.2.0
  with:
    command: npm start
    provider: stripe
```

서버를 띄우고 `http://localhost:3000/webhooks/stripe`로 서명된 모의 Stripe 이벤트를 보냅니다. 순서대로, 동시 중복으로, 순서를 바꿔서, 만료된 서명으로, 변조해서, 서명 없이 보냅니다. 라우트가 5xx를 내거나, 같은 이벤트의 사본에 다르게 답하거나, 위조된 요청을 받아들이면 단계가 실패합니다. 서명 시크릿은 서버에 `STRIPE_WEBHOOK_SECRET`으로 전달되며, 주소나 변수 이름이 다르면 `url`과 `secret-env`로 지정합니다. 빌드를 재현할 수 있게 하려면 `main` 대신 릴리스 태그나 커밋 SHA로 고정합니다.

핸들러가 자체 데이터를 조회한다면 그 데이터를 이벤트에 넣습니다. 모두 선택 사항이고, 한 줄에 하나씩 적습니다.

```yaml
api-version: 2025-02-24.acacia
prices: test/fixtures/price.json
set: |
  checkout.session.completed:data.object.client_reference_id=user_1
  customer.subscription.*:data.object.metadata.userId=user_1
fixtures: test/fixtures/recorded.json
# 엔드포인트가 구독한 이벤트만 보냅니다.
events: |
  checkout.session.completed
  customer.subscription.*
  invoice.paid
  charge.refunded
```

보낼 체인은 `scenarios`로 고르고, 지정하지 않으면 그 프로바이더의 시나리오를 모두 보냅니다. 대상이 아직 도착하지 않은 이벤트를 핸들러가 일부러 거절한다면 `redeliver: true`를 지정합니다.

대부분의 핸들러는 무슨 일이 있어도 `{"received":true}`로 답합니다. 핸들러가 저장한 내용을 출력하는 명령을 지정하면 응답 대신 그 내용을 비교합니다. 중복, 순서 변경, 한 변경에 대한 이벤트 두 개, 크래시 모두 순서대로 한 번 전달했을 때와 같은 데이터를 남겨야 합니다.

```yaml
state: psql "$DATABASE_URL" -Atc "select id, status from subscriptions union all select invoice_id, amount::text from credits"
# 이벤트를 처리하는 중에 서버를 죽이고, 다시 띄운 뒤 재전달합니다.
crash-points: 3
# 워커가 기록한다면, 작업이 끝났는지 확인하는 방법을 지정합니다.
settle: test "$(redis-cli llen webhooks)" = 0
```

핸들러가 Stripe에서 객체를 조회한다면, 시뮬레이션한 객체를 아는 API를 게이트가 띄우게 하고 그 주소(`STRIPE_API_BASE`)를 SDK에 넘깁니다.

```yaml
api: true
```

```js
const api = process.env.STRIPE_API_BASE && new URL(process.env.STRIPE_API_BASE);
const stripe = new Stripe(key, api ? { host: api.hostname, port: api.port, protocol: 'http' } : {});
```

API 주소가 코드에 고정돼 있다면 대신 `api-proxy: true`를 씁니다. 게이트가 이번 실행에만 쓰는 HTTPS 프록시와 인증서를 서버에 넘겨, `api.stripe.com`으로 가는 요청을 시뮬레이션한 API로 보냅니다. Linux에서는 대부분의 HTTP 클라이언트가 되지만, 루트 인증서를 내장한 클라이언트(reqwest의 `rustls-tls-webpki-roots` 등)는 안 되며 그 경우 보고서가 이유를 알려 줍니다. [되는 클라이언트 목록](docs/design.md#9-ci-gate)을 참고하세요.

이벤트마다 이 API를 실패시켜, 재시도했을 때 작업이 마무리되는지도 확인합니다.

결제 웹훅은 이미 만들어 둔 주문에 대한 것입니다. `prepare`에 지정한 명령이 검사마다 표준 입력으로 받은 JSON을 보고 주문을 먼저 만듭니다.

```yaml
command: npm start
provider: portone # 또는 tosspayments
api: true # 서버는 PORTONE_API_BASE나 TOSSPAYMENTS_API_BASE로 주소를 받습니다
amount: 42000
prepare: node test/create-orders.mjs
```

```js
// test/create-orders.mjs
for (const { objects } of JSON.parse(await new Response(process.stdin).text())) {
  for (const payment of objects) {
    if (payment.amount) await db.createOrder(payment.id, payment.amount.total);
    // 토스페이먼츠: payment.orderId, payment.totalAmount
  }
}
```

늦게 도착한 이벤트가 이기는 핸들러는 이렇게 실패합니다.

```
FAIL  out-of-order       12 events, reversed and then shuffled within their scenario
      [state_divergence] subscription-lifecycle: the reverse order left another state than one delivery in order (- expected, + found):
          - <sub_1>|active
          + <sub_1>|incomplete
```

직접 정한 규칙은 `assert`로 확인합니다. 데이터가 틀리면 실패하는 명령을 지정합니다.

같은 검사를 어디서나 실행할 수 있습니다.

```sh
webhook-testkit ci-gate --target "npm start" --provider stripe
```

검사 항목, 옵션, 종료 코드는 [설계 문서](docs/design.md#9-ci-gate)에 정리되어 있습니다.

## 콘솔에서 페이로드를 고쳐 재전송하기

```sh
pnpm dev:console
```

콘솔은 `webhook-testkit listen` 또는 `webhook-testkit connect`가 띄우는 `http://127.0.0.1:4242`에 같은 출처 프록시로 연결합니다. 다른 주소는 `WEBHOOK_TESTKIT_API`로 지정하고, CLI가 실행 중이 아니면 데모 데이터를 보여줍니다.

캡처를 선택하면 본문을 고쳐 로컬 핸들러로 재전송할 수 있습니다.

- **개발용 시크릿으로 재서명:** 고친 바이트에 현재 시각으로 올바른 서명을 만듭니다. 서명은 CLI가 자신의 `--secret`으로 하며, 시크릿은 브라우저로 전달되지 않습니다.
- **캡처된 서명 유지:** 원래 헤더를 그대로 보냅니다. 핸들러는 고친 본문을 거부해야 합니다.

편집기는 바뀐 부분, 보낸 요청의 서명이 올바른지, 핸들러의 응답을 보여줍니다. 재전송은 루프백 주소나 `--forward`의 오리진으로만 나가고, 캡처 DB에는 기록되지 않습니다. API는 [설계 문서](docs/design.md#8-edit-re-sign-and-replay)에 정리되어 있습니다.

## 스키마와 Vitest 회귀 테스트 생성

콘솔의 _Vitest Suite_ 탭(`@webhook-testkit/codegen`의 `generateVitestIdempotencySuite`)은 캡처한 이벤트를 실행 중인 핸들러로 보내는 테스트를 만듭니다. 프로바이더 방식으로 새로 서명해 한 번, 동시에 여러 번, 서명 후 변조해서, 서명 없이, 오래된 서명으로 보냅니다. `WEBHOOK_URL`과 `WEBHOOK_SECRET`을 지정해 실행합니다. 응답으로는 두 번 기록했는지 알 수 없으므로 `countEffects()`에 데이터베이스 조회를 채워 넣어야 하고, 그전까지 해당 테스트는 건너뜀으로 표시됩니다.

## 라이선스

[MIT](LICENSE)
