# Moderation Platform V2 (Rust)

`moderation` 是平台统一内容审核服务。它通过带 Bearer 鉴权的 HTTP API 提供文本与图片同步审核、持久化异步任务、文本/图片混合批次、Webhook 通知，以及只允许集群内 Admin 使用的查询接口。

服务已从 Go 整体重写为 Rust（axum + sqlx + redis + rdkafka），对外 HTTP / Webhook / 配置契约保持兼容。字段级请求与响应契约以 [`internal/httpapi/openapi.json`](internal/httpapi/openapi.json) 为准；运行中的服务会在 `GET /openapi.json` 原样返回同一份公共契约。

## 能力边界

- 支持文本和图片 URL，不接收视频、音频或图片二进制上传。
- 同步检查直接调用审核 provider，适合调用方需要立即得到结果的场景。
- 异步任务和批次先持久化到 PostgreSQL，再通过 outbox 和 Kafka 驱动 worker；调用方可轮询结果或使用预登记的 Webhook。
- 公共接口只能访问当前 Bearer token 对应 caller 的资源；Admin 接口可跨 caller 查询，但不通过公共 Gateway 暴露。
- 当前 provider 是阿里云内容安全 Green 20220302：文本使用 `TextModerationPlus`，图片使用 `ImageModeration`。默认 endpoint 为 `green-cip.cn-shanghai.aliyuncs.com`。
- 进程启动即尝试连接 PostgreSQL / Redis / 配置的 Kafka；Kafka 不可用不会让进程退出，`/readyz` 返回 `503`，依赖恢复后后台自动重建连接并重新就绪。

## 内容类型与策略

`content_type`、`policy` 和内容字段必须相互匹配：文本只传 `text`，图片只传 `image_url`。

| Policy | Content type | 阿里云 service | 限制 |
| --- | --- | --- | --- |
| `text.comment` | `text` | `comment_detection_pro` | 最多 600 个 Unicode code point |
| `text.nickname` | `text` | `nickname_detection_pro` | 最多 600 个 Unicode code point |
| `text.general` | `text` | `ugc_moderation_byllm` | 最多 2000 个 Unicode code point |
| `image.comment` | `image` | `postImageCheck` | 公网 HTTPS 图片 URL |
| `image.avatar` | `image` | `profilePhotoCheck` | 公网 HTTPS 图片 URL |
| `image.general` | `image` | `baselineCheck_pro` | 公网 HTTPS 图片 URL |

`client_item_id` 长度为 1–64，只允许字母、数字、点、下划线和连字符。图片 URL 必须使用 HTTPS 和默认 443 端口，不能包含 userinfo、IP literal、`localhost`、`.local` 或 `.internal` hostname。

审核结果将 provider risk level 归一化为：

| `risk_level` | `decision` |
| --- | --- |
| `none`、`low` | `pass` |
| `medium` | `review` |
| `high` | `block` |

## 鉴权与接口

公共 API 使用 `Authorization: Bearer <token>`。服务配置只保存 token 的 SHA-256 摘要，并按 client 分配 scope；token 比较使用常量时间摘要比较，并会遍历所有已配置 client 的摘要：

| Scope | 允许的接口 |
| --- | --- |
| `moderation:check` | `POST /api/v1/moderations:check` |
| `moderation:submit` | `POST /api/v1/moderation-tasks`、`POST /api/v1/moderation-batches` |
| `moderation:read` | 三个任务/批次查询接口 |

公共接口共六个：

| Method | Path | 成功状态 | 用途 |
| --- | --- | --- | --- |
| `POST` | `/api/v1/moderations:check` | `200` | 同步审核单条内容 |
| `POST` | `/api/v1/moderation-tasks` | `202` | 提交单条异步任务 |
| `GET` | `/api/v1/moderation-tasks/{id}` | `200` | 查询单条异步任务 |
| `POST` | `/api/v1/moderation-batches` | `202` | 提交 1–100 条混合批次 |
| `GET` | `/api/v1/moderation-batches/{id}` | `200` | 查询批次汇总 |
| `GET` | `/api/v1/moderation-batches/{id}/items` | `200` | 分页查询批次任务 |

异步任务与批次提交必须包含 1–128 字符的 `Idempotency-Key`。同一 caller、操作和 key 使用相同 payload 时会重放原资源；使用不同 payload 时返回 `409`。payload 摘要基于规范化 DTO（字段顺序与 JSON 空白不影响摘要），不追求与 Go 原逐字节哈希兼容。

HTTP 严格 JSON 规则：未知字段拒绝、多 JSON 值拒绝、单请求体上限 1 MiB（超限同样返回 `400` 与 `{"error":{"code":"invalid_request",...}}` envelope，而非框架默认 413）；路由不做尾斜杠重定向，方法不匹配返回 `405`，尾斜杠返回 `404`。

错误响应统一为：

```json
{ "error": { "code": "invalid_request", "message": "..." } }
```

常见状态码：`400`（JSON/字段/策略/cursor/limit/幂等 key/Webhook 非法）、`401`（Bearer 缺失或无效）、`403`（缺少 scope）、`404`（不存在或跨 caller）、`409`（幂等冲突）、`429`（`rate_limited`，message 为 `caller`/`provider`/`async`）、`502`（`provider_failure`，message 为 sanitized provider 错误码）、`503`（`dependency_unavailable`，依赖或限流不可用）。

## 调用示例

开发和生产 Gateway 地址分别为：

- `https://moderation.dev.platform.internal`
- `https://moderation.platform.internal`

下面以开发地址和占位 token 为例：

```bash
BASE_URL=https://moderation.dev.platform.internal
TOKEN='<caller-bearer-token>'
```

### 同步文本审核

```bash
curl -sS -X POST "$BASE_URL/api/v1/moderations:check" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "client_item_id": "comment-20260826-001",
    "content_type": "text",
    "policy": "text.comment",
    "text": "待审核的示例文本"
  }'
```

成功响应包含归一化决策、风险等级和 provider 信息：

```json
{
  "client_item_id": "comment-20260826-001",
  "decision": "pass",
  "risk_level": "low",
  "provider_name": "aliyun",
  "provider_request_id": "<provider-request-id>",
  "provider_data_id": "<provider-data-id>",
  "labels": []
}
```

### 异步图片审核

`webhook_url` 是可选字段；传入时必须与当前 caller 在 `api_clients[].webhook_endpoints` 中预登记的 HTTPS URL 完全一致。

```bash
curl -sS -X POST "$BASE_URL/api/v1/moderation-tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: avatar-user-42-v1' \
  -d '{
    "client_item_id": "avatar-user-42",
    "content_type": "image",
    "policy": "image.avatar",
    "image_url": "https://cdn.example.com/path/to/image.jpg",
    "webhook_url": "https://hooks.example.com/moderation"
  }'
```

提交成功返回 `task_id` 和初始 `queued` 状态。随后使用 `moderation:read` token 查询：

```bash
TASK_ID='<task-id>'
curl -sS "$BASE_URL/api/v1/moderation-tasks/$TASK_ID" \
  -H "Authorization: Bearer $TOKEN"
```

任务状态为 `queued`、`processing`、`succeeded` 或 `failed`。终态任务会返回审核结果或结构化 `error`。

### 文本/图片混合批次

```bash
curl -sS -X POST "$BASE_URL/api/v1/moderation-batches" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: profile-import-20260826-01' \
  -d '{
    "items": [
      {
        "client_item_id": "nickname-user-42",
        "content_type": "text",
        "policy": "text.nickname",
        "text": "示例昵称"
      },
      {
        "client_item_id": "avatar-user-42",
        "content_type": "image",
        "policy": "image.avatar",
        "image_url": "https://cdn.example.com/path/to/image.jpg"
      }
    ],
    "webhook_url": "https://hooks.example.com/moderation"
  }'
```

批次状态为 `queued`、`processing`、`completed`、`partially_failed` 或 `failed`。批次汇总提供 `total`、`queued`、`processing`、`succeeded` 和 `failed` 计数。条目查询支持 `limit=1..100` 和响应中的不透明 `next_cursor`：

```bash
BATCH_ID='<batch-id>'
curl -sS "$BASE_URL/api/v1/moderation-batches/$BATCH_ID/items?limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

游标已重新设计为版本化不透明格式（`v1.` + base64url JSON），只保证同一版本内自洽；非法、篡改或旧 Go 游标返回 `400 invalid_request`。

## Webhook

Webhook 只发送到当前 caller 预登记的 HTTPS endpoint。`event_version` 当前固定为 `2`，`event_id` 是稳定事件 ID，接收方应按 `event_id` 去重。终态通知不包含 `caller_id`、`correlation_id`、原始文本、图片 URL、Webhook secret 或 provider risk words。

成功任务事件：

```json
{
  "event_version": 2,
  "event_id": "<webhook-event-id>",
  "type": "task",
  "id": "<task-id>",
  "batch_id": "<batch-id>",
  "client_item_id": "avatar-user-42",
  "content_type": "image",
  "policy": "image.avatar",
  "status": "succeeded",
  "occurred_at": "2026-08-26T12:00:00Z",
  "result": {
    "client_item_id": "avatar-user-42",
    "decision": "pass",
    "risk_level": "low",
    "provider_name": "aliyun",
    "provider_request_id": "<provider-request-id>",
    "provider_data_id": "<provider-data-id>",
    "labels": [
      {
        "label": "normal",
        "confidence": 99.8,
        "description": "normal content"
      }
    ]
  }
}
```

失败任务事件：

```json
{
  "event_version": 2,
  "event_id": "<webhook-event-id>",
  "type": "task",
  "id": "<task-id>",
  "client_item_id": "image-user-7",
  "content_type": "image",
  "policy": "image.general",
  "status": "failed",
  "occurred_at": "2026-08-26T12:30:00Z",
  "error": {
    "code": "provider_response",
    "message": "blocked"
  }
}
```

批次终态事件：

```json
{
  "event_version": 2,
  "event_id": "<webhook-event-id>",
  "type": "batch",
  "id": "<batch-id>",
  "status": "partially_failed",
  "occurred_at": "2026-08-26T14:00:00Z",
  "summary": {
    "total": 5,
    "queued": 0,
    "processing": 0,
    "succeeded": 3,
    "failed": 2
  }
}
```

包含 `N` 个条目的批次会产生 `N` 个 task 终态事件，批次整体终态后再产生 1 个 batch summary 事件。Webhook 是 at-least-once 投递；不同事件独立重试，接收顺序可能与任务完成顺序不同，也可能先收到批次 summary 再收到某个 task 事件的重试。接收方应把 `event_id` 去重、把 `id` 当作资源 ID，并在需要时回查公开查询接口。

请求包含：

- `Content-Type: application/json`
- `X-Moderation-Timestamp: <UTC 秒级 RFC3339 timestamp>`
- `X-Moderation-Signature: sha256=<hex hmac>`

签名原文是 `<timestamp>.<raw-body>`，算法为 HMAC-SHA256。接收方应使用登记 secret 验签，并返回任意 `2xx`。失败投递按立即、1 分钟、5 分钟、30 分钟、2 小时、12 小时的延迟计划最多尝试 6 次；第 6 次仍失败后停止领取并不再计入 pending。

**有意变更**：重试计划锚点从 Go 版本的 `created_at + schedule[n]` 改为 `now + schedule[n]`（与数据库抢占时写入的 `next_attempt_at` 对齐）。`raw_body` 与 `event_id` 仍持久化原样重发；领取租约 `claimed_until` 与 `claim_token` 防止多副本重复/陈旧写入。

## Admin 内部接口

Admin 使用独立 Bearer token，只能通过集群内 `http://moderation:8080` 访问：

- `GET /internal/v1/moderation/stats`
- `GET /internal/v1/moderation/clients`
- `GET /internal/v1/moderation/tasks`
- `GET /internal/v1/moderation/tasks/{id}`
- `GET /internal/v1/moderation/batches`
- `GET /internal/v1/moderation/batches/{id}`
- `GET /internal/v1/moderation/batches/{id}/items`

`/internal` 不在公共 `HTTPRoute` 中。列表接口支持 `caller_id`、`content_type`、`policy`、`risk`、`status` 过滤，以及 `limit=1..100` 和 cursor 分页；Admin DTO 会暴露 caller ID，但不会返回原始文本、图片 URL 或 secret。`/internal/v1/moderation/clients` 输出稳定的小写字段（`id`/`name`/`scopes`/`created_at`/`disabled_at`），control-plane admin proxy 的严格解码器可直接解析（同时仍兼容其大写字段分支）。Admin DTO 字段集合保持与 control-plane 严格反序列化一致，未新增字段。

`/internal/v1/moderation/stats` 的 `kafka_consumer_lag` 来自 Kafka 资源上的 consumer group committed offset 与分区水位差；Kafka 不可用时该接口返回 `500 dependency_unavailable`（与旧行为一致）。

## 内部设计与模块

Rust workspace 根在 `moderation/`，唯一 crate 为 `crates/moderation`：

- `domain`：策略表、请求校验、结果/风险归一化、错误码、幂等规范化 DTO 哈希。
- `http`：axum 路由与处理器、严格 JSON/1 MiB 限制、Bearer/scope/Admin 鉴权、DTO 序列化、OpenAPI parity。
- `webhook`：v2 事件序列化、HMAC-SHA256 签名、SecretResolver、Dispatcher 与 HTTP 客户端。
- `worker`：任务事件解析、outbox/DLQ 发布、provider attempt 状态机、5 次重试预算。
- `aliyun`：自封装 `reqwest` HTTP 客户端与阿里云 RPC V1 签名（HMAC-SHA1），替代 Go 官方 SDK。
- `limiter`：Redis Lua 原子多桶限流（caller 20/s、provider 80/s、async 60/s）。
- `store` / `pg_store` / `memory_store`：统一存储 trait、Postgres 正式实现与内存测试实现。
- `cursor`：版本化 keyset/position 游标。
- `kafka_config` / `kafka_runtime`：rdkafka 配置校验、bootstrap/probe/consume 监督、资源回收、lag 查询。
- `ready`：`/readyz` 依赖探测（PostgreSQL/Redis 1 秒超时，Kafka 使用后台探测缓存，停止于首个失败依赖，不泄露配置）。
- `config`：复用 `platform-config` crate 的 `moderation` 配置解析与严格校验（`deny_unknown_fields`、默认值、legacy 字段拒绝）；运行时额外提供 Webhook secret 解析与 Kubernetes Secret JSON（`stringData["config.yaml"]`）兼容读取。
- `main`：配置加载（`--config` / `APP_CONFIG_PATH`）、启动依赖、后台循环、优雅关闭。

### 存储与迁移

PostgreSQL 使用 `sqlx` 与全新基线迁移 [`migrations/0001_init.sql`](migrations/0001_init.sql)（`sqlx::migrate!`，启动时自动执行，幂等）。表：`moderation_api_clients`、`moderation_webhook_endpoints`、`moderation_tasks`、`moderation_batches`、`moderation_batch_tasks`、`moderation_idempotency_keys`、`moderation_task_outbox`、`moderation_dlq_outbox`、`moderation_webhook_outbox`、`moderation_webhook_deliveries`。

- 新表沿用原表名，但主键/关联 ID 改为 `text`（UUID 字符串），`resource_id` 为 `text`；`_sqlx_migrations` 记录迁移版本。
- **数据兼容说明**：项目未上线，本次不做旧 Go 表结构/数据兼容。首次切换前必须清空/重建 `moderation` 数据库（或先删除旧 `moderation_*` 表与 `_sqlx_migrations`），否则旧 uuid 列定义的 `create table if not exists` 会与新基线冲突。历史 `audit_tasks` 表与 legacy Kafka topic 不在本服务读写范围，不需要删除。
- 幂等创建在事务内先 `pg_advisory_xact_lock(hashtextextended(...))` 再查幂等表，保证并发同 key 只创建一条；任务/批次/幂等记录/任务 outbox 同事务提交。
- outbox 与 webhook outbox 使用 `FOR UPDATE SKIP LOCKED` 与 lease（`claimed_until`）；webhook 用 `claim_token` 阻止租约过期后的陈旧写入。
- 批次计数与状态由成员任务在事务内派生；终态在同一事务写 task、task webhook outbox、batch 派生与 batch webhook outbox。
- 终态清除 `text_content`/`image_url`；`cleanup_expired` 每小时分批清理 30 天前的终态任务、批次、outbox、投递记录与幂等记录。
- PgBouncer 以 session pooling 部署，连接池保持较小上限（10）。

### Redis 限流

使用 `redis::Script` 执行与 Go 等价的 Lua 原子多桶检查+INCR+PEXPIRE 脚本，key 保持不变：`moderation:limit:caller:<caller_id>`、`moderation:limit:provider`、`moderation:limit:async`，窗口 1 秒。同步检查原子消耗 caller+provider；异步提交只消耗 caller；异步 worker 消耗 async+provider。Redis 故障或连接失败时 fail-closed：HTTP 返回 `503 dependency_unavailable`，worker 不调用 provider 并调度重试（错误码 `rate_limiter_unavailable`），不消耗 provider attempt。

### Kafka 与 worker

客户端使用 `rdkafka`（vendored 静态构建 librdkafka，支持 SASL PLAIN / SCRAM-SHA-256 / SCRAM-SHA-512 与 TLS）。

- topic 保持 `moderation_tasks_v1`、`moderation_tasks_dlq_v1`（12 分区，启动时确保存在并补齐分区）；consumer group 来自配置（部署默认 `moderation_worker_v1`）。
- 任务事件仅含 `{"version":1,"task_id":"..."}`，key 为 task ID；DLQ 事件仅含 task/caller/correlation/reason 元数据，不含原始内容。
- 消费严格校验事件字段（拒绝未知字段/多 JSON/非 version 1），非法事件以固定 key `invalid_task_event` 转入 DLQ 并提交 offset；成功处理后同步 commit。
- 监督模型与旧版本一致：bootstrap 退避重试（1s→30s）；probe 每 15 秒检查 topic metadata；连续 2 次失败重建全部 Kafka 资源；consumer 异常结束/资源回收都会重新 bootstrap；进程不因 Kafka 错误退出，`/readyz` 通过缓存状态体现 Kafka 可用性。管理员 stats 的 Kafka lag 通过 committed offset 与水位计算。
- worker provider attempt 上限 5 次，可重试错误间隔 5s / 30s / 2m / 10m；不可重试错误或第 5 次失败后进入终态 `failed` 并写入 DLQ outbox。限流拒绝不消耗 attempt。请求重试到期由 `requeue_due_retries` 再写 task outbox 驱动重新投递。

### 阿里云 Green 20220302 客户端

不再依赖 Go SDK，`aliyun` 模块直接按 darabonba-openapi v2 的行为构造 RPC V1 请求：

- `POST https://{endpoint}/?Action=...&Format=json&Version=2022-03-02&...&Signature=...`，body 为 form-urlencoded 的 `Service` 与 `ServiceParameters`（JSON 字符串：文本 `content`+`dataId`，图片 `imageUrl`+`dataId`）。
- 签名：所有 query+body 参数按 key 排序、RFC3986 编码、拼接、`POST&%2F&<encoded>`，HMAC-SHA1（key 为 `AccessKeySecret + "&"`）后 Base64。
- 文本使用 `TextModerationPlus`，图片使用 `ImageModeration`，service 由 policy 固定映射。
- 响应归一化：`Data.RiskLevel` → risk/decision；文本 `Result[].RiskWords` 按 `,`/`，` 拆分去空，图片不输出 risk_words；`Confidence` 以 float32 精度转换为 float64 以保持 Go SDK 行为；忽略未知字段；文本 `Message` 与图片 `Msg` 字段差异不参与结果。
- 错误分类保持 Go 矩阵：body code 403/429/588 → `throttled`（可重试）；408 → `permission`；581 → `timeout`（可重试）；≥500 → `provider_temporary`（可重试）；其他 → `invalid_request`；HTTP 401 → `authentication`，403 → `permission`，408 → `timeout`（可重试），429 → `throttled`（可重试），≥500 → `provider_temporary`（可重试）；网络错误 → `network`（可重试），超时 → `timeout`（可重试）；缺 body/data/未知 risk → `provider_response`（不可重试）。字符串 SDK 错误码（Throttling/InvalidAccessKeyId/Signature/Forbidden/Invalid 等）按子串分类。同步接口 502 只返回 sanitized 错误码，不透出 provider 细节。

### 日志与安全

- `tracing` JSON 日志（`log.level` / `log.encoding`）；日志不记录 token、Webhook secret、原始审核文本或完整图片 URL；provider/SDK 细节不进入公开任务错误。
- `GET /healthz` 仅表示进程存活；`GET /readyz` 探测 PostgreSQL、Redis、Kafka，失败返回 `503` 且响应固定为 `{"error":{"code":"dependency_unavailable","message":"service dependencies are not ready"}}`；`GET /openapi.json` 无需鉴权。
- 优雅关闭：SIGINT/SIGTERM 后停止后台循环、最多等待 10 秒 HTTP 在途请求、关闭 Kafka 资源与连接池。

## 配置与本地运行

配置示例为 [`config.development.yaml`](config.development.yaml)（只包含占位值），形状与 `scripts/platform-runtime-assets.sh` 生成的 `moderation-runtime-config` Secret（`stringData["config.yaml"]`）一致：包含 `server`、`database`、`redis`（含 `username`）、`kafka`（生产启用 `SASL_PLAINTEXT`/`SCRAM-SHA-256` 连接 `kafka:9094`）、`aliyun_audit`、`api_clients`、`admin`、`webhook_secrets`、`log`。旧的 `zapConfig` 字段已被 `log` 取代，配置解析会拒绝未知字段和 legacy `aliyun_audit.text_moderation_service`。

配置路径解析：`APP_CONFIG_PATH` 非空时优先使用，否则使用 `--config <path>`（默认 `config.development.yaml`）。配置文件既可以是原始 `config.yaml`（Kubernetes Secret 的挂载形态），也可以是 Secret JSON 文档（自动读取 `stringData["config.yaml"]`）。

Bearer token 以 SHA-256 摘要配置；Webhook secret 是运行时敏感值。不要把真实 token、Secret 或阿里云 AK 写入 Git。

准备好本地 PostgreSQL、Redis、Kafka 和有效运行时配置后：

```bash
cd moderation
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --locked
cargo run -- --config=config.development.yaml
```

容器镜像构建上下文为仓库根（需要同时读取 `control-plane/crates/platform-config`）：

```bash
docker build -f moderation/Dockerfile -t platform/moderation .
```

## 测试

- 单元测试覆盖策略/校验/URL、RPC V1 签名（含阿里云官方 golden 向量）、provider 响应归一化与完整错误矩阵、游标、限流脚本语义与 fail-closed、Kafka 配置校验与运行时监督状态机、Webhook v2 事件/签名、worker 重试与 DLQ。
- HTTP 契约测试覆盖 6 个公共端点、鉴权/scope/Admin token、严格 JSON、1 MiB 上限 envelope、幂等重放/冲突/跨 caller 隔离、批次分页、Admin 7 端点过滤与 control-plane 严格解码兼容性、OpenAPI parity。
- 存储/worker 测试覆盖幂等事务语义、批次派生、终态脱敏、webhook 原始 body 重放/租约/claim_token/6 次重试上限、清理与 outbox 失败恢复。
- 真实依赖集成测试由环境变量门控（未设置时跳过并打印跳过原因）：
  - PostgreSQL：`POST_AUDIT_TEST_POSTGRES_DSN`（兼容 `MODERATION_TEST_POSTGRES_DSN`），自动创建隔离 schema 并验证迁移幂等、并发幂等创建、outbox/worker/批次/DLQ/webhook/清理。
  - Redis：`MODERATION_TEST_REDIS_ADDR`（可选 `MODERATION_TEST_REDIS_USERNAME`/`MODERATION_TEST_REDIS_PASSWORD`），验证 caller/async/provider 预算。
  - Kafka：`MODERATION_TEST_KAFKA_BROKERS`（可选 `MODERATION_TEST_KAFKA_SASL_MECHANISM`/`MODERATION_TEST_KAFKA_SASL_USER`/`MODERATION_TEST_KAFKA_SASL_PASSWORD`），验证发布、消费、probe 与 lag。

占位配置不能直接用于真实审核。平台环境应通过根仓 `.runtime/<env>` 资产和 Kubernetes Secret 注入配置。

## Kubernetes 部署

从根仓使用统一入口，不要在子模块中手工删除 topic、旧表或拼装 Secret：

```bash
make prepare-dev-runtime-assets SERVER=<ssh-target>
make deploy-moderation ENV=dev SERVER=<ssh-target>

make deploy-moderation ENV=prod SERVER=<ssh-target>
```

完整环境还可以使用 `make deploy-satori-prod`。部署前后应分别通过 runtime preflight、rollout status、`/healthz`、`/readyz` 和带真实 caller transport 的受保护 API smoke 验证。

**首次切换注意**：Rust 基线迁移与旧 Go 表同名但列类型不同，切换前需由运维清空/重建 `moderation` 数据库（例如 `DROP DATABASE moderation; CREATE DATABASE moderation;`），本服务启动时会自动应用新迁移。历史审核 Kafka topic 与 `audit_tasks` 表为回滚和审计连续性保留，但 moderation V2 不再读写 legacy payload-bearing topic。
