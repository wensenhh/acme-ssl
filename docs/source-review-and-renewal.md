# 源码梳理与证书续签说明

## 1. 项目定位与技术结构

ACME Console 是面向运维场景的 SSL/TLS 证书管理控制台。系统将证书订单、人工验证、签发下载、续期和通知管理放入同一个 Web 流程中。

| 层级 | 实现 | 主要目录 |
| --- | --- | --- |
| Web 管理端 | Vue 3 + Vite + Vue Router + Vue I18n | `web/src/` |
| HTTP API | Go + Gin + JWT 中间件 | `cmd/server/`、`internal/router/`、`internal/handler/` |
| 业务层 | GORM 服务、ACME 编排、调度与通知 | `internal/service/`、`internal/scheduler/` |
| 数据层 | MySQL + GORM AutoMigrate | `internal/model/` |
| ACME 交互 | Go ACME 客户端、密钥加密存储、DNS 查询 | `internal/acme/`、`internal/crypto/` |
| 交付 | Docker Compose、Nginx、开发热更新 | `deploy/` |

启动路径如下：

1. `cmd/server/main.go` 加载配置、迁移数据库、初始化管理员账号与默认设置。
2. 配置了 `encryption.master_key` 时启用真实 ACME 服务；留空时运行 mock 流程。
3. `internal/router/router.go` 挂载认证、证书、工作空间、通知和系统设置 API。
4. `internal/scheduler/scheduler.go` 启动后立即执行一次检查，之后每 6 小时检查到期通知和自动续期。

## 2. 已有功能清单

| 功能域 | 能力 |
| --- | --- |
| 登录与用户 | JWT 登录、个人信息/密码、管理员用户管理 |
| 工作空间 | 工作空间和成员管理；私有证书或工作空间证书 |
| 证书申请 | 单 SAN 合并签发或按域名独立签发；RSA/ECC；Production/Staging |
| 域名验证 | DNS-01 和 HTTP-01；通配符仅支持 DNS-01；DNS 预检查与挑战导出 |
| 证书操作 | 重试订单、吊销、PEM/fullchain/PFX/ZIP 下载 |
| 通知 | Generic Webhook、Telegram、飞书；证书到期提醒与续期事件通知 |
| 系统设置 | DNS 查询配置、站点信息、续期全局设置数据项 |
| 部署 | 生产 MySQL + Go API + Nginx；开发 MySQL + Air + Vite 热更新 |

## 3. 自动续签检测结论

项目原始源码已经包含自动续签的数据模型、接口、详情页控件、日志表、通知调用和六小时调度器，因此结论不是“缺少功能”，而是“已有实现需要修正后才能可靠工作”。

核验中确认并修复的阻断问题：

| 问题 | 影响 | 修复方式 |
| --- | --- | --- |
| 续期阶段沿用普通 `FinalizeOrder`，已为 `ready` 的证书直接返回 | 日志显示续期成功，但证书实际没有替换 | 增加专用续期订单完成入口，允许对已有证书完成新订单 |
| 创建续期订单时把证书主状态写为 `pending`，并覆盖现行私钥 | 等待期间旧证书不可管理，或下载得到不匹配的证书/私钥 | 续期保留 `ready` 状态并复用现行私钥，直到替换证书签发 |
| 续期验证失败会把主证书标记为失败 | 尚未过期的线上证书在控制台被误判不可用 | 失败仅记录续期状态和日志，保留当前已签发证书 |
| 成功后停留在 `completed` 而扫描只处理 `idle` | 每张证书最多自动续期一次 | 到期扫描同时接收 `idle` 和 `completed` 状态 |
| HTTP-01 续期使用 DNS 预检查路径 | HTTP-01 订单永远无法由定时流程推进 | 新增 `http_ready` 状态，留出部署挑战文件时间后由 CA 验证 |
| 可以重复点击“立即续期” | 覆盖进行中的订单和挑战信息 | 订单进行中时拒绝再次触发 |
| 提前续期天数缺少服务端边界 | 异常值可导致非预期调度 | 启用自动续期时强制限制为 1 至 90 天 |

## 4. 续签功能行为描述

### 4.1 适用范围

- 仅对已经签发成功、状态为 `ready`、且已开启 `auto_renew` 的证书生效。
- 默认在过期前 30 天进入续期窗口，单证书可在详情页调整为 1 至 90 天。
- 系统设置 `renewal.enabled` 控制全局开关，`renewal.max_attempts` 控制最大失败重试次数，默认 3 次。
- 真实签发与续期要求配置加密主密钥；开发 mock 模式用于界面和常规业务验证。
- 替换证书签发时复用现行证书私钥，以保证续期处理中下载的证书包始终为有效配对。

### 4.2 状态流程

```text
ready + auto_renew + 进入窗口
       |
       v
pending (已建立替换订单，现有证书仍可使用)
       |
       +-- DNS-01: TXT 记录查询匹配 --> dns_ready
       |
       +-- HTTP-01: 部署验证文件后等待下一轮 --> http_ready
                                                |
                                                v
                                  CA 验证及签发替换证书
                                                |
                         +----------------------+------------------+
                         v                                         v
                    completed                                  failed
                         |                               (未超次数则重试)
                         +-- 下次进入过期窗口 --------------------> pending
```

### 4.3 人工介入边界

本项目采用人工 DNS/HTTP 验证设计，自动续签的含义是自动建单、检查、签发、重试、记录与通知，而不是自动修改 DNS 或自动发布 HTTP 文件：

- DNS-01：新订单生成新的 TXT 值，运维人员按通知或页面更新 DNS；调度器检测 TXT 生效后自动完成签发。
- HTTP-01：新订单生成新的验证路径和文件内容，运维人员发布文件；后续调度周期发起 CA 验证。
- 如果 CA 对同一账户和同一域名返回仍然有效的授权，系统会跳过“等待新验证配置”，直接进入签发阶段。
- 若需要完全无人值守续签，需要进一步增加 DNS 服务商 API Provider 或受控 HTTP challenge 发布目标。

### 4.4 接口与可观测性

| API | 用途 |
| --- | --- |
| `PUT /api/v1/certificates/:id/auto-renew` | 开关自动续签并设置提前天数 |
| `POST /api/v1/certificates/:id/renew` | 手动立即发起一个续期订单 |
| `GET /api/v1/certificates/:id/renewal-logs` | 查询续期审计记录 |
| `GET /api/v1/certificates/:id/challenges` | 获取本次订单需要配置的挑战信息 |

续期开始、成功和失败会调用已配置的通知通道；续期日志保留动作、结果、消息以及替换前后的到期时间。

## 5. 本地 Docker 运行

### 开发调试栈

开发栈自带 MySQL，并使用 mock ACME 模式，不向公网 CA 发送订单：

```bash
make dev-docker-up-d
docker compose -f deploy/dev/docker-compose.yaml ps
```

| 服务 | 地址 |
| --- | --- |
| 前端 Vite | `http://localhost:3200` |
| 后端健康检查 | `http://localhost:10020/health` |
| MySQL 直连调试 | `localhost:3307` |

### 生产形态本地验证

生产栈启用 MySQL、后端和 Nginx，并自动生成本地自签名 HTTPS 证书：

```bash
cp deploy/.env.example deploy/.env
make prod-docker-up-d
docker compose -f deploy/docker-compose.yaml ps
```

使用自签名证书访问 HTTPS 时浏览器会给出信任提示。真实 ACME 操作前，应修改 `deploy/.env` 的密码、域名和端口，并妥善保存自动生成的 `ENCRYPTION_MASTER_KEY`，该密钥丢失将导致已保存的私钥无法解密。

## 6. 验收建议

1. 启动开发栈，验证登录、工作空间、证书申请、验证、下载和通知配置页面。
2. 以 Staging CA 和测试域名在生产形态配置中验证 DNS-01 签发，再开启自动续签并通过“立即续期”检查挑战更新、日志和证书到期时间变化。
3. 以 HTTP-01 测试域名发布页面给出的挑战文件，检查下一调度周期或重新启动服务触发的续期验证。
4. 检查续期后原证书在新证书签发前始终可下载，成功续期的证书在后续过期窗口能再次发起续期。

### 6.1 自动化测试

续期状态机已有单元测试覆盖，不需要真实域名、DNS 或 CA：

```bash
go test ./internal/service -run Renewal -count=1 -v
go test ./...
```

测试用例覆盖：

| 用例 | 验证点 |
| --- | --- |
| `TestRenewalService_CheckAndRenew_InitiatesEligibleCertificate` | 已签发证书进入续期窗口后，会创建续期订单并停留在 `pending`，旧证书仍为 `ready` |
| `TestRenewalService_CheckAndRenew_CompletesDNSRenewal` | `dns_ready` 状态会调用续期签发入口，成功后写入新证书、更新到期时间并记录 `completed/success` 日志 |
| `TestRenewalService_CheckAndRenew_FinalizeFailureKeepsIssuedCertificateUsable` | CA 验证失败只影响续期状态和重试次数，不会把旧证书标记为失败或覆盖旧证书内容 |
| `TestRenewalService_ProcessPendingHTTPChallengeAfterGracePeriod` | HTTP-01 续期在挑战文件发布窗口后进入 `http_ready` |
| `TestRenewalService_TriggerRenewalRejectsInProgressOrder` | 已有续期订单进行中时，重复点击“立即续期”会被拒绝 |

### 6.2 人工判断续签是否成功

在页面上判断续签成功，看三处即可：

1. “续期状态”从 `等待验证配置` / `等待 CA 验证` 变为 `completed` 对应的完成状态。
2. “续期日志”出现 `COMPLETED` 且结果为成功，日志里有替换前后的过期时间。
3. 证书详情中的到期时间变为新证书的到期时间，下载证书包后证书和私钥仍能配对。

在数据库中可辅助确认：

```sql
SELECT id, status, renewal_status, renewal_attempts, expires_at
FROM certificates
WHERE id = <证书ID>;

SELECT action, status, message, old_expires_at, new_expires_at, created_at
FROM renewal_logs
WHERE certificate_id = <证书ID>
ORDER BY created_at DESC;
```
