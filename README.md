# retslav-keepalive

Retslav 免费游戏服（service `380` / Pterodactyl `ab4b929d`，代理节点 + 哪吒探针）的保活腿。

每跳做三件事：

1. 复用 `RETSLAV_COOKIE`（`connect.sid`）读会话；失效才走「账号 + 密码 + gmail 2FA」重新登录，并把新 cookie 回写 secret。
2. 读平台状态 `/api/me/services/380` 与容器实时状态 `/api/ptero/servers/<id>/resources`。
3. 不是 `running` / 容器 `offline` → `power start`；卡在 `stopping` → `kill` 再 `start`；两分钟内没起来才报失败。

成功拉起是静默的（不推消息），连续失败由 cron-job.org / GitHub 侧通知兜底。

## 部署步骤

1. 本仓需先设为 public（免费 Actions 分钟数）。
2. 配 5 个 Actions secret（Settings → Secrets and variables → Actions）：

| secret | 说明 |
|---|---|
| `RETSLAV_EMAIL` | Retslav 登录邮箱 |
| `RETSLAV_PASSWORD` | Retslav 密码 |
| `RETSLAV_COOKIE` | `connect.sid` 的值（可留空，首跑会登录并自动回写） |
| `GMAIL_USER` | 收 2FA 码的 gmail 地址 |
| `GMAIL_APP_PASSWORD` | 该 gmail 的应用专用密码 |
| `GH_PAT` | 有 `repo` 权限的 PAT，用于把刷新后的 cookie 写回 secret |

3. 手动跑一次 `Actions → retslav-keepalive → Run workflow`，确认日志里出现 `[ok] 容器在跑` 或 `[ok] 已拉起`。
4. 外部定时腿（GitHub 原生 schedule 在该账号基本不 fire）：cron-job.org 建 job
   `POST https://api.github.com/repos/<owner>/retslav-keepalive/actions/workflows/keepalive.yml/dispatches`
   body `{"ref":"master"}`，header 字典形态带 `Authorization: token <PAT>`。

## 本地试跑

```bash
RETSLAV_EMAIL=... RETSLAV_PASSWORD=... RETSLAV_COOKIE=... \
GMAIL_USER=... GMAIL_APP_PASSWORD=... python3 keepalive.py
```
