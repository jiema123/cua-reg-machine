# urnet-residential

> 面向人工操作和 AI Agent 的 URnetwork 住宅代理管理工具。
>
> 登录账号、寻找并验证住宅 HTTPS 代理、保存代理状态，并导出 FlClash / Clash Verge / Mihomo 和 Shadowrocket 配置。

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)

本项目只使用 Python 标准库和 Shell，不需要安装第三方 Python 包。它适合两类使用者：

- **普通用户** 通过命令行获取经过检查的住宅代理，并导入代理客户端。
- **AI Agent / 自动化任务** 通过结构化 JSON 执行账号检查、代理筛选、质量验证和配置导出。

> 代理账号、JWT、代理用户名和代理密码属于敏感信息。本文档只展示占位符，示例输出也会主动脱敏。

---

## 目录

- [它能做什么](#它能做什么)
- [工作流程](#工作流程)
- [安装与环境](#安装与环境)
- [普通用户指南](#普通用户指南)
  - [登录账号](#1登录账号)
  - [一键获取并导出](#2一键获取并导出)
  - [分步操作](#3分步操作)
  - [导出文件](#4导出文件)
  - [释放代理](#5释放代理)
- [产物一览](#产物一览)
  - [导入代理客户端后的效果](#导入代理客户端后的效果)
  - [出口 IP 质量复核](#出口-ip-质量复核)
- [安全模型](#安全模型)
- [AI Agent 指南](#ai-agent-指南)
  - [Agent 能力边界](#agent-能力边界)
  - [标准调用流程](#标准调用流程)
  - [对话示例](#对话示例)
  - [JSON 输出约定](#json-输出约定)
  - [Agent 安全规则](#agent-安全规则)
  - [失败处理](#失败处理)
- [目录结构](#目录结构)
- [故障排查](#故障排查)
- [测试](#测试)
- [相关文件](#相关文件)

---

## 它能做什么

| 能力 | 说明 |
|---|---|
| 账号池管理 | 密码登录、一次性认证码登录、导入 JWT 或 `.auth_state`，支持多账号启用、禁用、刷新和健康检查 |
| 住宅代理筛选 | 按国家、最低速度、最大延迟和候选数量筛选代理 |
| 代理验证 | 多轮检查出口 IP、国家、HTTPS 可达性和下载速度 |
| 质量复核 | 记录 Ping0、IPPure、Scamalytics 结果以及住宅属性判断 |
| 生命周期管理 | 创建、保留、列出和远程释放 hosted proxy |
| FlClash / Mihomo 导出 | 生成单节点或多账号聚合的 YAML 配置，包含测速和故障转移策略 |
| Shadowrocket 导出 | 生成节点 URI、深链接、文本订阅和 Base64 订阅 |
| 家庭代理数据交换 | 导入和导出 `urnetd-hosted-family` v1 JSON |
| 自动化接口 | 所有关键命令支持 `--json`，便于 Agent、脚本和定时任务消费 |

---

## 工作流程

```mermaid
flowchart LR
    A[登录 URnetwork] --> B[检查账号健康度]
    B --> C[按国家和速度查询候选]
    C --> D[创建 hosted proxy]
    D --> E[出口 IP / 国家检查]
    E --> F[HTTPS 连通性检查]
    F --> G[下载速度检查]
    G --> H{验证通过?}
    H -- 否 --> I[释放远端代理]
    I --> C
    H -- 是 --> J[记录候选]
    J --> K[住宅属性复核]
    K --> L[保留代理]
    L --> M[导出客户端配置]
```

`auto` 命令会把上述步骤串起来。默认会进行初始检查和延迟复测，验证失败的远端代理会按流程释放，避免留下无效 hosted proxy。

---

## 安装与环境

### 环境要求

- macOS 或 Linux
- Python 3.10 或更新版本
- Bash
- 可访问 URnetwork API 和代理验证目标地址

### 获取项目

```bash
git clone <repository-url>
cd urnet-residential
```

项目没有额外依赖，直接使用启动脚本即可：

```bash
bin/urnet-residential --help
```

也可以直接调用 Python 模块：

```bash
python3 -m urnet_residential --help
```

默认 API 地址为 `https://api.bringyour.com`。可以用全局参数 `--api-url` 覆盖。

---

# 普通用户指南

## 1. 登录账号

### 密码登录

密码通过标准输入传入，避免把密码直接写进命令参数：

```bash
printf '%s\n' 'YOUR_PASSWORD' \
  | bin/urnet-residential login \
      --user you@example.com \
      --password-stdin \
      --alias main
```

生产环境或共享终端中，建议使用不会记录明文密码的输入方式。

### 一次性认证码登录

```bash
bin/urnet-residential login \
  --code YOUR_AUTH_CODE \
  --alias app1
```

### 导入已有认证状态

```bash
bin/urnet-residential login \
  --import-file /path/to/.auth_state \
  --alias imported
```

登录后检查账号：

```bash
bin/urnet-residential accounts check --all --json
```

健康账号通常会显示 `enabled: true`，并且 `status` 为 `healthy` 或 `expiring`。

## 2. 一键获取并导出

下面的命令会查找美国住宅代理，要求候选速度至少为 `1500 KB/s`，验证通过后保留代理并生成客户端配置：

```bash
bin/urnet-residential auto \
  --country US \
  --min-speed 1500 \
  --multi-account \
  --out-dir ./out \
  --json
```

也可以使用面向自动化任务的 Shell 包装器：

```bash
scripts/auto_residential.sh \
  --country US \
  --min-speed 1500 \
  --out-dir ./out \
  -- \
  --multi-account
```

常用参数如下：

| 参数 | 说明 |
|---|---|
| `--country US` | 两位 ISO 国家代码，例如 `US`、`JP`、`SG`、`GB` |
| `--min-speed 1500` | 最低估算速度，单位为 KB/s。也可写为 `--min-speed-kbps` |
| `--max-latency-ms 800` | 最大允许延迟，`0` 表示不限制 |
| `--retest-interval 180` | 延迟复测等待秒数，默认 180，传 `0` 可跳过等待 |
| `--multi-account` | 在启用且健康的账号之间轮换 |
| `--max-candidates 20` | 最多尝试的候选数量，最大 50 |
| `--out-dir ./out` | 配置文件输出目录 |
| `--no-keep` | 验证后不自动保留代理 |
| `--skip-account-check` | 跳过自动账号检查，不建议常规使用 |

## 3. 分步操作

### 查看账号

```bash
bin/urnet-residential accounts list --json
bin/urnet-residential accounts check --all --json
bin/urnet-residential accounts refresh --all --json
```

### 查看国家和候选供应商

```bash
bin/urnet-residential locations --json
bin/urnet-residential providers \
  --country US \
  --min-speed-kbps 1500 \
  --json
```

### 查找并验证候选

```bash
bin/urnet-residential hunt \
  --country US \
  --min-speed-kbps 1500 \
  --multi-account \
  --json
```

不使用 `--auto-keep` 时，结果中可能包含用于人工复核的 Ping0、IPPure 和 Scamalytics 链接。Ping0 触发验证时，可以使用 IPPure：

```bash
bin/urnet-residential reputation \
  --ippure 5 \
  --scamalytics 0 \
  --residential \
  --json
```

人工复核后保留当前候选：

```bash
bin/urnet-residential keep --json
```

### 查看本地代理

```bash
bin/urnet-residential list --json
```

## 4. 导出文件

从已保留的代理生成所有常用格式：

```bash
bin/urnet-residential export-all \
  --scope kept \
  --out-dir ./out \
  --include-family-json \
  --json
```

也可以分别导出：

```bash
bin/urnet-residential export-flclash \
  --scope kept \
  --output ./out/flclash.yaml

bin/urnet-residential export-shadowrocket \
  --scope kept \
  --output ./out/shadowrocket.txt \
  --base64-output ./out/shadowrocket.sub.txt
```

输出文件：

| 文件 | 用途 |
|---|---|
| `flclash.yaml` | FlClash、Clash Verge 或 Mihomo 配置 |
| `shadowrocket.txt` | Shadowrocket 节点 URI 和 `shadowrocket://add/...` 深链接 |
| `shadowrocket.sub.txt` | Base64 编码的 Shadowrocket 订阅内容 |
| `family-ips.json` | `urnetd-hosted-family` v1 备份或跨项目交换文件 |

YAML 内置测速、故障转移、Muse/Meta、QUIC UDP 拒绝、Shadowrocket 黑名单和广告过滤规则。规则文件来自 `assets/mihomo_rules.yaml.gz`，不依赖外部 `rule-providers`。

## 5. 释放代理

释放远端 hosted proxy，并删除本地记录：

```bash
bin/urnet-residential remove \
  --account <account-id-or-alias> \
  --client-id <client-id> \
  --force-remote \
  --json
```

释放前请确认 `account` 和 `client-id`，避免误操作其他账号的代理。

---

# 产物一览

一次成功的 `auto` 会在 `--out-dir` 指定的目录生成 4 个文件，权限均为 `0600`：

| 文件 | 内容 | 用在哪里 |
|---|---|---|
| `flclash.yaml` | Mihomo 格式配置：节点、`自动测速`（url-test）、`故障转移`（fallback）和内置规则 | FlClash、Clash Verge、Mihomo |
| `shadowrocket.txt` | 每个节点一行 `https://` URI，以及 `shadowrocket://add/...` 深链接 | Shadowrocket 通过 URL 导入 |
| `shadowrocket.sub.txt` | 上述 URI 的 Base64 编码 | Shadowrocket 订阅、自建订阅地址 |
| `family-ips.json` | `urnetd-hosted-family` v1 记录 | 备份，或导入 `urnetd` 等其他项目 |

这 4 个文件都包含可用的代理凭据，等同于账号密码。不要提交到 Git，不要粘贴到对话、Issue 或日志。

## 导入代理客户端后的效果

把 `flclash.yaml` 导入 FlClash、Clash Verge 等 Mihomo 客户端后，节点会出现在代理列表中：

![代理客户端中的节点列表、自动测速和故障转移](docs/images/client-proxy-list.png)

- 每个节点的名称格式为 `国旗 国家 · 账号别名 · 城市 · 出口 IP · 客户端标识`，由工具根据账号和出口信息自动生成。
- `自动测速` 会定时测试各节点延迟，自动选择延迟最低的节点。
- `故障转移` 按节点顺序选用第一个可用节点，适合希望稳定使用固定线路的场景。
- `DIRECT` 是直连，不经过代理。

## 出口 IP 质量复核

不带 `--auto-keep` 运行 `hunt` 时，结果会返回 `ping0Url`、`ippureUrl` 和 `scamalyticsUrl` 三个复核链接。在浏览器中打开即可人工确认出口 IP 的属性：

![IP 质量查询结果：家庭宽带、风控值和共享人数](docs/images/ip-quality-check.png)

判断是否为优质住宅 IP 时，主要看这几项：

| 指标 | 理想结果 | 说明 |
|---|---|---|
| IP 类型 | 家庭宽带 | 机房 IP 更容易被目标网站识别为代理 |
| 原生 IP | 是 | 说明该 IP 归属地与出口国家一致 |
| 风控值 | 越低越好 | 工具的 `keep` 门槛为不超过 `10` |
| 共享人数 | 越少越好 | 共享人数多说明同一出口被大量用户使用 |

把查询到的分数通过 `reputation` 命令记录后，再执行 `keep`，工具会按上述门槛自动校验，详见[对话示例 3](#示例-3人工复核后保留)。

---

# 安全模型

## 状态隔离

默认状态目录为：

```text
~/.config/urnet-residential/
```

可以使用 `--state-dir` 或环境变量 `URNET_RESIDENTIAL_STATE_DIR` 覆盖。该工具不会使用或修改另一个项目的状态目录：

```text
<repo-dir>/../urnetd/
~/Library/Application Support/urnetd/
```

状态目录权限为 `0700`，状态文件和导出文件权限为 `0600`。

## 输出脱敏

默认情况下，标准输出、标准错误和 `--json` 结果会隐藏：

- 密码
- JWT 和认证状态
- `userAuth`
- 代理 URL 中的用户名和密码
- 带有长 token 的代理主机名

例如：

```text
https://***@proxy.example:443
```

只有显式使用 `--show-secret`，或者指定导出文件路径时，才会生成完整代理凭据。不要在聊天、日志、Issue、Pull Request 或监控系统中粘贴导出文件原文。

---

# AI Agent 指南

本节面向 Claude Code、Codex、MCP Runner、定时任务和其他能够调用 Shell 的 Agent。更完整的 Agent 规则见 [`SKILL.md`](SKILL.md)。

## Agent 能力边界

Agent 可以：

- 检查已配置账号的健康状态
- 按国家和质量条件寻找住宅代理
- 执行多轮连通性、出口 IP 和下载速度检查
- 保存经过验证的代理
- 生成客户端配置文件
- 导入、导出和释放代理记录

Agent 不应：

- 读取或修改 `urnetd` 项目的状态和凭据
- 把密码、JWT 或完整代理 URL 输出到对话
- 未经用户明确要求释放远端代理
- 为绕过限流而高频循环调用创建接口
- 把导出配置提交到 Git 或发送到外部服务
- 在没有 `--json` 的情况下依赖人类格式文本做自动判断

## 标准调用流程

```mermaid
flowchart TD
    A[确认目标国家与速度要求] --> B[accounts check --all --json]
    B --> C{有健康且启用的账号?}
    C -- 否 --> D[报告账号状态并停止]
    C -- 是 --> E[auto --json]
    E --> F{exit code = 0 且 ok = true?}
    F -- 否 --> G[读取 error，脱敏后报告]
    F -- 是 --> H[读取 hunt 与 exports]
    H --> I[只向用户报告路径和脱敏摘要]
    I --> J[需要时由用户导入配置]
```

推荐的 Agent 调用模板：

```bash
bin/urnet-residential \
  --state-dir "$HOME/.config/urnet-residential" \
  auto \
  --country US \
  --min-speed-kbps 1500 \
  --multi-account \
  --out-dir ./out \
  --json
```

执行后同时检查：

1. 进程退出码
2. JSON 是否可解析
3. 顶层 `ok` 是否为 `true`
4. `hunt.status` 是否为 `kept`
5. `exports.files` 中的文件是否存在
6. 输出内容是否仍含有未脱敏凭据

## 对话示例

下面的例子展示面对不同需求时，Agent 应该如何调用工具，以及应该向用户回复什么。约定如下：

- **你说**：你发给 Agent 的自然语言请求。
- **Agent 执行**：Agent 实际运行的命令，都带有 `--json`，不带 `--show-secret`。
- **Agent 回复**：Agent 只报告路径、数量和脱敏摘要，不输出凭据。

示例中的账号别名、出口 IP 和数值仅用于说明。

### 示例 1：获取代理并导出配置

**你说**

> 帮我找一个日本住宅代理，速度至少 1500 KB/s，导出成 FlClash 和 Shadowrocket 配置，放到 `~/proxy-out`。

**Agent 执行**

```bash
bin/urnet-residential accounts check --all --json
bin/urnet-residential auto \
  --country JP \
  --min-speed-kbps 1500 \
  --max-latency-ms 800 \
  --multi-account \
  --out-dir ~/proxy-out \
  --json
```

**Agent 回复**

> 已获取并验证 1 个日本住宅代理。
>
> - 出口：`JP`，平均延迟约 `120 ms`，下载约 `2400 KB/s`
> - 尝试 `2` 个候选，其中 `1` 个未通过验证并已释放
> - 节点：`🇯🇵 JP · main · Tokyo · 203.0.113.10 · …`
> - 文件（`~/proxy-out`，权限 `0600`）：
>   - `flclash.yaml`：导入 FlClash 或 Clash Verge
>   - `shadowrocket.txt`：Shadowrocket 导入用
>   - `shadowrocket.sub.txt`：Base64 订阅
>   - `family-ips.json`：备份和跨项目交换
>
> 请在客户端中导入对应文件。文件包含代理凭据，请勿分享。

`auto` 默认会检查并刷新账号，在启用且健康的账号之间轮换，等待 `180` 秒后做延迟复测，验证通过的候选会被保留。如果只想要候选并自行复核，加上 `--no-keep`。

### 示例 2：查询可用国家和候选

**你说**

> 现在有哪些国家可以选？新加坡速度超过 2000 KB/s 的节点大概有几个？

**Agent 执行**

```bash
bin/urnet-residential locations --json
bin/urnet-residential providers \
  --country SG \
  --min-speed-kbps 2000 \
  --count 25 \
  --json
```

**Agent 回复**

> 目前共有 `18` 个可用国家，包括 `US`、`JP`、`SG`、`GB`、`DE` 等。
>
> 新加坡共有 `12` 个候选，其中速度达到 `2000 KB/s` 的有 `3` 个。这一步只查询估算值，没有创建代理，也没有消耗账号的创建额度。

这两个命令都是只读操作，不改变远端状态，适合在正式获取前评估条件是否可行。如果符合条件的候选很少，可以先降低 `--min-speed-kbps`，再提高门槛。

### 示例 3：人工复核后保留

**你说**

> 找一个菲律宾的住宅代理。我想要先自己在 Ping0 上看一下 IP 质量再决定是否保留。

**Agent 执行**

```bash
bin/urnet-residential hunt \
  --country PH \
  --min-speed-kbps 1500 \
  --multi-account \
  --json
```

`hunt` 返回 `status: "awaiting_review"` 和三个复核链接：

**Agent 回复**

> 已找到 1 个通过 6 轮连通性检查的候选，尚未保留。
>
> - 出口 IP：`112.207.182.141`（`PH`）
> - 复核链接：
>   - Ping0：`https://ping0.cc/ip/112.207.182.141`
>   - IPPure：`https://ippure.com/?ip=112.207.182.141`
>   - Scamalytics：`https://scamalytics.com/ip/112.207.182.141`
>
> 请打开链接查看 IP 类型、风控值和共享人数，把结果告诉我，我再记录并保留。如果 Ping0 弹出人工验证，可以用 IPPure 代替。

**你说**

> 查到了：家庭宽带 IP，原生 IP，风控值 4%，共享人数 1 到 10，没发现代理、VPN 或机房标记。可以保留。

**Agent 执行**

```bash
bin/urnet-residential reputation \
  --ippure 4 \
  --scamalytics 0 \
  --residential \
  --json

bin/urnet-residential keep --json
```

**Agent 回复**

> 已记录复核结果并保留该代理。它现在会出现在 `export` 类命令的默认范围（`--scope kept`）中。

`reputation` 默认作用于当前候选。上面的 `--ippure 4` 是 IPPure 风控分，对应[出口 IP 质量复核](#出口-ip-质量复核)截图中的“风控值 4%”；Ping0 未触发人工验证时，可以改用 `--ping0 4 --shared 10` 记录 Ping0 的风控值和共享人数。

`keep` 会检查 6 轮验证记录、分数门槛（均不超过 `10`）和风险标记，任何一项不满足都会拒绝保留。如果 Scamalytics 风险值偏高但你确认要保留，可以使用 `keep --force`，此时应向用户说明原因。

### 示例 4：维护账号池

**你说**

> 看一下我的账号都还正常吗？`app1` 好像过期了。

**Agent 执行**

```bash
bin/urnet-residential accounts list --json
bin/urnet-residential accounts check --all --json
```

**Agent 回复**

> 账号池共有 `3` 个账号：
>
> | 别名 | 启用 | 状态 | 说明 |
> |---|---|---|---|
> | `main` | 是 | `healthy` | 正常 |
> | `app1` | 是 | `expired` | 令牌已过期，自动刷新失败，需要重新登录 |
> | `backup` | 否 | `healthy` | 已禁用，不会参与轮换 |
>
> `main` 可用，目前不影响获取代理。`app1` 需要重新登录：
>
> ```bash
> bin/urnet-residential login --code YOUR_AUTH_CODE --alias app1
> ```
>
> 请在终端自行执行，不要把认证码发到对话里。

`accounts check` 会验证账号是否在线，并在令牌即将过期时自动刷新。状态为 `expired` 且无法自动刷新的账号需要人工重新登录，Agent 不应代为处理凭据。

### 示例 5：释放代理

**你说**

> `backup` 账号下的代理不用了，帮我列出来，我再决定释放哪个。

**Agent 执行**

```bash
bin/urnet-residential list --account backup --json
```

**Agent 回复**

> `backup` 账号下共有 `2` 条代理记录：
>
> | `client-id` | 出口 IP | 国家 | 已保留 | 验证次数 |
> |---|---|---|---|---|
> | `a1b2…` | `203.0.113.10` | `US` | 是 | `6` |
> | `c3d4…` | `198.51.100.7` | `GB` | 否 | `3` |
>
> 释放远端代理后无法恢复，释放后该账号的 hosted proxy 名额会空出，可以再创建新的代理。请确认要释放的 `client-id`。

**你说**

> 释放 `c3d4…` 那个。

**Agent 执行**

```bash
bin/urnet-residential remove \
  --account backup \
  --client-id c3d4 \
  --force-remote \
  --json
```

**Agent 回复**

> 已释放 `backup` 账号下的代理 `c3d4…`，远端 hosted proxy 和本地记录均已删除。

释放远端代理属于破坏性操作。Agent 应先列出候选，等用户明确指定 `client-id` 后再执行；用户没有确认时，只报告列表，不执行 `remove --force-remote`。

### 示例 6：在自动化任务中使用

**你说**

> 每天早上 8 点获取一个美国住宅代理并更新 `~/proxy-out` 里的配置，失败的话告诉我原因。

**Agent 执行**

```bash
bin/urnet-residential \
  --state-dir "$HOME/.config/urnet-residential" \
  auto \
  --country US \
  --min-speed-kbps 1500 \
  --multi-account \
  --retest-interval 0 \
  --out-dir "$HOME/proxy-out" \
  --json
```

**Agent 回复**

> 今日任务完成。已保留 `1` 个 `US` 住宅代理，配置文件已更新到 `~/proxy-out`，共 `4` 个节点。

如果任务失败，Agent 的回复应当类似：

> 今日任务未完成，工具返回：`Reached max candidates (20) without finding a passing residential proxy`。已尝试的候选均未通过验证，并已释放。建议放宽 `--max-latency-ms` 或降低 `--min-speed-kbps` 后重试。

定时任务需要注意几点：

- 用退出码和 JSON 的 `ok` 字段判断成败，不要解析日志文本。
- `--retest-interval 0` 跳过 `180` 秒的复测等待，适合无人值守任务；条件允许时保留默认值，结果更可靠。
- 导出范围默认是 `--scope kept`，所以 `~/proxy-out` 中的配置会包含所有已保留的代理，而不只是本次新增的那个。
- 失败时不要立即循环重试，URnetwork 对创建接口有速率限制。按[失败处理](#失败处理)中的建议处理。

## JSON 输出约定

成功时，`auto --json` 的结构类似下面的形式。字段值仅作结构示例：

```json
{
  "ok": true,
  "checkedAccounts": 1,
  "hunt": {
    "ok": true,
    "status": "kept",
    "triedCount": 2,
    "rejectedCount": 1,
    "candidate": {
      "accountId": "account-id",
      "clientId": "client-id",
      "exitIp": "203.0.113.10",
      "exitCountryCode": "US",
      "avgLatencyMs": 120,
      "avgDownloadKbps": 2400.5,
      "maskedHttpsUrl": "https://***@proxy.example:443"
    }
  },
  "exports": {
    "nodeCount": 1,
    "nodeNames": ["US residential"],
    "files": {
      "flclashYaml": "out/flclash.yaml",
      "shadowrocketText": "out/shadowrocket.txt",
      "shadowrocketBase64": "out/shadowrocket.sub.txt",
      "familyJson": "out/family-ips.json"
    }
  }
}
```

失败时，命令通常以退出码 `1` 结束，并输出脱敏后的错误对象：

```json
{
  "ok": false,
  "error": "redacted error message"
}
```

Agent 只应把 `error` 作为诊断依据。不要通过启用 `--show-secret` 来“补全”错误信息。

## Agent 安全规则

### 1. 始终隔离状态目录

默认使用：

```bash
--state-dir "$HOME/.config/urnet-residential"
```

如果任务要求临时状态，使用新的临时目录，并在任务结束后按用户要求清理。不得访问 `urnetd` 的状态目录。

### 2. 始终使用 JSON 和默认脱敏

推荐：

```bash
bin/urnet-residential accounts list --json
bin/urnet-residential auto --country US --json
```

避免：

```bash
bin/urnet-residential auto --country US --json --show-secret
```

`--show-secret` 只适用于用户明确要求在受控环境中查看凭据的场景。即使使用，也不能把结果复制到对话或外部日志。

### 3. 保护导出文件

导出文件包含可用的代理凭据。Agent 应：

- 使用用户指定的输出目录
- 不把文件内容读入对话
- 只报告文件路径、文件类型和节点数量
- 不把输出目录加入 Git
- 不通过网络上传文件，除非用户明确要求

### 4. 尊重账号限制

URnetwork 对免费账号有 hosted proxy 数量限制，并对创建请求进行速率限制。使用 `--multi-account` 让工具在健康账号之间轮换，不要自行写高频重试循环。

当账号已有可用代理时，优先复用或列出已有记录。验证失败后由工具负责释放候选，Agent 不应无条件重复创建。

### 5. 对远端变更保持谨慎

以下操作会改变远端状态：

- 创建 hosted proxy
- 保留代理
- 释放远端代理
- 刷新账号凭据

自动化任务可以按用户请求执行获取和保留流程。释放远端代理属于破坏性操作，除非用户明确要求，否则只报告可释放的 `client-id`，不执行 `remove --force-remote`。

## 失败处理

| 情况 | Agent 行为 |
|---|---|
| 没有启用且健康的账号 | 停止自动创建，报告账号状态 |
| 候选国家不匹配 | 报告筛选结果，建议更换国家或放宽条件 |
| 延迟或下载检查失败 | 读取脱敏摘要，等待工具释放后再决定是否重试 |
| 达到创建限流 | 不立即循环重试，等待限流窗口或切换健康账号 |
| K/V 状态文件损坏 | 不覆盖原文件，报告路径并请求用户确认恢复方式 |
| 导出目录不可写 | 报告目录权限错误，使用用户指定的新目录 |
| JSON 解析失败 | 保留退出码和脱敏 stderr，不能把非 JSON 文本当成功结果 |

---

## 目录结构

```text
urnet-residential/
├── assets/
│   └── mihomo_rules.yaml.gz       # 内置 Mihomo 黑名单和广告规则
├── bin/
│   └── urnet-residential           # 主 CLI 启动脚本
├── docs/
│   └── images/                     # README 中使用的截图
├── scripts/
│   └── auto_residential.sh         # 一键获取和导出的 Shell 包装器
├── urnet_residential/
│   ├── __init__.py                 # 包信息
│   ├── __main__.py                 # python -m 入口
│   ├── accounts_ops.py             # 登录、账号池、刷新和健康检查
│   ├── api.py                      # URnetwork API 客户端和错误分类
│   ├── cli.py                      # argparse 命令行和 JSON 输出
│   ├── exporter.py                 # FlClash、Shadowrocket、家庭 JSON 导出
│   ├── hunt.py                     # 创建、验证、寻找、保留和释放代理
│   ├── proxy_client.py              # 标准库 TLS-over-TLS HTTPS 代理客户端
│   └── state.py                    # 原子状态存储、JWT 和脱敏工具
├── tests/
│   ├── mock_servers.py             # API 和代理测试服务
│   ├── test_export_and_cli.py      # 导出和 CLI 测试
│   ├── test_hunt_and_proxy.py      # 搜索和代理验证测试
│   └── test_state_and_auth.py      # 状态和认证测试
├── README.md                       # 人类和 Agent 使用文档
└── SKILL.md                        # Agent 的详细执行规则
```

---

## 故障排查

### `No account configured`

先登录或导入账号，然后检查账号状态：

```bash
bin/urnet-residential accounts list --json
bin/urnet-residential accounts check --all --json
```

### 找不到符合条件的候选

依次检查：

- 国家代码是否为两位 ISO 代码
- `--min-speed-kbps` 是否过高
- `--max-latency-ms` 是否过低
- 是否启用了正确的账号
- 是否需要使用 `--multi-account`

### 代理验证失败

工具会检查出口 IP、国家匹配、HTTPS 可达性和下载能力。可以先使用更宽松的速度条件定位候选，再逐步提高门槛：

```bash
bin/urnet-residential providers \
  --country US \
  --min-speed-kbps 500 \
  --json
```

测试环境可以用 `--insecure-proxy` 或 `--insecure-target` 跳过 TLS 验证，但生产流程不应使用这两个参数。

### `ping0.cc` 出现人工验证

改用 IPPure 进行复核：

```bash
bin/urnet-residential reputation \
  --ippure 5 \
  --scamalytics 0 \
  --residential \
  --json
```

### 导出文件权限或目录问题

确认输出目录存在并且当前用户可写。工具会以 `0600` 写入敏感导出文件，不建议手动放宽权限。

---

## 测试

运行 Python 测试：

```bash
python3 -m unittest discover -s tests -v
```

检查 Shell 启动脚本语法：

```bash
bash -n bin/urnet-residential scripts/auto_residential.sh
```

查看命令完整帮助：

```bash
bin/urnet-residential --help
bin/urnet-residential auto --help
bin/urnet-residential accounts --help
bin/urnet-residential export-all --help
```

---

## 相关文件

- [`SKILL.md`](SKILL.md) — AI Agent 的完整调用规则、安全边界和标准工作流
- [`bin/urnet-residential`](bin/urnet-residential) — 主命令入口
- [`scripts/auto_residential.sh`](scripts/auto_residential.sh) — 自动获取和导出包装器
- [`assets/mihomo_rules.yaml.gz`](assets/mihomo_rules.yaml.gz) — 内置 Mihomo 规则包
