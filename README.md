# WorkBuddy Token Tool

[![支持作者](https://img.shields.io/badge/支持作者-来%20KE1%20工具站-ff6b6b?style=flat-square)](https://ketool.club/support?from=github-token-tool)

> 只读扫描本机客户端（WorkBuddy / 同类 Electron 应用）的进程内存，取出**你自己账号**的
> access token，供自己的脚本或客户端调用同一账号的接口。

**它不绕过任何鉴权**：读的是本机已经存在、你已经登录后拿到的令牌。
**它不联网、不写内存、不注入、不 Patch。**

> ⚠️ 令牌就是 bearer credential，等同账号密码。只在自己机器、自己账号上用；
> 不要提交到仓库、不要发群里、不要放进 CI secret 以外的任何地方。
> 这类做法通常违反服务条款，风险自负（见文末）。

---

## 环境

| 项 | 要求 |
|---|---|
| 系统 | Windows 10 / 11 |
| PowerShell | 5.1（系统自带）或 7.x |
| 权限 | 普通用户即可（同一用户自己的进程）；不需要管理员 |
| 依赖 | 无（C# 扫描器运行时用 `Add-Type` 编译） |

## 快速开始

1. 启动客户端并**登录**（令牌只在登录后存在于内存）；
2. 在本目录执行：

```powershell
# 双击 token.cmd 也行；默认打码输出 + 写 token.txt（打码）
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\scan-token.ps1
```

3. 要看/要用完整令牌：

```powershell
.\src\scan-token.ps1 -Raw -Out .\token.txt
```

输出示例（默认打码）：

```
pid 12345  WorkBuddy  扫描  1842.3 MB  命中 7

[JWT] 2027-01-08 12:09  https://www.workbuddy.cn/auth/realms/copilot  eyJhbGciOiJS…itVBJw

共 7 条候选，推荐这一条：
  eyJhbGciOiJS…itVBJw
  过期时间：2027-01-08 12:09  来源：JWT
```

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-ProcessName` | `WorkBuddy\|CodeBuddy\|workbuddy` | 进程名正则；换客户端就改这个 |
| `-MaxMB` | `3000` | 每个进程最多扫多少内存 |
| `-Out` | `..\token.txt` | 输出文件路径 |
| `-Raw` | 关 | 打印/写入**完整**令牌（默认打码） |
| `-Json` | 关 | 输出一行 JSON，方便被别的脚本消费 |
| `-NoWrite` | 关 | 不写文件 |

JSON 形态：

```json
{"ok":true,"token":"<打码或完整>","masked":true,"expiresAt":"2027-01-08 12:09","issuer":"https://www.workbuddy.cn/auth/realms/copilot","source":"JWT","candidates":7}
```

## 原理

```
进程枚举（名字正则）
  → OpenProcess(PROCESS_VM_READ)
  → VirtualQueryEx 遍历「已提交 + 可读」区域
  → 4 MB 分块 ReadProcessMemory
  → 正则：JWT / accessToken / refreshToken 字段
  → UTF-16LE 兼容（把 0x00 去掉再扫一遍，Electron 两种编码都可能）
  → Base64URL 解 JWT payload
  → 打分排序：iss 含 workbuddy / aud=account（+2）、未过期（+1）、exp 最大
```

`src/MemScan.cs` 只做前三步；挑选与打码在 `src/scan-token.ps1`。

## 常见问题

**找不到进程**
先启动并登录；客户端进程名不一定叫 WorkBuddy，用任务管理器看一眼，再用
`-ProcessName 'YourApp'` 指定。

**0 条候选**
令牌可能在独立子进程或加密存储里。把 `-MaxMB` 调大、重启客户端再扫；
Chromium 的 LevelDB 里也有副本，但格式是 snappy 压缩，不如内存扫描直接。

**拒绝访问 / 权限错误**
用启动客户端的同一个用户运行；不要提权到管理员去扫别的用户的进程。

**多条候选**
默认已按 `iss/aud/exp` 排序，第一条通常就是主账号 access token；
`refreshToken` 字段命中的是刷新令牌，别混用。

**杀软告警**
读进程内存天然会被启发式标记。脚本只读、源码全在仓库里，可自行审阅后加白。

**令牌多久过期**
以 `exp` 为准（通常 30 天）。过期后重新登录客户端再跑一次即可。

## 安全与合规

- 令牌是 bearer credential：拿到它就能用你的账号额度。泄漏后请立刻在客户端退出登录，
  让该令牌失效。
- 只用于**本人账号、本人设备**。不要把它做成服务给别人发令牌，也不要把令牌写进公开仓库。
- 本项目与 WorkBuddy / CodeBuddy 官方无关。用本工具访问其接口可能违反服务条款，
  由此产生的后果（封号、额度、法律责任）由使用者承担。
- 仓库里不含任何真实令牌、账号、邮箱；`token.txt` 已在 `.gitignore` 里。

## 配套项目

- [workbuddy-daily-checkin](https://github.com/CRTNET8866/workbuddy-daily-checkin)：
  用本工具取到的令牌，在服务器上每天自动签到领积分（cron / systemd，零依赖）。

取到令牌后想直接在手机上跑一个能读写文件、执行 shell 的 agent，可以看
[forge-agent](https://github.com/CRTNET8866/forge-agent)：把 `token.txt` 推到
`/sdcard/Download/wb-token.txt`，App 启动会自动导入并删掉文件。

## License

MIT，见 `LICENSE`。

## 支持作者

这个项目是 MIT 开源、完全免费的。如果它帮你省了时间，欢迎来 **[KE1 工具站](https://ketool.club/support?from=github-token-tool)** 看看 ——
那里有几个我每天在用的工具：教育教学资源下载、琴谱下载、PDF 加水印，免费的直接用，
付费的按积分算，就当请我喝杯咖啡。

不花钱的支持同样有用：⭐ Star 这个仓库、提 Issue 报 Bug、把项目转给用得上的人。
