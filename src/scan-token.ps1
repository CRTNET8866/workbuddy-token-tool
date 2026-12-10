#Requires -Version 5.1
<#
.SYNOPSIS
    只读扫描本机 Electron 应用（默认 WorkBuddy / CodeBuddy）的进程内存，
    提取**你自己账号**的 access token，并挑出最像「账号令牌」的那一条。

.DESCRIPTION
    - 只调用 OpenProcess + ReadProcessMemory，不写内存、不注入、不联网。
    - 默认打码输出；写入的文件也不含完整令牌，除非显式加 -Raw。
    - 只在 Windows 上工作（依赖 kernel32）。

.EXAMPLE
    # 扫描并写入 ..\token.txt（打码）
    powershell -ExecutionPolicy Bypass -File .\src\scan-token.ps1

.EXAMPLE
    # 在终端里直接看完整令牌（谨慎：会留在终端历史/录制里）
    .\src\scan-token.ps1 -Raw -NoWrite

.EXAMPLE
    # 给脚本用：输出 JSON
    .\src\scan-token.ps1 -Json -NoWrite
#>
[CmdletBinding()]
param(
    # 进程名匹配（正则）
    [string]$ProcessName = 'WorkBuddy|CodeBuddy|workbuddy',
    # 每个进程最多扫多少内存（MB）
    [long]$MaxMB = 3000,
    # 输出文件；默认仓库根目录 token.txt
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot -Parent) 'token.txt'),
    # 输出 JSON（给其它脚本消费）
    [switch]$Json,
    # 打印完整令牌（默认打码）
    [switch]$Raw,
    # 不写文件
    [switch]$NoWrite
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Info($msg) { if (-not $Json) { Write-Host $msg } }

function Get-Masked([string]$token) {
    if ([string]::IsNullOrEmpty($token)) { return '' }
    if ($token.Length -le 24) { return ('*' * $token.Length) }
    return $token.Substring(0, 12) + '…' + $token.Substring($token.Length - 6)
}

function ConvertFrom-Base64Url([string]$text) {
    $s = $text.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) {
        2 { $s += '==' }
        3 { $s += '=' }
        1 { return $null }
    }
    try { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) } catch { return $null }
}

function Get-JwtPayload([string]$jwt) {
    $parts = $jwt.Split('.')
    if ($parts.Length -lt 2) { return $null }
    $json = ConvertFrom-Base64Url $parts[1]
    if (-not $json) { return $null }
    try { return $json | ConvertFrom-Json } catch { return $null }
}

# ---------------------------------------------------------------- 1. 载入扫描器
$cs = Join-Path $PSScriptRoot 'MemScan.cs'
if (-not (Test-Path $cs)) { Write-Error "缺少 $cs"; exit 1 }
if (-not ('MemScan' -as [type])) { Add-Type -TypeDefinition (Get-Content -Raw $cs) }

# ---------------------------------------------------------------- 2. 找进程
$procs = @(Get-Process | Where-Object { $_.ProcessName -match $ProcessName })
if ($procs.Count -eq 0) {
    Write-Info "没有找到匹配 '$ProcessName' 的进程。"
    Write-Info "请先启动并登录客户端，再重跑；或用 -ProcessName 'YourApp' 指定。"
    if ($Json) { '{"ok":false,"reason":"no-process"}' }
    exit 3
}

# ---------------------------------------------------------------- 3. 扫内存
$candidates = @{}
foreach ($p in $procs) {
    $scanned = 0
    try {
        $hits = [MemScan]::Scan($p.Id, ($MaxMB * 1MB), [ref]$scanned)
    } catch {
        Write-Info ("跳过 pid {0}: {1}" -f $p.Id, $_.Exception.Message)
        continue
    }
    Write-Info ("pid {0,-7} {1,-18} 扫描 {2,7:N1} MB  命中 {3}" -f $p.Id, $p.ProcessName, ($scanned / 1MB), $hits.Count)
    foreach ($h in $hits) {
        $parts = $h -split "`t", 2
        if ($parts.Count -ne 2) { continue }
        $kind = $parts[0]; $value = $parts[1]
        if (-not $candidates.ContainsKey($value)) {
            $candidates[$value] = [pscustomobject]@{ Source = $kind; Pid = $p.Id; Value = $value }
        }
    }
}

if ($candidates.Count -eq 0) {
    Write-Info "没有命中任何令牌候选。可能是：没登录、进程已被系统挂起、或换了存储方式。"
    if ($Json) { '{"ok":false,"reason":"no-candidate"}' }
    exit 2
}

# ---------------------------------------------------------------- 4. 挑令牌
$rows = foreach ($c in $candidates.Values) {
    $payload = $null
    if ($c.Value.StartsWith('eyJ')) { $payload = Get-JwtPayload $c.Value }
    $iss = if ($payload) { [string]$payload.iss } else { '' }
    $aud = if ($payload) { [string]$payload.aud } else { '' }
    $exp = if ($payload -and $payload.exp) { [int64]$payload.exp } else { 0 }
    $nick = if ($payload) { [string]$payload.nickname } else { '' }
    $isAccount = ($iss -match 'workbuddy') -or ($aud -eq 'account')
    $expText = ''
    if ($exp -gt 0) { $expText = ([DateTimeOffset]::FromUnixTimeSeconds($exp)).ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
    $score = 0
    if ($isAccount) { $score += 2 }
    if ($exp -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { $score += 1 }
    [pscustomobject]@{
        Source    = $c.Source
        Pid       = $c.Pid
        Iss       = $iss
        Aud       = $aud
        Exp       = $exp
        ExpText   = $expText
        Nickname  = $nick
        Score     = $score
        Value     = $c.Value
    }
}

$ranked = $rows | Sort-Object -Property @{ Expression = 'Score'; Descending = $true },
                                        @{ Expression = 'Exp'; Descending = $true }
$best = $ranked | Select-Object -First 1

# ---------------------------------------------------------------- 5. 输出
$shownToken = if ($Raw) { $best.Value } else { Get-Masked -token $best.Value }

if ($Json) {
    [pscustomobject]@{
        ok        = $true
        token     = $shownToken
        masked    = (-not $Raw)
        expiresAt = $best.ExpText
        issuer    = $best.Iss
        source    = $best.Source
        candidates = $ranked.Count
    } | ConvertTo-Json -Compress
} else {
    Write-Host ''
    $ranked | Select-Object -First 8 | ForEach-Object {
        $token = if ($Raw) { $_.Value } else { Get-Masked -token $_.Value }
        Write-Host ("[{0}] {1}  exp={2}  {3}" -f $_.Source, $_.ExpText, $_.Iss, $token)
    }
    Write-Host ''
    Write-Host ("共 {0} 条候选，推荐这一条：" -f $ranked.Count)
    Write-Host ('  ' + $shownToken)
    Write-Host ("  过期时间：{0}  来源：{1}" -f $best.ExpText, $best.Source)
    if (-not $Raw) { Write-Host "  （默认打码；要看完整令牌加 -Raw，或直接读下面的文件）" }
}

if (-not $NoWrite) {
    $dir = Split-Path $Out -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $content = $best.Value
    if (-not $Raw) { $content = "# 打码输出；要完整令牌请加 -Raw`n" + (Get-Masked -token $best.Value) }
    Set-Content -Path $Out -Value $content -Encoding UTF8 -NoNewline
    Write-Info ("`n已写入 {0}（{1}）" -f $Out, $(if ($Raw) { '完整令牌，注意不要再转发' } else { '打码，仅供确认' }))
}

exit 0
