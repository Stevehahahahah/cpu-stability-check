<# :
@echo off
title ROG Zephyrus G14 Stability Check
powershell -NoProfile -ExecutionPolicy Bypass -Command "$__self='%~f0'; iex ([IO.File]::ReadAllText($__self, [Text.Encoding]::UTF8))"
echo.
pause
exit /b
#>
# ====================================================================
#  ROG 幻14 (AMD) 游戏卡死 / 闪退 稳定性检测 + 保修取证
#  用法: 双击运行（右键“以管理员身份运行”能多读到硬盘健康数据）。
#  全程只读，不修改任何系统 / BIOS 设置。报告自动保存到桌面。
#  检测内容:
#    1. 机型、序列号（查保修用）、BIOS、CPU、内存
#    2. 显卡、驱动版本、显卡模式（混合 / 独显直连）、华硕软件
#    3. 最近 90 天日志: CPU 硬件错误、蓝屏、显卡卡死重置、
#       游戏无响应 / 闪退、硬盘控制器错误
#    4. 硬盘健康
#    5. CPU 逐核 + 全核 + 内存 压力测试（结果逐位比对）
#    6. 结论: 问题出在哪个方向 + 能不能保修
# ====================================================================

$ErrorActionPreference = 'Continue'
try { $Host.UI.RawUI.WindowTitle = '幻14 卡死/闪退 稳定性检测' } catch {}

$Desktop = [Environment]::GetFolderPath('Desktop')
if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop)) { $Desktop = $env:USERPROFILE }
$LogPath = Join-Path $Desktop ('幻14稳定性检测报告_' + (Get-Date -Format 'yyyyMMdd_HHmm') + '.txt')

function Say {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    try { Add-Content -LiteralPath $LogPath -Value $Text -Encoding UTF8 -ErrorAction Stop } catch {}
}

function Section([string]$Title) {
    Say ''
    Say ('==== ' + $Title + ' ====') 'Cyan'
}

$Findings = New-Object System.Collections.ArrayList
function Note([int]$Level, [string]$Text) {
    [void]$Findings.Add([pscustomobject]@{ Level = $Level; Text = $Text })
    $c = 'Green'; $tag = '[正常]'
    if ($Level -eq 1) { $c = 'Yellow';     $tag = '[提示]' }
    if ($Level -eq 2) { $c = 'DarkYellow'; $tag = '[注意]' }
    if ($Level -ge 3) { $c = 'Red';        $tag = '[严重]' }
    Say ('  ' + $tag + ' ' + $Text) $c
}

function Add-Count($Table, $Key) {
    if ($Table.ContainsKey($Key)) { $Table[$Key]++ } else { $Table[$Key] = 1 }
}

function Format-Top($Table, [int]$N = 5) {
    $items = @($Table.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First $N)
    return (($items | ForEach-Object { [string]$_.Key + ' x' + $_.Value }) -join ', ')
}

# ---------------- 测试程序 (C#，编译后在子进程里跑) ----------------
$WorkerCs = @'
using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;

public static class VminWorker
{
    [StructLayout(LayoutKind.Sequential)]
    struct PowerThrottlingState { public uint Version; public uint ControlMask; public uint StateMask; }

    [DllImport("kernel32.dll")]
    static extern bool SetProcessInformation(IntPtr hProcess, int infoClass, ref PowerThrottlingState info, uint size);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    static int s_result = 0;
    static long s_iters = 0;

    public static long Iterations { get { return Interlocked.Read(ref s_iters); } }

    // opt out of EcoQoS / power throttling so the core really runs at full boost
    static void Boost()
    {
        try
        {
            PowerThrottlingState st = new PowerThrottlingState();
            st.Version = 1; st.ControlMask = 1; st.StateMask = 0;
            SetProcessInformation(GetCurrentProcess(), 4, ref st, (uint)Marshal.SizeOf(typeof(PowerThrottlingState)));
        }
        catch { }
        try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.AboveNormal; } catch { }
    }

    // ---- CPU test. lp >= 0: pin to that logical processor; lp < 0: no pinning ----
    public static int Run(int seconds, int lp, int threads)
    {
        if (lp >= 0)
        {
            if (lp > 63) return 20;
            try { Process.GetCurrentProcess().ProcessorAffinity = new IntPtr(1L << lp); }
            catch { return 20; }
        }
        Boost();
        if (threads < 1) threads = 1;
        DateTime end = DateTime.UtcNow.AddSeconds(seconds);
        Thread[] ts = new Thread[threads];
        for (int t = 0; t < threads; t++)
        {
            uint seed = 2463534242u + (uint)t * 7919u;
            ts[t] = new Thread(delegate ()
            {
                int r = CpuWorker(end, seed);
                if (r != 0) Interlocked.CompareExchange(ref s_result, r, 0);
            });
            ts[t].IsBackground = true;
            ts[t].Start();
        }
        for (int t = 0; t < threads; t++) ts[t].Join();
        return Thread.VolatileRead(ref s_result);
    }

    static int CpuWorker(DateTime end, uint seed)
    {
        try
        {
            byte[] data = MakeData(4 * 1024 * 1024, seed);
            using (SHA256 sha = new SHA256Managed())
            {
                byte[] hData = sha.ComputeHash(data);
                byte[] comp0 = Compress(data);
                byte[] hComp = sha.ComputeHash(comp0);
                if (!Same(sha.ComputeHash(Decompress(comp0)), hData)) return 12;
                ulong refInt = IntKernel(3000000);
                long refFp = FpKernel(400000);
                while (DateTime.UtcNow < end && Thread.VolatileRead(ref s_result) == 0)
                {
                    byte[] c = Compress(data);
                    if (!Same(sha.ComputeHash(c), hComp)) return 11;
                    byte[] d = Decompress(c);
                    if (!Same(sha.ComputeHash(d), hData)) return 12;
                    if (IntKernel(3000000) != refInt) return 14;
                    if (FpKernel(400000) != refFp) return 13;
                    Interlocked.Increment(ref s_iters);
                }
            }
            return 0;
        }
        catch (InvalidDataException) { return 16; }
        catch (Exception ex)
        {
            try { Console.Error.WriteLine(ex.GetType().Name + ": " + ex.Message); } catch { }
            return 15;
        }
    }

    // ---- Memory test: each thread fills its own block with a pattern and reads it back ----
    public static int MemTest(int seconds, int mbPerThread, int threads)
    {
        Boost();
        if (threads < 1) threads = 1;
        DateTime end = DateTime.UtcNow.AddSeconds(seconds);
        Thread[] ts = new Thread[threads];
        for (int t = 0; t < threads; t++)
        {
            ulong seed = 0x9E3779B97F4A7C15UL * (ulong)(t + 1);
            ts[t] = new Thread(delegate ()
            {
                int r = MemWorker(end, mbPerThread, seed);
                if (r != 0) Interlocked.CompareExchange(ref s_result, r, 0);
            });
            ts[t].IsBackground = true;
            ts[t].Start();
        }
        for (int t = 0; t < threads; t++) ts[t].Join();
        return Thread.VolatileRead(ref s_result);
    }

    static int MemWorker(DateTime end, int mb, ulong seed)
    {
        ulong[] a;
        try { a = new ulong[(long)mb * 131072L]; }
        catch (OutOfMemoryException) { return 22; }
        try
        {
            int pass = 0;
            while (DateTime.UtcNow < end && Thread.VolatileRead(ref s_result) == 0)
            {
                ulong start = (seed ^ ((ulong)pass * 0xBF58476D1CE4E5B9UL)) | 1UL;
                ulong mask = ((pass & 1) == 1) ? 0xFFFFFFFFFFFFFFFFUL : 0UL;
                ulong x = start;
                for (int i = 0; i < a.Length; i++)
                {
                    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                    a[i] = x ^ mask;
                }
                x = start;
                for (int i = 0; i < a.Length; i++)
                {
                    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                    if (a[i] != (x ^ mask)) return 21;
                }
                pass++;
                Interlocked.Increment(ref s_iters);
            }
            return 0;
        }
        catch (Exception ex)
        {
            try { Console.Error.WriteLine(ex.GetType().Name + ": " + ex.Message); } catch { }
            return 15;
        }
    }

    static byte[] MakeData(int n, uint seed)
    {
        byte[] b = new byte[n];
        uint s = seed;
        for (int i = 0; i < n; i++)
        {
            s ^= s << 13; s ^= s >> 17; s ^= s << 5;
            if ((i & 7) == 0) b[i] = (byte)s;
            else b[i] = (byte)(((i >> 5) & 0x3F) + (s & 3));
        }
        return b;
    }

    static byte[] Compress(byte[] data)
    {
        MemoryStream ms = new MemoryStream();
        using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true))
        {
            ds.Write(data, 0, data.Length);
        }
        return ms.ToArray();
    }

    static byte[] Decompress(byte[] comp)
    {
        using (MemoryStream src = new MemoryStream(comp))
        using (DeflateStream ds = new DeflateStream(src, CompressionMode.Decompress))
        using (MemoryStream dst = new MemoryStream())
        {
            ds.CopyTo(dst);
            return dst.ToArray();
        }
    }

    static ulong IntKernel(int rounds)
    {
        ulong x = 0x9E3779B97F4A7C15UL, acc = 0;
        for (int i = 0; i < rounds; i++)
        {
            x ^= x << 7; x ^= x >> 9;
            acc += x * 0xBF58476D1CE4E5B9UL;
            acc = (acc << 13) | (acc >> 51);
            acc ^= (ulong)i * 0x94D049BB133111EBUL;
            if ((i & 1023) == 0) acc += (ulong)(i / 3) + (acc % 1000003UL);
        }
        return acc;
    }

    static long FpKernel(int rounds)
    {
        double a = 1.0, b = 0.5, c = 0.25;
        for (int i = 1; i <= rounds; i++)
        {
            a = Math.Sqrt(a * 1.0000001 + i);
            b = Math.Sin(b + a * 1e-6) + Math.Cos(c);
            c = c * 0.999999 + a / (b + 3.0);
        }
        return BitConverter.DoubleToInt64Bits(a + b + c);
    }

    static bool Same(byte[] x, byte[] y)
    {
        if (x.Length != y.Length) return false;
        for (int i = 0; i < x.Length; i++) if (x[i] != y[i]) return false;
        return true;
    }
}
'@

# ---------------- 读取核心拓扑 ----------------
$TopoCs = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class VcCpuTopo
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetSystemCpuSetInformation(IntPtr information, uint bufferLength, out uint returnedLength, IntPtr process, uint flags);

    // 4 ints per entry: Group, LogicalProcessorIndex, CoreIndex, EfficiencyClass
    public static int[] Query()
    {
        uint len = 0;
        GetSystemCpuSetInformation(IntPtr.Zero, 0, out len, IntPtr.Zero, 0);
        if (len == 0) return null;
        IntPtr buf = Marshal.AllocHGlobal((int)len);
        try
        {
            uint got;
            if (!GetSystemCpuSetInformation(buf, len, out got, IntPtr.Zero, 0)) return null;
            List<int> r = new List<int>();
            int off = 0;
            while (off + 20 <= (int)got)
            {
                int size = Marshal.ReadInt32(buf, off);
                int type = Marshal.ReadInt32(buf, off + 4);
                if (size <= 0) break;
                if (type == 0)
                {
                    r.Add(Marshal.ReadInt16(buf, off + 12));
                    r.Add(Marshal.ReadByte(buf, off + 14));
                    r.Add(Marshal.ReadByte(buf, off + 15));
                    r.Add(Marshal.ReadByte(buf, off + 18));
                }
                off += size;
            }
            return r.ToArray();
        }
        finally { Marshal.FreeHGlobal(buf); }
    }
}
'@

$WorkerDll = $null

function Invoke-Worker([int]$Sec, [string]$Call, [string]$Activity, [int]$Grace = 90) {
    $dq = $WorkerDll.Replace("'", "''")
    $cmd = "Add-Type -Path '$dq'; `$r = $Call; [Console]::Out.WriteLine([VminWorker]::Iterations); exit `$r"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $PSHOME 'powershell.exe'
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + $enc
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $hung = $false
    while (-not $proc.WaitForExit(500)) {
        $pct = [Math]::Min(99, [int](100 * $sw.Elapsed.TotalSeconds / [Math]::Max(1, $Sec)))
        Write-Progress -Activity $Activity -Status ('{0} / {1} 秒' -f [int]$sw.Elapsed.TotalSeconds, $Sec) -PercentComplete $pct
        if ($sw.Elapsed.TotalSeconds -gt ($Sec + $Grace)) {
            $hung = $true
            try { $proc.Kill() } catch {}
            [void]$proc.WaitForExit(5000)
            break
        }
    }
    Write-Progress -Activity $Activity -Completed
    $out = ''; $err = ''
    try { $out = [string]$outTask.Result } catch {}
    try { $err = [string]$errTask.Result } catch {}
    $code = $null
    if (-not $hung) { $code = $proc.ExitCode }
    $iters = 0
    $last = (($out.Trim()) -split "`r?`n")[-1]
    if ($last -match '^\d+$') { $iters = [long]$last }
    return [pscustomobject]@{ Hung = $hung; Code = $code; Iters = $iters; Err = $err.Trim() }
}

function Explain($r) {
    if ($r.Hung) { return '卡死（超时无响应）' }
    switch ($r.Code) {
        0  { if ($r.Iters -gt 0) { return 'OK' } else { return '没跑起来' } }
        11 { return '压缩结果算错' }
        12 { return '解压结果算错' }
        13 { return '浮点计算算错' }
        14 { return '整数计算算错' }
        15 { return ('程序异常: ' + $r.Err) }
        16 { return '解压数据损坏' }
        20 { return '无法绑定到该核心' }
        21 { return '内存数据出错（读回来的和写进去的不一样）' }
        22 { return '可用内存不够，没测完' }
    }
    return ('进程崩溃 (代码 0x{0:X8})' -f $r.Code)
}

function Get-Ucode([string]$Name) {
    try {
        $v = (Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name $Name -ErrorAction Stop).$Name
        if ($v -is [byte[]] -and $v.Length -ge 8) {
            $hi = [BitConverter]::ToUInt32($v, 4)
            if ($hi -ne 0) { return $hi }
            return [BitConverter]::ToUInt32($v, 0)
        }
        if ($v -is [byte[]] -and $v.Length -ge 4) { return [BitConverter]::ToUInt32($v, 0) }
    } catch {}
    return $null
}

function Get-Ev($Filter) {
    try { return @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop) } catch { return @() }
}

function Get-NvVersion([string]$v) {
    $p = $v.Split('.')
    if ($p.Count -ge 4) {
        $d = $p[2] + $p[3]
        if ($d.Length -ge 5) {
            $d = $d.Substring($d.Length - 5)
            return $d.Substring(0, 3) + '.' + $d.Substring(3)
        }
    }
    return ''
}

function To-Date($v) {
    try { if ($v) { return [datetime]$v } } catch {}
    return $null
}

$GameRx = 'nightreign|eldenring|gta5|gtav|playgtav'

# ====================================================================
Say '=================================================================' 'White'
Say ' ROG 幻14 游戏卡死 / 闪退 稳定性检测' 'White'
Say (' 时间: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + '    报告: ' + $LogPath)
Say '=================================================================' 'White'

# ---------------- 1. 电脑信息 ----------------
Section '1. 电脑信息（保修要用）'
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$os = Get-CimInstance Win32_OperatingSystem
$mem = @(Get-CimInstance Win32_PhysicalMemory)
$serial = ([string]$bios.SerialNumber).Trim()
$biosDt = To-Date $bios.ReleaseDate
$biosDate = ''; if ($biosDt) { $biosDate = $biosDt.ToString('yyyy-MM-dd') }
$cpuName = ([string]$cpu.Name -replace '\s+', ' ').Trim()
$lpCount = [int]$cpu.NumberOfLogicalProcessors
$memGB = [Math]::Round((($mem | Measure-Object -Property Capacity -Sum).Sum) / 1GB)
$memSpeed = ($mem | Select-Object -First 1).ConfiguredClockSpeed
if (-not $memSpeed) { $memSpeed = ($mem | Select-Object -First 1).Speed }

Say ('  机型:   ' + $cs.Manufacturer + '  ' + $cs.Model)
Say ('  序列号: ' + $serial + '    <- 查保修 / 送修都用这个') 'Yellow'
Say ('  BIOS:   ' + $bios.SMBIOSBIOSVersion + '    发布日期: ' + $biosDate)
Say ('  系统:   ' + $os.Caption + '  (' + $os.Version + ')')
Say ('  CPU:    ' + $cpuName + '  ({0} 核 / {1} 线程)' -f $cpu.NumberOfCores, $lpCount)
$uc = Get-Ucode 'Update Revision'
if ($uc -ne $null) { Say ('  CPU 微码: 0x{0:X}' -f $uc) }
Say ('  内存:   {0} GB  运行在 {1} MT/s' -f $memGB, $memSpeed)

if ($biosDt -and $biosDt -lt (Get-Date).AddMonths(-12)) {
    Note 1 ('BIOS 是 ' + $biosDate + ' 的，超过一年。用 MyASUS（华硕管家）或华硕官网看看有没有更新的 BIOS。')
}

# ---------------- 2. 显卡 ----------------
Section '2. 显卡与驱动'
$gpus = @(Get-CimInstance Win32_VideoController)
$gpuDevError = $false
foreach ($g in $gpus) {
    $ver = [string]$g.DriverVersion
    $dd = To-Date $g.DriverDate
    $line = '  ' + $g.Name + '   驱动 ' + $ver
    if ($g.Name -match 'NVIDIA') {
        $nv = Get-NvVersion $ver
        if ($nv) { $line += (' (NVIDIA ' + $nv + ')') }
    }
    if ($dd) { $line += ('   日期 ' + $dd.ToString('yyyy-MM-dd')) }
    Say $line
    $err = [int]$g.ConfigManagerErrorCode
    if ($err -ne 0) {
        $gpuDevError = $true
        Note 3 ($g.Name + ' 设备报错（错误代码 ' + $err + '）。代码 43 = 显卡被 Windows 停用，常见于驱动损坏或显卡硬件故障。')
    }
    if ($g.Name -match 'NVIDIA|Radeon RX' -and $dd -and $dd -lt (Get-Date).AddMonths(-9)) {
        Note 1 ($g.Name + ' 的驱动是 ' + $dd.ToString('yyyy-MM-dd') + ' 的，比较旧，建议用 DDU 干净卸载后装最新版。')
    }
}
$nvG = @($gpus | Where-Object { $_.Name -match 'NVIDIA' })
$amdG = @($gpus | Where-Object { $_.Name -match 'AMD|Radeon' })
$gpuMode = 'unknown'
if ($nvG.Count -gt 0 -and $amdG.Count -gt 0) {
    $gpuMode = 'hybrid'
    Say '  显卡模式: 混合输出（标准 / Optimus：画面经过集显，游戏在独显上算）'
} elseif ($nvG.Count -gt 0) {
    $gpuMode = 'dgpu'
    Say '  显卡模式: 独显直连（Ultimate / MUX）'
} elseif ($amdG.Count -ge 2) {
    $gpuMode = 'hybrid'
    Say '  显卡模式: 混合输出（AMD 集显 + AMD 独显）'
} elseif ($amdG.Count -eq 1) {
    $gpuMode = 'igpu'
    Say '  显卡模式: 只看到一块 AMD 显卡（集显 / Eco 省电模式，独显被关掉了）'
}

$procNames = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName })
$acSvc = @(Get-Service -Name 'ArmouryCrateService', 'ASUSOptimization', 'ASUSSystemAnalysis' -ErrorAction SilentlyContinue)
$soft = @()
if ($acSvc.Count -gt 0 -or ($procNames -match '^ArmouryCrate').Count -gt 0) { $soft += 'Armoury Crate (奥创)' }
if ($procNames -contains 'GHelper') { $soft += 'G-Helper' }
if ($soft.Count -eq 0) { $soft += '没检测到' }
Say ('  华硕控制软件: ' + ($soft -join ' + '))

# ---------------- 3. 日志 ----------------
Section '3. 系统日志（最近 90 天）'
$since = (Get-Date).AddDays(-90)
$flag = @{ Whea = $false; Bsod = $false; Gpu = $false; Disk = $false; GameHang = $false; GameCrash = $false }

# 3a. CPU / 硬件错误
$whea = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since })
$w18 = @($whea | Where-Object { $_.Id -eq 18 })
$w19 = @($whea | Where-Object { $_.Id -eq 19 })
$w47 = @($whea | Where-Object { $_.Id -eq 47 })
$w17 = @($whea | Where-Object { $_.Id -eq 17 })
Say ('  [硬件错误 WHEA] 致命(18) {0} / 已纠正(19) {1} / 内存纠正(47) {2} / PCIe(17,一般无害) {3}' -f $w18.Count, $w19.Count, $w47.Count, $w17.Count)
$apic = @{}
foreach ($e in @($w18 + $w19)) {
    $msg = ''
    try { $msg = [string]$e.Message } catch {}
    if ($msg -match 'APIC\s*ID\s*[:：]\s*(\d+)') { Add-Count $apic $Matches[1] }
}
if ($apic.Count -gt 0) { Say ('      出错位置 (处理器 APIC ID): ' + (Format-Top $apic 8)) }
if ($w18.Count -gt 0) {
    $flag.Whea = $true
    Note 3 ('有 {0} 次致命硬件错误 (WHEA 18)，最近一次 {1}。这是硬件层面的错误记录。' -f $w18.Count, $w18[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'))
}
if ($w19.Count -ge 5) {
    $flag.Whea = $true
    Note 2 ('有 {0} 次已纠正的硬件错误 (WHEA 19)，频繁出现说明 CPU/内存在稳定边缘。' -f $w19.Count)
} elseif ($w19.Count -gt 0) {
    Note 1 ('有 {0} 次已纠正的硬件错误 (WHEA 19)，偶尔一两次通常不要紧。' -f $w19.Count)
}
if ($w47.Count -gt 0) {
    $flag.Whea = $true
    Note 2 ('有 {0} 次内存纠错记录 (WHEA 47)，内存可能有问题。' -f $w47.Count)
}

# 3b. 蓝屏 / 意外重启
$BugNames = @{
    '00000124' = 'WHEA_UNCORRECTABLE_ERROR (硬件错误)'
    '00000101' = 'CLOCK_WATCHDOG_TIMEOUT (CPU 核心无响应)'
    '00000116' = 'VIDEO_TDR_FAILURE (显卡卡死)'
    '00000117' = 'VIDEO_TDR_TIMEOUT_DETECTED (显卡超时)'
    '0000003b' = 'SYSTEM_SERVICE_EXCEPTION'
    '0000001e' = 'KMODE_EXCEPTION_NOT_HANDLED'
    '00000050' = 'PAGE_FAULT_IN_NONPAGED_AREA'
    '0000000a' = 'IRQL_NOT_LESS_OR_EQUAL'
    '00000139' = 'KERNEL_SECURITY_CHECK_FAILURE'
    '0000001a' = 'MEMORY_MANAGEMENT (内存)'
    '0000007e' = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'
    '000000ef' = 'CRITICAL_PROCESS_DIED'
    '00000133' = 'DPC_WATCHDOG_VIOLATION (驱动/硬盘卡住)'
    '0000009f' = 'DRIVER_POWER_STATE_FAILURE (驱动电源)'
}
$bsod = @(Get-Ev @{ LogName = 'System'; Id = 1001; StartTime = $since } | Where-Object { $_.ProviderName -like '*WER-SystemErrorReporting*' -or $_.ProviderName -eq 'BugCheck' })
$bugCodes = @{}
foreach ($e in $bsod) {
    $m = ''
    try { $m = [string]$e.Message } catch {}
    if ($m -match '0x([0-9a-fA-F]{8})\b') { Add-Count $bugCodes $Matches[1].ToLower() }
}
Say ('  [蓝屏] {0} 次' -f $bsod.Count)
foreach ($kv in ($bugCodes.GetEnumerator() | Sort-Object Value -Descending)) {
    $nm = $BugNames[$kv.Key]; if (-not $nm) { $nm = '' }
    Say ('      0x{0}  x{1}  {2}' -f $kv.Key.ToUpper(), $kv.Value, $nm)
}
if ($bugCodes.ContainsKey('00000124') -or $bugCodes.ContainsKey('00000101')) {
    $flag.Whea = $true
    Note 3 '出现过 0x124 / 0x101 蓝屏，这两种是 CPU/硬件层面的错误。'
}
if ($bugCodes.ContainsKey('00000116') -or $bugCodes.ContainsKey('00000117')) {
    $flag.Gpu = $true
    Note 2 '出现过显卡相关蓝屏 (0x116 / 0x117)。'
}
if ($bsod.Count -gt 0) { $flag.Bsod = $true }

$kp = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since })
Say ('  [非正常关机] (Kernel-Power 41) {0} 次  (卡死后长按电源键关机也会记一次)' -f $kp.Count)

# 3c. 显卡卡死 / 驱动重置
$tdr = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Display'; Id = 4101; StartTime = $since })
$tdrBy = @{}
foreach ($e in $tdr) {
    $m = ''
    try { $m = [string]$e.Message } catch {}
    if ($m -match 'nvlddmkm') { Add-Count $tdrBy 'NVIDIA' }
    elseif ($m -match 'amdkmd') { Add-Count $tdrBy 'AMD' }
    else { Add-Count $tdrBy '其他' }
}
$nvErr = @(Get-Ev @{ LogName = 'System'; ProviderName = 'nvlddmkm'; Level = @(1, 2, 3); StartTime = $since })
$amdErr = @(Get-Ev @{ LogName = 'System'; ProviderName = 'amdkmdag'; Level = @(1, 2, 3); StartTime = $since })

$wer = @(Get-Ev @{ LogName = 'Application'; ProviderName = 'Windows Error Reporting'; Id = 1001; StartTime = $since })
$lke = @{}
$seen = @{}
foreach ($e in $wer) {
    $code = $null
    try {
        if ($e.Properties.Count -gt 5 -and [string]$e.Properties[2].Value -eq 'LiveKernelEvent') { $code = ([string]$e.Properties[5].Value).ToLower() }
    } catch {}
    if (-not $code) {
        $m = ''
        try { $m = [string]$e.Message } catch {}
        if ($m -match 'LiveKernelEvent') {
            if ($m -match 'P1[:：]\s*([0-9a-fA-F]+)') { $code = $Matches[1].ToLower() } else { $code = '?' }
        }
    }
    if ($code) {
        $key = $code + '@' + $e.TimeCreated.ToString('yyyyMMddHHmm')
        if (-not $seen.ContainsKey($key)) { $seen[$key] = 1; Add-Count $lke $code }
    }
}
$LkeNames = @{
    '141' = '显卡引擎超时被重置'
    '117' = '显卡驱动超时 (TDR)'
    '1a1' = '系统界面卡死检测'
    '1a8' = '系统界面卡死检测'
    '193' = '显卡内核诊断'
}
Say ('  [显卡卡死被重置] 驱动重置(4101) {0} 次{1}' -f $tdr.Count, $(if ($tdrBy.Count) { '  (' + (Format-Top $tdrBy) + ')' } else { '' }))
Say ('  [显卡驱动报错] NVIDIA {0} 条 / AMD {1} 条' -f $nvErr.Count, $amdErr.Count)
$lkeTotal = 0
foreach ($kv in ($lke.GetEnumerator() | Sort-Object Value -Descending)) {
    $nm = $LkeNames[$kv.Key]; if (-not $nm) { $nm = '' }
    Say ('      LiveKernelEvent {0}  x{1}  {2}' -f $kv.Key, $kv.Value, $nm)
    $lkeTotal += $kv.Value
}
$gpuHangs = $tdr.Count
foreach ($k in @('141', '117')) { if ($lke.ContainsKey($k)) { $gpuHangs += $lke[$k] } }
if ($gpuHangs -gt 0) {
    $flag.Gpu = $true
    Note 2 ('显卡卡死被系统重置过 {0} 次。玩游戏卡住不动最常见的原因就是这个（驱动、显卡模式切换、或者显卡硬件）。' -f $gpuHangs)
}
if ($nvErr.Count -ge 3 -or $amdErr.Count -ge 3) {
    $flag.Gpu = $true
    Note 2 '显卡驱动反复报错。'
}

# 3d. 游戏无响应 / 闪退
$hang = @(Get-Ev @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002; StartTime = $since })
$app = @(Get-Ev @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since })
$hangBy = @{}; $gameHangBy = @{}
foreach ($e in $hang) {
    $n = ''
    try { $n = [string]$e.Properties[0].Value } catch {}
    if ($n) { Add-Count $hangBy $n; if ($n -match $GameRx) { Add-Count $gameHangBy $n } }
}
$crashBy = @{}; $gameCrashBy = @{}; $gameMods = @{}; $illegal = 0
foreach ($e in $app) {
    $n = ''; $mod = ''; $code = ''
    try { $n = [string]$e.Properties[0].Value; $mod = [string]$e.Properties[3].Value; $code = ([string]$e.Properties[6].Value).ToLower() } catch {}
    if ($code -match 'c000001d|c0000096') { $illegal++ }
    if ($n) {
        Add-Count $crashBy $n
        if ($n -match $GameRx) {
            Add-Count $gameCrashBy $n
            if ($mod) { Add-Count $gameMods ($mod + ' / ' + $code) }
        }
    }
}
Say ('  [程序无响应] 共 {0} 次{1}' -f $hang.Count, $(if ($hangBy.Count) { '   最多: ' + (Format-Top $hangBy 4) } else { '' }))
Say ('  [程序闪退]   共 {0} 次{1}' -f $app.Count, $(if ($crashBy.Count) { '   最多: ' + (Format-Top $crashBy 4) } else { '' }))
if ($gameHangBy.Count -gt 0) {
    $flag.GameHang = $true
    Say ('  >> 游戏无响应记录: ' + (Format-Top $gameHangBy)) 'Yellow'
}
if ($gameCrashBy.Count -gt 0) {
    $flag.GameCrash = $true
    Say ('  >> 游戏闪退记录: ' + (Format-Top $gameCrashBy)) 'Yellow'
    Say ('     出错模块 / 错误码: ' + (Format-Top $gameMods 4)) 'Yellow'
    if (($gameMods.Keys -join ' ') -match 'nvwgf|nvoglv|nvd3d|nvlddmkm|amdxx|atiu|amdxc') {
        $flag.Gpu = $true
        Note 2 '游戏闪退时出错的是显卡驱动模块，指向显卡/驱动方向。'
    }
}
if ($illegal -gt 0) {
    $flag.Whea = $true
    Note 2 ('有 {0} 次“非法指令”闪退 (0xC000001D)，正常软件几乎不会这样，是 CPU 算错的表现之一。' -f $illegal)
}

# 3e. 硬盘
$DiskNames = @{
    'stornvme 129' = '固态硬盘被重置（整机会卡几秒到几十秒）'
    'storahci 129' = '硬盘被重置（整机会卡）'
    'stornvme 11'  = '固态硬盘控制器错误'
    'disk 153'     = '硬盘读写重试'
    'disk 7'       = '硬盘坏块'
    'disk 51'      = '分页时读写出错'
    'Ntfs 55'      = '文件系统损坏'
    'Microsoft-Windows-Ntfs 55' = '文件系统损坏'
}
$diskBy = @{}
foreach ($pv in @('stornvme', 'storahci', 'disk', 'Ntfs', 'Microsoft-Windows-Ntfs')) {
    foreach ($e in @(Get-Ev @{ LogName = 'System'; ProviderName = $pv; StartTime = $since })) {
        $key = $pv + ' ' + $e.Id
        if ($DiskNames.ContainsKey($key)) { Add-Count $diskBy $key }
    }
}
if ($diskBy.Count -gt 0) {
    Say '  [硬盘错误]'
    foreach ($kv in ($diskBy.GetEnumerator() | Sort-Object Value -Descending)) {
        Say ('      {0}  x{1}  {2}' -f $kv.Key, $kv.Value, $DiskNames[$kv.Key])
    }
    $flag.Disk = $true
    Note 2 '系统日志里有硬盘错误（如果是插拔 U 盘 / 移动硬盘造成的可以忽略）。硬盘卡住也会让整机和游戏卡死，先备份重要数据。'
} else {
    Say '  [硬盘错误] 没有'
}

# 3f. 降频
$thr = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 37; StartTime = $since })
Say ('  [固件限速记录] (Kernel-Processor-Power 37) {0} 次  (笔记本过热或用电池时常见)' -f $thr.Count)

if (-not ($flag.Whea -or $flag.Bsod -or $flag.Gpu -or $flag.Disk -or $flag.GameHang -or $flag.GameCrash)) {
    Note 0 '日志里没有发现硬件错误、显卡重置或游戏卡死记录。'
}

# ---------------- 4. 硬盘健康 ----------------
Section '4. 硬盘健康'
$diskBad = $false
try {
    $pds = @(Get-PhysicalDisk -ErrorAction Stop)
    foreach ($d in $pds) {
        $hs = [string]$d.HealthStatus
        $line = ('  {0}  {1} GB  健康状态: {2}' -f $d.FriendlyName, [Math]::Round($d.Size / 1GB), $hs)
        $rc = $null
        try { $rc = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop } catch {}
        if ($rc) {
            if ($rc.Temperature) { $line += ('  温度 {0}°C' -f $rc.Temperature) }
            if ($rc.Wear -ne $null) { $line += ('  寿命已用 {0}%' -f $rc.Wear) }
            if ($rc.ReadErrorsUncorrected) { $line += ('  无法纠正的读错误 {0}' -f $rc.ReadErrorsUncorrected) }
        }
        Say $line
        if ($hs -and $hs -ne 'Healthy' -and $hs -ne '0') {
            $diskBad = $true; $flag.Disk = $true
            Note 3 ($d.FriendlyName + ' 健康状态不是“正常”(' + $hs + ')，马上备份数据。')
        }
        if ($rc -and $rc.ReadErrorsUncorrected -gt 0) {
            $diskBad = $true; $flag.Disk = $true
            Note 3 ($d.FriendlyName + ' 有无法纠正的读错误，马上备份数据。')
        }
    }
    if (-not $rc) { Say '  (右键“以管理员身份运行”可以多看到温度 / 寿命)' 'DarkGray' }
} catch {
    Say '  读不到硬盘健康信息（右键“以管理员身份运行”再试）' 'DarkGray'
}

# ---------------- 5. 压力测试 ----------------
Section '5. CPU 与内存压力测试'
Say '  CPU: 每个核心单独满频跑 压缩/解压 + 整数/浮点运算，每一轮结果都和标准答案逐位比对。'
Say '  内存: 把空闲内存写满特定数据再读回来比对。'
Say '  任何一位算错、程序崩溃或卡死都会被抓到。'
Say ''
Say '  测试前: 插上电源，在奥创 / G-Helper 里切到“增强 / Turbo”模式，关掉游戏和浏览器。' 'Yellow'
Say '  如果测试中电脑直接卡死或重启，那本身就是证据：重启后打开桌面报告，最后一行就是出事的位置。' 'Yellow'
Say ''
Say '  1 = 快速（每核 15 秒 + 全核 1 分钟 + 内存 2 分钟）'
Say '  2 = 深度（每核 60 秒 + 全核 5 分钟 + 内存 10 分钟，更可靠，送修前建议跑这个）'
Say '  3 = 跳过'
$choice = ([string](Read-Host '  请输入 1 / 2 / 3 然后回车')).Trim()
Add-Content -LiteralPath $LogPath -Value ('  选择: ' + $choice) -Encoding UTF8 -ErrorAction SilentlyContinue

$testRan = $false
$cpuFail = New-Object System.Collections.ArrayList
$memFail = $false
if ($choice -eq '1' -or $choice -eq '2') {
    if ($choice -eq '1') { $perCore = 15; $allCore = 60; $memSec = 120 } else { $perCore = 60; $allCore = 300; $memSec = 600 }
    $ok = $true

    $work = Join-Path $env:TEMP ('g14check_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $WorkerDll = Join-Path $work 'VminWorker.dll'
    try {
        Add-Type -TypeDefinition $WorkerCs -OutputAssembly $WorkerDll -OutputType Library -ErrorAction Stop | Out-Null
    } catch {
        $ok = $false
        Say ('  编译测试程序失败: ' + $_.Exception.Message) 'Red'
    }

    $topo = @()
    try {
        Add-Type -TypeDefinition $TopoCs -ErrorAction Stop | Out-Null
        $raw = [VcCpuTopo]::Query()
        if ($raw) {
            for ($i = 0; $i + 3 -lt $raw.Length; $i += 4) {
                $topo += [pscustomobject]@{ Group = $raw[$i]; LP = $raw[$i + 1]; Core = $raw[$i + 2]; Eff = $raw[$i + 3] }
            }
        }
    } catch {}
    if ($topo.Count -eq 0) {
        for ($i = 0; $i -lt [Math]::Min($lpCount, 64); $i++) {
            $topo += [pscustomobject]@{ Group = 0; LP = $i; Core = $i; Eff = 0 }
        }
    }
    $topo0 = @($topo | Where-Object { $_.Group -eq 0 })
    $maxEff = ($topo0 | Measure-Object -Property Eff -Maximum).Maximum
    $cores = @($topo0 | Sort-Object LP | Group-Object Core | ForEach-Object { $_.Group[0] } |
        Sort-Object -Property @{ Expression = { $_.Eff }; Descending = $true }, @{ Expression = { $_.LP }; Ascending = $true })
    $pIdx = 0; $eIdx = 0
    foreach ($c in $cores) {
        if ($maxEff -gt 0) {
            if ($c.Eff -eq $maxEff) { $label = '大核#' + $pIdx; $pIdx++ } else { $label = '小核#' + $eIdx; $eIdx++ }
        } else {
            $label = '核心#' + $pIdx; $pIdx++
        }
        $c | Add-Member -NotePropertyName Label -NotePropertyValue $label -Force
    }
    $estMin = [Math]::Ceiling(($cores.Count * ($perCore + 2) + $allCore + $memSec + 30) / 60)
    Say ('  共 {0} 个物理核心，预计用时约 {1} 分钟，期间可以离开。' -f $cores.Count, $estMin)

    if ($ok) {
        $s = Invoke-Worker 3 '[VminWorker]::Run(3, -1, 1)' '自检测试程序'
        if ($s.Code -ge 11 -and $s.Code -le 16 -and $s.Code -ne 15) {
            [void]$cpuFail.Add('自检阶段: ' + (Explain $s))
            Say ('  自检就算错了: ' + (Explain $s)) 'Red'
        } elseif ($s.Hung -or $s.Code -ne 0 -or $s.Iters -le 0) {
            $ok = $false
            Say ('  测试程序没能正常运行: ' + (Explain $s)) 'Red'
            Say '  可能被杀毒软件拦截了。可以暂时关掉杀软再试，或改用 OCCT 做测试。' 'Yellow'
        } else {
            Say '  自检通过，开始测试。' 'Green'
        }
    }

    if ($ok) {
        $testRan = $true
        Say ''
        $n = 0
        foreach ($c in $cores) {
            $n++
            $act = ('逐核测试 {0}/{1}: {2} (逻辑处理器 {3})' -f $n, $cores.Count, $c.Label, $c.LP)
            Say ('  [{0:D2}/{1:D2}] {2}  逻辑处理器 {3}  测试中...' -f $n, $cores.Count, $c.Label, $c.LP) 'DarkGray'
            $r = Invoke-Worker $perCore ('[VminWorker]::Run({0}, {1}, 1)' -f $perCore, [int]$c.LP) $act
            $ex = Explain $r
            if ($ex -eq 'OK') {
                Say ('          通过 ({0} 轮比对全部正确)' -f $r.Iters) 'Green'
            } elseif ($ex -eq '没跑起来' -or $r.Code -eq 20) {
                Say ('          跳过: ' + $ex) 'Yellow'
            } else {
                Say ('          失败: ' + $ex) 'Red'
                [void]$cpuFail.Add($c.Label + ' (逻辑处理器 ' + $c.LP + '): ' + $ex)
            }
        }

        Say ''
        $allThreads = [Math]::Min($lpCount, 64)
        Say ('  全核测试 {0} 秒 ({1} 个线程同时跑) 测试中...' -f $allCore, $allThreads) 'DarkGray'
        $r = Invoke-Worker $allCore ('[VminWorker]::Run({0}, -1, {1})' -f $allCore, $allThreads) '全核测试'
        $ex = Explain $r
        if ($ex -eq 'OK') {
            Say ('          通过 ({0} 轮比对全部正确)' -f $r.Iters) 'Green'
        } elseif ($ex -eq '没跑起来') {
            Say ('          跳过: ' + $ex) 'Yellow'
        } else {
            Say ('          失败: ' + $ex) 'Red'
            [void]$cpuFail.Add('全核测试: ' + $ex)
        }

        Say ''
        $freeMB = [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
        $memThreads = [Math]::Max(1, [Math]::Min($lpCount, 16))
        $chunk = [int][Math]::Min(1024, [Math]::Floor(($freeMB * 0.6) / $memThreads))
        if ($chunk -lt 64) {
            Say '  内存测试: 空闲内存太少，跳过（关掉其他程序再试）。' 'Yellow'
        } else {
            Say ('  内存测试 {0} 秒 (测 {1} GB，{2} 个线程) 测试中...' -f $memSec, [Math]::Round($chunk * $memThreads / 1024, 1), $memThreads) 'DarkGray'
            $r = Invoke-Worker $memSec ('[VminWorker]::MemTest({0}, {1}, {2})' -f $memSec, $chunk, $memThreads) '内存测试' 180
            $ex = Explain $r
            if ($ex -eq 'OK') {
                Say ('          通过 ({0} 遍写入 + 读回比对全部正确)' -f $r.Iters) 'Green'
            } elseif ($ex -eq '没跑起来' -or $r.Code -eq 22) {
                Say ('          跳过: ' + $ex) 'Yellow'
            } elseif ($r.Code -eq 21) {
                Say ('          失败: ' + $ex) 'Red'
                $memFail = $true
            } else {
                Say ('          失败: ' + $ex) 'Red'
                [void]$cpuFail.Add('内存测试中: ' + $ex)
            }
        }

        if ($cpuFail.Count -gt 0) { Note 3 ('CPU 测试发现 {0} 处错误: {1}' -f $cpuFail.Count, ($cpuFail -join '；')) }
        if ($memFail) { Note 3 '内存测试读回的数据和写进去的不一样 —— 内存硬件故障。' }
        if ($cpuFail.Count -eq 0 -and -not $memFail) { Note 0 'CPU 逐核 + 全核 + 内存测试全部通过。' }
    }
    try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } catch {}
} else {
    Say '  已跳过压力测试。'
}

# ---------------- 6. 结论 ----------------
Section '6. 结论：问题最可能出在哪'
$hwEvidence = ($cpuFail.Count -gt 0) -or $memFail -or $diskBad -or $gpuDevError -or ($w18.Count -gt 0) -or $bugCodes.ContainsKey('00000124')
$k = 0
if ($cpuFail.Count -gt 0) {
    $k++; Say ('  {0}. CPU 在测试里算错 / 崩溃 —— 硬件故障，属于保修范围。' -f $k) 'Red'
}
if ($memFail) {
    $k++; Say ('  {0}. 内存读写出错 —— 硬件故障（幻14 的内存大多焊在主板上），属于保修范围。' -f $k) 'Red'
}
if ($flag.Whea) {
    $k++; Say ('  {0}. 系统记录到 CPU / 内存硬件错误 —— 硬件方向。' -f $k) 'DarkYellow'
}
if ($flag.Gpu) {
    $k++; Say ('  {0}. 显卡卡死被系统重置 —— 显卡 / 驱动方向（游戏卡住不动最常见的原因）。' -f $k) 'DarkYellow'
    Say '       先排除软件: 用 DDU 干净卸载显卡驱动 -> 装最新版 -> MyASUS 更新 BIOS ->'
    if ($gpuMode -eq 'hybrid') {
        Say '       你现在是“混合输出”模式，在奥创 / G-Helper 里切到“独显直连 (Ultimate)”再玩一次。'
        Say '       混合模式来回切换显卡，是这类笔记本游戏卡死的常见原因。'
    }
    Say '       这些都做了还照样卡，就是显卡 / 主板硬件问题，可以送修。'
}
if ($flag.Disk) {
    $k++; Say ('  {0}. 硬盘有错误记录 —— 硬盘卡住会让整机和游戏一起卡死。先备份数据！' -f $k) 'DarkYellow'
}
if ($k -eq 0 -and ($flag.GameHang -or $flag.GameCrash)) {
    $k++; Say ('  {0}. 只有游戏自己“无响应 / 闪退”的记录，系统和硬件都没报错 —— 更像游戏本身或软件冲突。' -f $k) 'Yellow'
    Say '       这种情况保修通常不受理。可以先: 验证游戏文件完整性、更新显卡驱动、关掉各种悬浮窗 / 录屏 / 超频软件。'
}
if ($k -eq 0) {
    Say '  这段时间系统没留下任何卡死证据。' 'Green'
    Say '  下次游戏卡住时: 先等 1~2 分钟看能不能恢复，拍下视频；恢复不了就长按电源键关机，'
    Say '  开机后马上再跑一次这个脚本，日志里就会留下记录。'
}
$important = @($Findings | Where-Object { $_.Level -ge 2 } | Sort-Object Level -Descending)
if ($important.Count -gt 0) {
    Say ''
    Say '  证据清单:'
    foreach ($f in $important) { Say ('   - ' + $f.Text) }
}

# ---------------- 7. 保修 ----------------
Section '7. 怎么走保修'
Say '  * 幻14 的 CPU 是焊在主板上的。AMD 只给盒装 CPU 保修，笔记本要找华硕。'
Say ('  * 序列号: ' + $serial) 'Yellow'
Say '    查保修到期日: 华硕官网“查询保修状态”页面输入序列号，或者打开 MyASUS（华硕管家）。'
Say '      中国大陆: https://www.asus.com.cn/support/  -> 查询保修状态'
Say '      美国:     https://www.asus.com/us/support/Warranty-Status-Inquiry'
Say '    保修一般在购买的国家 / 地区受理；没有发票的话，会按首次联网激活的日期开始算。'
Say '  * 保修只管硬件故障。如果最后是驱动 / 游戏的问题，售后多半会让你重装系统，不会换件。'
Say '  * 送修前准备:'
Say '      1. 这份报告（桌面上的 txt）'
Say '      2. 卡死时用手机拍的视频（能复现最有说服力）'
Say '      3. MyASUS 里的“系统诊断”结果截图'
Say '      4. 备份好数据，送修可能会重装系统'
if (-not $hwEvidence) {
    Say '  * 目前还没有抓到硬件故障的直接证据。建议先按上面的方向排除软件，再跑一次深度测试 (选 2)。' 'Yellow'
} else {
    Say '  * 已经有硬件故障证据，可以直接联系华硕售后。' 'Red'
}
Say '  * 显卡压力测试这个脚本做不了，可以用 OCCT 的“3D 自适应”或 3DMark 压力测试补上。'

Say ''
Say ('报告已保存: ' + $LogPath) 'Cyan'
