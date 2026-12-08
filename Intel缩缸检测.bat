<# :
@echo off
title Intel 13th/14th Gen Vmin Shift Check
powershell -NoProfile -ExecutionPolicy Bypass -Command "$__self='%~f0'; iex ([IO.File]::ReadAllText($__self, [Text.Encoding]::UTF8))"
echo.
pause
exit /b
#>
# ====================================================================
#  Intel 13/14 代酷睿 “缩缸”(Vmin Shift Instability) 检测
#  用法: 双击运行即可。全程只读，不修改任何系统 / BIOS 设置。
#  检测内容:
#    1. 型号是否在 Intel 官方受影响清单 (24 款)
#    2. 当前微码是否已到 0x12F (Intel 最新修复)
#    3. 系统日志: WHEA 硬件错误 / 蓝屏代码 / 非法指令崩溃
#    4. 逐核 + 全核稳定性测试 (结果逐位比对，抓“算错数”)
#  报告自动保存到桌面。
# ====================================================================

$ErrorActionPreference = 'Continue'
try { $Host.UI.RawUI.WindowTitle = 'Intel 13/14代 缩缸检测' } catch {}

$Desktop = [Environment]::GetFolderPath('Desktop')
if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop)) { $Desktop = $env:USERPROFILE }
$LogPath = Join-Path $Desktop ('Intel缩缸检测报告_' + (Get-Date -Format 'yyyyMMdd_HHmm') + '.txt')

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

    // lp >= 0: pin to that logical processor; lp < 0: no pinning
    public static int Run(int seconds, int lp, int threads)
    {
        if (lp >= 0)
        {
            if (lp > 63) return 20;
            try { Process.GetCurrentProcess().ProcessorAffinity = new IntPtr(1L << lp); }
            catch { return 20; }
        }
        // opt out of EcoQoS / power throttling so the core really runs at full boost
        try
        {
            PowerThrottlingState st = new PowerThrottlingState();
            st.Version = 1; st.ControlMask = 1; st.StateMask = 0;
            SetProcessInformation(GetCurrentProcess(), 4, ref st, (uint)Marshal.SizeOf(typeof(PowerThrottlingState)));
        }
        catch { }
        try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.AboveNormal; } catch { }
        if (threads < 1) threads = 1;
        DateTime end = DateTime.UtcNow.AddSeconds(seconds);
        Thread[] ts = new Thread[threads];
        for (int t = 0; t < threads; t++)
        {
            uint seed = 2463534242u + (uint)t * 7919u;
            ts[t] = new Thread(delegate ()
            {
                int r = Worker(end, seed);
                if (r != 0) Interlocked.CompareExchange(ref s_result, r, 0);
            });
            ts[t].IsBackground = true;
            ts[t].Start();
        }
        for (int t = 0; t < threads; t++) ts[t].Join();
        return Thread.VolatileRead(ref s_result);
    }

    static int Worker(DateTime end, uint seed)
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

# ---------------- 读取 P 核 / E 核拓扑 ----------------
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

function Invoke-Worker([int]$Sec, [int]$Lp, [int]$Threads, [string]$Activity) {
    $dq = $WorkerDll.Replace("'", "''")
    $cmd = "Add-Type -Path '$dq'; `$r = [VminWorker]::Run($Sec, $Lp, $Threads); [Console]::Out.WriteLine([VminWorker]::Iterations); exit `$r"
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
        if ($sw.Elapsed.TotalSeconds -gt ($Sec + 90)) {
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

# ====================================================================
Say '=================================================================' 'White'
Say ' Intel 13/14 代酷睿 缩缸 (Vmin Shift) 检测' 'White'
Say (' 时间: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + '    报告: ' + $LogPath)
Say '=================================================================' 'White'

# ---------------- 1. 型号 ----------------
Section '1. 处理器型号'
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$cpuName = ([string]$cpu.Name -replace '\s+', ' ').Trim()
$isIntel = ($cpu.Manufacturer -eq 'GenuineIntel')
$fam = 0; $model = 0; $stepping = 0
if ([string]$cpu.Caption -match 'Family\s+(\d+)\s+Model\s+(\d+)\s+Stepping\s+(\d+)') {
    $fam = [int]$Matches[1]; $model = [int]$Matches[2]; $stepping = [int]$Matches[3]
}
$lpCount = [int]$cpu.NumberOfLogicalProcessors
try { $osName = (Get-CimInstance Win32_OperatingSystem).Caption } catch { $osName = '' }
Say ('  型号: ' + $cpuName)
Say ('  {0} 核 / {1} 线程    CPUID: Family {2} Model {3} (0x{3:X2}) Stepping {4}' -f $cpu.NumberOfCores, $lpCount, $fam, $model, $stepping)
Say ('  系统: ' + $osName)

$AffectedList = @(
    'i9-13900KS','i9-13900K','i9-13900KF','i9-13900F','i9-13900',
    'i7-13700K','i7-13700KF','i7-13790F','i7-13700F','i7-13700',
    'i5-13600K','i5-13600KF',
    'i9-14900KS','i9-14900K','i9-14900KF','i9-14900F','i9-14900',
    'i7-14700K','i7-14700KF','i7-14790F','i7-14700F','i7-14700',
    'i5-14600K','i5-14600KF'
)
$sku = ''; $suffix = ''
if ($cpuName -match 'i([3579])-(1[34])(\d{3})([A-Z]{0,2})\b') {
    $sku = 'i' + $Matches[1] + '-' + $Matches[2] + $Matches[3] + $Matches[4]
    $suffix = $Matches[4].ToUpper()
}
$isAffectedSku = $false
$isHX = ($suffix -eq 'HX')
if (-not $isIntel) {
    Note 0 ('不是 Intel 处理器（' + $cpu.Manufacturer + '），缩缸问题与这台电脑无关。')
} elseif ($sku -and ($AffectedList -contains $sku)) {
    $isAffectedSku = $true
    Note 2 ($sku + ' 在 Intel 官方受影响清单里（24 款之一），享受延保 +2 年（最长到购买后 5 年）。')
} elseif ($isHX) {
    Note 1 ($sku + ' 是游戏本 HX 处理器：Intel 官方说不受影响，但它和桌面版是同一颗芯片，建议同样更新 BIOS 并做下面的测试。')
} elseif ($sku -and $suffix -match '^(H|P|U)$') {
    Note 0 ($sku + ' 是笔记本处理器，Intel 确认不受影响。')
} elseif ($sku) {
    Note 0 ($sku + ' 不在 Intel 官方受影响清单（i3、非 K 的 i5、T 低功耗版都不受影响）。')
} elseif ($cpuName -match '(13th|14th) Gen') {
    Note 0 '13/14 代笔记本低压处理器，Intel 确认不受影响。'
} else {
    Note 0 '不是 13/14 代桌面酷睿（例如 12 代、Core Ultra 等），不受这个问题影响。'
}

$isRaptorDie = ($isIntel -and $fam -eq 6 -and $model -eq 183)
if ($isIntel -and $fam -eq 6) {
    if ($model -eq 183) { Say '  晶圆: Raptor Lake B0（会缩缸的就是这颗大芯片）' 'Yellow' }
    elseif ($model -eq 191) { Say '  晶圆: Alder Lake 衍生 (C0/H0)，不受影响' }
    elseif ($model -eq 186) { Say '  晶圆: Raptor Lake-P 笔记本芯片，不受影响' }
}

# ---------------- 2. 微码 / BIOS ----------------
Section '2. 微码与 BIOS'
$board = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$biosDate = ''
try { if ($bios.ReleaseDate) { $biosDate = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } } catch {}
Say ('  主板: ' + $board.Manufacturer + ' ' + $board.Product)
Say ('  BIOS: ' + $bios.SMBIOSBIOSVersion + '    发布日期: ' + $biosDate)

$uc = Get-Ucode 'Update Revision'
$ucPrev = Get-Ucode 'Previous Update Revision'
if ($uc -ne $null) {
    $line = ('  当前微码: 0x{0:X}' -f $uc)
    if ($ucPrev -ne $null -and $ucPrev -ne 0 -and $ucPrev -ne $uc) {
        $line += ('    (注册表里的上一个版本: 0x{0:X}，说明当前微码可能是 Windows 更新加载的)' -f $ucPrev)
    }
    Say $line
} else {
    Say '  当前微码: 读取失败（可用 HWiNFO / CPU-Z 手动查看）' 'Yellow'
}

if ($isRaptorDie) {
    if ($uc -eq $null) {
        Note 1 '读不到微码版本，请用 HWiNFO 手动确认是否 >= 0x12F。'
    } elseif ($uc -lt 0x12F) {
        $lvl = 1; if ($isAffectedSku) { $lvl = 3 }
        Note $lvl ('微码 0x{0:X} 低于 0x12F：Intel 的防缩缸补丁没打全，尽快去主板/笔记本官网更新 BIOS。' -f $uc)
    } else {
        Note 0 ('微码 0x{0:X}，已包含 Intel 最新的 0x12F 修复。' -f $uc)
        if ($ucPrev -ne $null -and $ucPrev -ne 0 -and $ucPrev -lt 0x12F -and $isAffectedSku) {
            Note 1 'BIOS 本身可能还是旧版：BIOS 更新里还带有“Intel 默认电压/功耗设置”的修正，建议也把 BIOS 更新了。'
        }
    }
}

# ---------------- 3. 日志 ----------------
Section '3. 系统日志（最近 90 天）'
$since = (Get-Date).AddDays(-90)
$logIssue = $false

$whea = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since })
$w18 = @($whea | Where-Object { $_.Id -eq 18 })
$w19 = @($whea | Where-Object { $_.Id -eq 19 })
$w47 = @($whea | Where-Object { $_.Id -eq 47 })
$w17 = @($whea | Where-Object { $_.Id -eq 17 })
Say ('  WHEA 硬件错误: 致命(18) {0} 次 / 已纠正(19) {1} 次 / 内存已纠正(47) {2} 次 / PCIe(17, 一般无害) {3} 次' -f $w18.Count, $w19.Count, $w47.Count, $w17.Count)

$apic = @{}
foreach ($e in @($w18 + $w19)) {
    $msg = ''
    try { $msg = [string]$e.Message } catch {}
    if ($msg -match 'APIC\s*ID\s*[:：]\s*(\d+)') {
        $k = $Matches[1]
        if ($apic.ContainsKey($k)) { $apic[$k]++ } else { $apic[$k] = 1 }
    }
}
if ($apic.Count -gt 0) {
    $apicSorted = @($apic.GetEnumerator() | Sort-Object Value -Descending)
    Say ('  出错位置 (处理器 APIC ID): ' + (($apicSorted | ForEach-Object { 'ID ' + $_.Key + ' x' + $_.Value }) -join ', '))
    $totalApic = ($apicSorted | Measure-Object -Property Value -Sum).Sum
    if ($apicSorted[0].Value -ge 3 -and ($apicSorted[0].Value / $totalApic) -ge 0.6) {
        Note 2 ('硬件错误集中在同一个核心 (APIC ID ' + $apicSorted[0].Key + ')，很像单个核心已经缩缸。')
    }
}
if ($w18.Count -gt 0) {
    $logIssue = $true
    Note 3 ('有 {0} 次致命硬件错误 (WHEA 18)，最近一次 {1}。缩缸的典型记录（内存超频也可能导致）。' -f $w18.Count, $w18[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'))
}
if ($w19.Count -gt 0) {
    $logIssue = $true
    $lv = 1; if ($w19.Count -ge 5) { $lv = 2 }
    Note $lv ('有 {0} 次已纠正的硬件错误 (WHEA 19)。偶尔一两次不要紧，频繁出现说明 CPU 在稳定边缘。' -f $w19.Count)
}

$BugNames = @{
    '00000124' = 'WHEA_UNCORRECTABLE_ERROR (硬件错误)'
    '00000101' = 'CLOCK_WATCHDOG_TIMEOUT (CPU 核心无响应)'
    '0000003b' = 'SYSTEM_SERVICE_EXCEPTION'
    '0000001e' = 'KMODE_EXCEPTION_NOT_HANDLED'
    '00000050' = 'PAGE_FAULT_IN_NONPAGED_AREA'
    '0000000a' = 'IRQL_NOT_LESS_OR_EQUAL'
    '00000139' = 'KERNEL_SECURITY_CHECK_FAILURE'
    '0000001a' = 'MEMORY_MANAGEMENT'
    '0000007e' = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'
    '000000ef' = 'CRITICAL_PROCESS_DIED'
    '00000133' = 'DPC_WATCHDOG_VIOLATION'
    '00000116' = 'VIDEO_TDR_FAILURE (显卡)'
}
$bsod = @(Get-Ev @{ LogName = 'System'; Id = 1001; StartTime = $since } | Where-Object { $_.ProviderName -like '*WER-SystemErrorReporting*' -or $_.ProviderName -eq 'BugCheck' })
$bugCodes = @{}
foreach ($e in $bsod) {
    $m = ''
    try { $m = [string]$e.Message } catch {}
    if ($m -match '0x([0-9a-fA-F]{8})\b') {
        $k = $Matches[1].ToLower()
        if ($bugCodes.ContainsKey($k)) { $bugCodes[$k]++ } else { $bugCodes[$k] = 1 }
    }
}
Say ('  蓝屏: {0} 次' -f $bsod.Count)
foreach ($kv in ($bugCodes.GetEnumerator() | Sort-Object Value -Descending)) {
    $nm = $BugNames[$kv.Key]; if (-not $nm) { $nm = '' }
    Say ('      0x{0}  x{1}  {2}' -f $kv.Key.ToUpper(), $kv.Value, $nm)
}
if ($bugCodes.ContainsKey('00000124') -or $bugCodes.ContainsKey('00000101')) {
    $logIssue = $true
    Note 3 '出现过 0x124 / 0x101 蓝屏，这两种是 CPU 硬件层面的错误。'
} elseif ($bsod.Count -gt 0) {
    $logIssue = $true
    Note 2 ('90 天内蓝屏 {0} 次。缩缸、内存超频、驱动都可能导致，结合下面的压力测试判断。' -f $bsod.Count)
}

$kp = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since })
Say ('  意外断电 / 死机重启 (Kernel-Power 41): {0} 次' -f $kp.Count)
if ($kp.Count -ge 3) {
    $logIssue = $true
    Note 1 ('非正常重启 {0} 次（如果不是你自己强制关机或停电，就值得注意）。' -f $kp.Count)
}

$app = @(Get-Ev @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since })
$illegal = 0
$byApp = @{}
foreach ($e in $app) {
    $name = ''; $code = ''
    try { $name = [string]$e.Properties[0].Value; $code = ([string]$e.Properties[6].Value).ToLower() } catch {}
    if ($code -match 'c000001d|c0000096') { $illegal++ }
    if ($name) { if ($byApp.ContainsKey($name)) { $byApp[$name]++ } else { $byApp[$name] = 1 } }
}
Say ('  程序崩溃: {0} 次，其中“非法指令”类崩溃 {1} 次' -f $app.Count, $illegal)
$topApps = @($byApp.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5)
if ($topApps.Count -gt 0) {
    Say ('  崩溃最多的程序: ' + (($topApps | ForEach-Object { $_.Key + ' x' + $_.Value }) -join ', '))
}
if ($illegal -gt 0) {
    $logIssue = $true
    Note 2 ('有 {0} 次“非法指令”崩溃 (0xC000001D)，正常软件几乎不会这样，是 CPU 算错的常见表现。' -f $illegal)
}
if ($app.Count -ge 20) {
    $logIssue = $true
    Note 1 '程序崩溃很频繁。如果主要发生在游戏加载、着色器编译、解压大文件时，缩缸的可能性更大。'
}
if (-not $logIssue) { Note 0 '日志里没有发现 CPU 硬件错误或异常蓝屏。' }

# ---------------- 4. 压力测试 ----------------
Section '4. 逐核稳定性测试'
Say '  原理: 缩缸 = 某个核心在高频下电压不够，开始“算错数”。'
Say '  这里让每个核心单独满频跑 压缩/解压 + 整数/浮点运算，每一轮结果都和标准答案逐位比对；'
Say '  任何一位算错、程序崩溃或卡死都会被抓到。'
Say ''
Say '  测试前: 关掉游戏 / 浏览器等大软件；笔记本请插电并切到性能模式。' 'Yellow'
Say '  如果测试中电脑直接蓝屏或重启，那本身就是答案：重启后打开桌面的报告，最后一行就是出事的核心。' 'Yellow'
Say ''
Say '  1 = 快速（每个核心 15 秒 + 全核 1 分钟）'
Say '  2 = 深度（每个核心 90 秒 + 全核 5 分钟，更可靠）'
Say '  3 = 跳过'
$choice = ([string](Read-Host '  请输入 1 / 2 / 3 然后回车')).Trim()
Add-Content -LiteralPath $LogPath -Value ('  选择: ' + $choice) -Encoding UTF8 -ErrorAction SilentlyContinue

$testRan = $false
$failList = New-Object System.Collections.ArrayList
if ($choice -eq '1' -or $choice -eq '2') {
    if ($choice -eq '1') { $perCore = 15; $allCore = 60 } else { $perCore = 90; $allCore = 300 }
    $ok = $true

    $work = Join-Path $env:TEMP ('vmincheck_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $WorkerDll = Join-Path $work 'VminWorker.dll'
    try {
        Add-Type -TypeDefinition $WorkerCs -OutputAssembly $WorkerDll -OutputType Library -ErrorAction Stop | Out-Null
    } catch {
        $ok = $false
        Say ('  编译测试程序失败: ' + $_.Exception.Message) 'Red'
    }

    # 核心列表: 每个物理核只测一个线程，P 核优先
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
            if ($c.Eff -eq $maxEff) { $label = 'P核#' + $pIdx; $pIdx++ } else { $label = 'E核#' + $eIdx; $eIdx++ }
        } else {
            $label = '核心#' + $pIdx; $pIdx++
        }
        $c | Add-Member -NotePropertyName Label -NotePropertyValue $label -Force
    }
    if ($maxEff -gt 0) { Say ('  检测到 {0} 个 P 核 + {1} 个 E 核' -f $pIdx, $eIdx) }
    $estMin = [Math]::Ceiling(($cores.Count * ($perCore + 2) + $allCore + 15) / 60)
    Say ('  预计用时约 {0} 分钟，期间可以离开。' -f $estMin)

    if ($ok) {
        $s = Invoke-Worker 3 (-1) 1 '自检测试程序'
        if ($s.Code -ge 11 -and $s.Code -le 16 -and $s.Code -ne 15) {
            [void]$failList.Add('自检阶段: ' + (Explain $s))
            Say ('  自检就算错了: ' + (Explain $s)) 'Red'
        } elseif ($s.Hung -or $s.Code -ne 0 -or $s.Iters -le 0) {
            $ok = $false
            Say ('  测试程序没能正常运行: ' + (Explain $s)) 'Red'
            Say '  可能被杀毒软件拦截了。可以暂时关掉杀软再试，或改用 OCCT / CoreCycler 做测试。' 'Yellow'
        } else {
            Say ('  自检通过，开始测试。') 'Green'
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
            $r = Invoke-Worker $perCore ([int]$c.LP) 1 $act
            $ex = Explain $r
            if ($ex -eq 'OK') {
                Say ('          通过 ({0} 轮比对全部正确)' -f $r.Iters) 'Green'
            } elseif ($ex -eq '没跑起来' -or $r.Code -eq 20) {
                Say ('          跳过: ' + $ex) 'Yellow'
            } else {
                Say ('          失败: ' + $ex) 'Red'
                [void]$failList.Add($c.Label + ' (逻辑处理器 ' + $c.LP + '): ' + $ex)
            }
        }

        Say ''
        $allThreads = [Math]::Min($lpCount, 64)
        Say ('  全核测试 {0} 秒 ({1} 个线程同时跑) 测试中...' -f $allCore, $allThreads) 'DarkGray'
        $r = Invoke-Worker $allCore (-1) $allThreads '全核测试'
        $ex = Explain $r
        if ($ex -eq 'OK') {
            Say ('          通过 ({0} 轮比对全部正确)' -f $r.Iters) 'Green'
        } elseif ($ex -eq '没跑起来') {
            Say ('          跳过: ' + $ex) 'Yellow'
        } else {
            Say ('          失败: ' + $ex) 'Red'
            [void]$failList.Add('全核测试: ' + $ex)
        }

        if ($failList.Count -gt 0) {
            Note 3 ('压力测试发现 {0} 处错误: {1}' -f $failList.Count, ($failList -join '；'))
        } else {
            Note 0 ('逐核 + 全核测试全部通过 (每核 {0} 秒)。' -f $perCore)
        }
    }
    try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } catch {}
} else {
    Say '  已跳过压力测试。'
}

# ---------------- 5. 结论 ----------------
Section '5. 结论'
$maxLevel = 0
foreach ($f in $Findings) { if ($f.Level -gt $maxLevel) { $maxLevel = $f.Level } }

if ($failList.Count -gt 0) {
    Say '  CPU 在测试中“算错数”了 —— 高度疑似已经缩缸。' 'Red'
} elseif ($maxLevel -ge 3) {
    Say '  有严重风险 / 疑似缩缸迹象，请按下面的步骤处理。' 'Red'
} elseif ($maxLevel -eq 2) {
    Say '  有可疑迹象，建议更新 BIOS 后做一次深度测试 (选 2)。' 'DarkYellow'
} elseif ($testRan) {
    Say '  没有发现缩缸迹象。' 'Green'
} else {
    Say '  日志里没有发现缩缸迹象（没做压力测试，有空建议跑一次深度测试）。' 'Green'
}
$important = @($Findings | Where-Object { $_.Level -ge 1 } | Sort-Object Level -Descending)
foreach ($f in $important) { Say ('   - ' + $f.Text) }

if ($isIntel -and ($isAffectedSku -or $isRaptorDie -or $isHX)) {
    Section '怎么自救'
    Say '  预防（还没坏）:'
    Say '   1. 更新主板 BIOS 到带 0x12F 微码的版本（2025 年 5 月之后发布的 BIOS；笔记本去品牌官网更新）。'
    Say '   2. BIOS 里使用 “Intel Default Settings / Intel 默认设置”，不要开 多核增强(MCE) / 无限功耗 / 自动超频。'
    Say '   3. 散热压好、可以适度降压，电压和温度越低老化越慢。'
    Say '  已经缩缸（测试失败 / 频繁 WHEA / 0x124 蓝屏）:'
    Say '   4. 微码只能阻止继续恶化，已经老化的修不回来。'
    Say '   5. 延保期内（购买后最长 5 年）直接售后换新：盒装找 Intel 客服；散片 / 整机找卖家或品牌售后，附上这份报告。'
    Say '   6. 等售后期间的临时办法: 在 BIOS 或 Intel XTU 把 P 核最高倍频降 2~3 档（例如 60x 降到 57x）。'
    Say '      注意已经缩缸的 U 不要再降压，只会更不稳。'
    Say '   7. 内存超频 (XMP) 也会导致类似蓝屏：可以先关 XMP 再测一次排除内存。'
    Say '  交叉验证工具: OCCT（CPU 单核 / 可变负载）、CoreCycler（逐核循环 y-cruncher）。'
}

Say ''
Say ('报告已保存: ' + $LogPath) 'Cyan'
