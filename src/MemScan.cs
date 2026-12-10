// 只读扫描本机 Electron 应用（如 WorkBuddy）的进程内存，提取**你自己账号**的令牌。
//
// 原则：只调 OpenProcess(VmRead) + ReadProcessMemory，不写内存、不注入、不改进程、
// 不联网。扫描结果只交回给调用脚本，由脚本决定打印还是落盘。
//
// 兼容点：Electron/Chromium 的字符串可能是 UTF-8 也可能 UTF-16LE，
// 所以每块内存按两种方式各扫一遍（UTF-16LE 用去掉 0x00 的近似还原）。
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

public class MemScan
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr read);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, IntPtr len);

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint PROCESS_VM_READ = 0x0010;
    const uint MEM_COMMIT = 0x1000;
    const uint PAGE_READABLE = 0x02 | 0x04 | 0x20 | 0x40 | 0x80; // READONLY|READWRITE|EXECUTE_READ|EXECUTE_READWRITE|WRITECOPY

    static readonly Regex Jwt = new Regex(
        @"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
        RegexOptions.Compiled);

    static readonly Regex Field = new Regex(
        @"(?:accessToken|access_token|refreshToken|refresh_token)""?\s*[:=]\s*""([^""]{16,})",
        RegexOptions.Compiled);

    /// <summary>扫一个进程，返回 "JWT\t&lt;token&gt;" 或 "字段名\t&lt;value&gt;" 形式的候选。</summary>
    /// <param name="pid">目标进程 id。</param>
    /// <param name="maxBytes">最多读多少字节（防止一次扫太久）。</param>
    /// <param name="scanned">实际读到的字节数。</param>
    public static List<string> Scan(int pid, long maxBytes, out long scanned)
    {
        scanned = 0;
        var found = new List<string>();
        var seen = new HashSet<string>();
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return found;
        try
        {
            IntPtr addr = IntPtr.Zero;
            var mbi = new MEMORY_BASIC_INFORMATION();
            int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
            while (scanned < maxBytes)
            {
                if (VirtualQueryEx(h, addr, out mbi, (IntPtr)mbiSize) == IntPtr.Zero) break;
                long regionSize = mbi.RegionSize.ToInt64();
                if (regionSize <= 0) break;
                if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_READABLE) != 0 && mbi.Protect < 0x100)
                {
                    long left = regionSize;
                    IntPtr cur = mbi.BaseAddress;
                    while (left > 0 && scanned < maxBytes)
                    {
                        int chunk = (int)Math.Min(4 * 1024 * 1024, left);
                        var buf = new byte[chunk];
                        IntPtr read;
                        if (ReadProcessMemory(h, cur, buf, chunk, out read) && read.ToInt64() > 0)
                        {
                            scanned += read.ToInt64();
                            int got = (int)read.ToInt64();
                            string utf8 = Encoding.UTF8.GetString(buf, 0, got);
                            Collect(utf8, found, seen);
                            // UTF-16LE 近似：去掉所有 0x00 后再按 ASCII 扫一遍
                            if (Array.IndexOf(buf, (byte)0) >= 0)
                            {
                                Collect(utf8.Replace("\0", string.Empty), found, seen);
                            }
                        }
                        cur = IntPtr.Add(cur, chunk);
                        left -= chunk;
                    }
                }
                long next = mbi.BaseAddress.ToInt64() + regionSize;
                if (next <= addr.ToInt64()) break;
                addr = new IntPtr(next);
            }
        }
        finally { CloseHandle(h); }
        return found;
    }

    static void Collect(string text, List<string> found, HashSet<string> seen)
    {
        foreach (Match m in Jwt.Matches(text))
        {
            if (m.Value.Length < 4096 && seen.Add(m.Value)) found.Add("JWT\t" + m.Value);
        }
        foreach (Match m in Field.Matches(text))
        {
            string v = m.Groups[1].Value;
            if (v.Length < 4096 && seen.Add(v))
            {
                string name = m.Groups[0].Value.Split('"')[0].TrimEnd(':', ' ');
                found.Add(name + "\t" + v);
            }
        }
    }
}
