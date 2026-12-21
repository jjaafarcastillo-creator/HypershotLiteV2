using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace HypershotLite
{
    public sealed class ClientScanner
    {
        private const uint MemCommit = 0x1000;

        private const uint PageReadOnly = 0x02;
        private const uint PageReadWrite = 0x04;
        private const uint PageWriteCopy = 0x08;
        private const uint PageExecuteRead = 0x20;
        private const uint PageExecuteReadWrite = 0x40;
        private const uint PageExecuteWriteCopy = 0x80;
        private const uint PageGuard = 0x100;

        private const uint MemPrivate = 0x20000;
        private const uint MemMapped = 0x40000;
        private const uint MemImage = 0x1000000;

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryBasicInformation64
        {
            public ulong BaseAddress;
            public ulong AllocationBase;
            public uint AllocationProtect;
            public uint Alignment1;
            public ulong RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
            public uint Alignment2;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern UIntPtr VirtualQueryEx(
            IntPtr process,
            UIntPtr address,
            out MemoryBasicInformation64 information,
            UIntPtr length);

        public static string ScanForDiagnostics(
            RobloxMemory memory)
        {
            var output = new StringBuilder();
            var findings = new List<string>();
            var regionLog = new List<string>();

            output.AppendLine(
                "HypershotLite V2 client diagnostic v3");

            output.AppendLine(
                "Roblox file version: " + memory.Version);

            output.AppendLine(
                "Main image base: 0x" +
                memory.ImageBase.ToString("X"));

            output.AppendLine(
                "MEMORY_BASIC_INFORMATION size: " +
                Marshal.SizeOf<MemoryBasicInformation64>());

            output.AppendLine();

            IntPtr process = NativeMethods.OpenProcess(
                NativeMethods.ProcessVmRead |
                NativeMethods.ProcessQueryInformation,
                false,
                memory.Process.Id);

            if (process == IntPtr.Zero)
            {
                output.AppendLine("OpenProcess failed.");
                return output.ToString();
            }

            try
            {
                ulong address = 0;
                int queried = 0;
                int readable = 0;
                long totalBytes = 0;

                while (address < 0x00007FFFFFFFF000 &&
                       queried < 30000)
                {
                    UIntPtr returned = VirtualQueryEx(
                        process,
                        (UIntPtr)address,
                        out MemoryBasicInformation64 info,
                        (UIntPtr)Marshal.SizeOf<
                            MemoryBasicInformation64>());

                    if (returned == UIntPtr.Zero)
                    {
                        output.AppendLine(
                            "VirtualQueryEx ended at 0x" +
                            address.ToString("X") +
                            " with error " +
                            Marshal.GetLastWin32Error());

                        break;
                    }

                    queried++;

                    if (queried <= 30 ||
                        info.RegionSize > 0x4000000)
                    {
                        regionLog.Add(
                            "#" + queried +
                            " base=0x" +
                            info.BaseAddress.ToString("X") +
                            " size=0x" +
                            info.RegionSize.ToString("X") +
                            " state=0x" +
                            info.State.ToString("X") +
                            " protect=0x" +
                            info.Protect.ToString("X") +
                            " type=0x" +
                            info.Type.ToString("X"));
                    }

                    ulong baseAddress = info.BaseAddress;
                    ulong size = info.RegionSize;

                    if (baseAddress < address)
                    {
                        output.AppendLine(
                            "Backward/invalid base skipped.");

                        baseAddress = address;
                    }

                    if (size == 0)
                    {
                        address += 0x1000;
                        continue;
                    }

                    ulong next;

                    try
                    {
                        next = checked(baseAddress + size);
                    }
                    catch (OverflowException)
                    {
                        break;
                    }

                    if (next <= address)
                    {
                        if (baseAddress + 0x1000 <= address)
                            break;

                        address = baseAddress + 0x1000;
                        continue;
                    }

                    bool committed =
                        info.State == MemCommit;

                    bool readablePage =
                        info.Protect == PageReadOnly ||
                        info.Protect == PageReadWrite ||
                        info.Protect == PageWriteCopy ||
                        info.Protect == PageExecuteRead ||
                        info.Protect == PageExecuteReadWrite ||
                        info.Protect == PageExecuteWriteCopy;

                    bool guarded =
                        (info.Protect & PageGuard) != 0;

                    bool usefulType =
                        info.Type == MemPrivate ||
                        info.Type == MemMapped ||
                        info.Type == MemImage;

                    if (committed &&
                        readablePage &&
                        !guarded &&
                        usefulType)
                    {
                        readable++;

                        const ulong chunkSize = 1024 * 1024;

                        for (ulong readBase = baseAddress;
                            readBase < next;
                            readBase += chunkSize)
                        {
                            ulong remaining = next - readBase;

                            int length = (int)Math.Min(
                                chunkSize,
                                remaining);

                            if (!memory.ReadBytes(
                                readBase,
                                length,
                                out byte[] bytes))
                                continue;

                            totalBytes += bytes.Length;

                            FindAscii(
                                bytes,
                                readBase,
                                "DataModel",
                                findings);

                            FindAscii(
                                bytes,
                                readBase,
                                "Players",
                                findings);

                            FindAscii(
                                bytes,
                                readBase,
                                "Workspace",
                                findings);

                            FindAscii(
                                bytes,
                                readBase,
                                "HumanoidRootPart",
                                findings);

                            if (findings.Count >= 500)
                                break;
                        }
                    }

                    address = next;

                    if (findings.Count >= 500)
                        break;
                }

                output.AppendLine("Regions queried: " + queried);
                output.AppendLine("Readable regions sampled: " + readable);
                output.AppendLine("Bytes successfully read: " + totalBytes);
                output.AppendLine("Text records collected: " + findings.Count);
                output.AppendLine();

                output.AppendLine("=== Early/large region diagnostics ===");

                foreach (string line in regionLog)
                    output.AppendLine(line);

                output.AppendLine();
                output.AppendLine("=== String findings ===");

                foreach (string finding in findings)
                    output.AppendLine(finding);
            }
            catch (Exception error)
            {
                output.AppendLine(
                    "Scanner exception: " + error);
            }
            finally
            {
                NativeMethods.CloseHandle(process);
            }

            return output.ToString();
        }

        private static void FindAscii(
            byte[] bytes,
            ulong baseAddress,
            string text,
            List<string> findings)
        {
            byte[] needle = Encoding.ASCII.GetBytes(text);

            for (int start = 0;
                start + needle.Length <= bytes.Length;
                start++)
            {
                bool match = true;

                for (int i = 0; i < needle.Length; i++)
                {
                    if (bytes[start + i] != needle[i])
                    {
                        match = false;
                        break;
                    }
                }

                if (!match)
                    continue;

                findings.Add(
                    text +
                    " at 0x" +
                    (baseAddress + (ulong)start).ToString("X"));

                if (findings.Count >= 500)
                    return;
            }
        }
    }
}
