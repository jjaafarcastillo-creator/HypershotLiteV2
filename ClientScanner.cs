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

        [DllImport(
            "kernel32.dll",
            SetLastError = true)]
        private static extern UIntPtr VirtualQueryEx(
            IntPtr process,
            UIntPtr address,
            out MemoryBasicInformation64 information,
            UIntPtr length);

        public static string ScanForDiagnostics(
            RobloxMemory memory)
        {
            var output = new StringBuilder();

            output.AppendLine(
                "HypershotLite V2 client diagnostic v2");

            output.AppendLine(
                "Roblox file version: " + memory.Version);

            output.AppendLine(
                "UTC time: " +
                DateTime.UtcNow.ToString("O"));

            output.AppendLine(
                "Main image base: 0x" +
                memory.ImageBase.ToString("X"));

            output.AppendLine(
                "MEMORY_BASIC_INFORMATION size: " +
                Marshal.SizeOf<MemoryBasicInformation64>());

            output.AppendLine();

            if (memory.Process == null)
            {
                output.AppendLine("Roblox process is missing.");
                return output.ToString();
            }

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
                var findings = new List<string>();

                ulong address = 0x10000;
                int queriedRegions = 0;
                int readableRegions = 0;
                long bytesRead = 0;

                while (address < 0x00007FFFFFFFFFFF &&
                       queriedRegions < 20000)
                {
                    UIntPtr result = VirtualQueryEx(
                        process,
                        (UIntPtr)address,
                        out MemoryBasicInformation64 info,
                        (UIntPtr)Marshal.SizeOf<
                            MemoryBasicInformation64>());

                    if (result == UIntPtr.Zero)
                    {
                        output.AppendLine(
                            "VirtualQueryEx ended at 0x" +
                            address.ToString("X") +
                            ", Windows error " +
                            Marshal.GetLastWin32Error());

                        break;
                    }

                    queriedRegions++;

                    ulong regionBase = info.BaseAddress;
                    ulong regionSize = info.RegionSize;

                    if (regionBase == 0 ||
                        regionSize < 0x1000 ||
                        regionSize > 0x80000000)
                    {
                        output.AppendLine(
                            "Invalid region encountered; stopping scan.");

                        break;
                    }

                    bool committed = info.State == MemCommit;

                    bool readable =
                        info.Protect == PageReadOnly ||
                        info.Protect == PageReadWrite ||
                        info.Protect == PageWriteCopy ||
                        info.Protect == PageExecuteRead ||
                        info.Protect == PageExecuteReadWrite ||
                        info.Protect == PageExecuteWriteCopy;

                    bool guarded =
                        (info.Protect & PageGuard) != 0;

                    if (committed &&
                        readable &&
                        !guarded &&
                        regionSize <= 0x4000000)
                    {
                        readableRegions++;

                        const int chunkSize = 1024 * 1024;

                        for (ulong offset = 0;
                            offset < regionSize;
                            offset += chunkSize)
                        {
                            int length = (int)Math.Min(
                                (ulong)chunkSize,
                                regionSize - offset);

                            if (!memory.ReadBytes(
                                regionBase + offset,
                                length,
                                out byte[] bytes))
                                continue;

                            bytesRead += bytes.Length;

                            FindAscii(
                                bytes,
                                regionBase + offset,
                                "DataModel",
                                findings);

                            FindAscii(
                                bytes,
                                regionBase + offset,
                                "Players",
                                findings);

                            FindAscii(
                                bytes,
                                regionBase + offset,
                                "Workspace",
                                findings);

                            FindAscii(
                                bytes,
                                regionBase + offset,
                                "HumanoidRootPart",
                                findings);

                            if (findings.Count >= 400)
                                break;
                        }
                    }

                    ulong next = regionBase + regionSize;

                    if (next <= address)
                        break;

                    address = next;

                    if (findings.Count >= 400)
                        break;
                }

                output.AppendLine(
                    "Regions queried: " + queriedRegions);

                output.AppendLine(
                    "Readable regions sampled: " +
                    readableRegions);

                output.AppendLine(
                    "Bytes successfully read: " + bytesRead);

                output.AppendLine(
                    "Text records collected: " +
                    findings.Count);

                output.AppendLine();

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
            byte[] haystack,
            ulong baseAddress,
            string text,
            List<string> output)
        {
            byte[] needle = Encoding.ASCII.GetBytes(text);

            for (int index = 0;
                index + needle.Length <= haystack.Length;
                index++)
            {
                bool match = true;

                for (int needleIndex = 0;
                    needleIndex < needle.Length;
                    needleIndex++)
                {
                    if (haystack[index + needleIndex] !=
                        needle[needleIndex])
                    {
                        match = false;
                        break;
                    }
                }

                if (!match)
                    continue;

                output.Add(
                    text +
                    " at 0x" +
                    (baseAddress + (ulong)index).ToString("X"));

                if (output.Count >= 400)
                    return;
            }
        }
    }
}
