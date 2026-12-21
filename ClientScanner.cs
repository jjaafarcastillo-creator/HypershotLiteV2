using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace HypershotLite
{
    public sealed class ClientScanner
    {
        private const uint MemCommit = 0x1000;
        private const uint PageNoAccess = 0x01;
        private const uint PageGuard = 0x100;

        private const uint PageReadWrite = 0x04;
        private const uint PageWriteCopy = 0x08;
        private const uint PageExecuteRead = 0x20;
        private const uint PageExecuteReadWrite = 0x40;
        private const uint PageExecuteWriteCopy = 0x80;

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryBasicInformation
        {
            public UIntPtr BaseAddress;
            public UIntPtr AllocationBase;
            public uint AllocationProtect;
            public UIntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll")]
        private static extern UIntPtr VirtualQueryEx(
            IntPtr process,
            UIntPtr address,
            out MemoryBasicInformation information,
            UIntPtr length);

        public static string ScanForDiagnostics(RobloxMemory memory)
        {
            var output = new StringBuilder();

            output.AppendLine("HypershotLite V2 client diagnostic");
            output.AppendLine("Roblox file version: " + memory.Version);
            output.AppendLine("UTC time: " + DateTime.UtcNow.ToString("O"));
            output.AppendLine("Main image base: 0x" + memory.ImageBase.ToString("X"));
            output.AppendLine();

            if (memory.Process == null)
                return output.ToString();

            IntPtr process = OpenReadableProcess(memory.Process.Id);

            if (process == IntPtr.Zero)
            {
                output.AppendLine("Could not obtain a second read-only handle.");
                return output.ToString();
            }

            try
            {
                var interesting = new List<string>();

                ulong address = 0x10000;
                ulong scannedRegions = 0;
                ulong readableRegions = 0;

                while (address < 0x00007FFFFFFFFFFF &&
                       scannedRegions < 20000)
                {
                    UIntPtr result = VirtualQueryEx(
                        process,
                        (UIntPtr)address,
                        out MemoryBasicInformation information,
                        (UIntPtr)Marshal.SizeOf<MemoryBasicInformation>());

                    if (result == UIntPtr.Zero)
                        break;

                    scannedRegions++;

                    ulong regionBase =
                        (ulong)information.BaseAddress;

                    ulong regionSize =
                        (ulong)information.RegionSize;

                    if (regionSize < 0x1000 ||
                        regionSize > 0x80000000)
                        break;

                    bool committed =
                        information.State == MemCommit;

                    bool guarded =
                        (information.Protect & PageGuard) != 0;

                    bool readable =
                        information.Protect == PageReadWrite ||
                        information.Protect == PageWriteCopy ||
                        information.Protect == PageExecuteRead ||
                        information.Protect == PageExecuteReadWrite ||
                        information.Protect == PageExecuteWriteCopy;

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
                            int amount = (int)Math.Min(
                                (ulong)chunkSize,
                                regionSize - offset);

                            if (!memory.ReadBytes(
                                regionBase + offset,
                                amount,
                                out byte[] bytes))
                                continue;

                            FindText(
                                bytes,
                                regionBase + offset,
                                "DataModel",
                                interesting);

                            FindText(
                                bytes,
                                regionBase + offset,
                                "Players",
                                interesting);

                            FindText(
                                bytes,
                                regionBase + offset,
                                "Workspace",
                                interesting);

                            FindText(
                                bytes,
                                regionBase + offset,
                                "HumanoidRootPart",
                                interesting);

                            if (interesting.Count > 250)
                                break;
                        }
                    }

                    ulong next = regionBase + regionSize;
                    if (next <= address)
                        break;

                    address = next;

                    if (interesting.Count > 250)
                        break;
                }

                output.AppendLine("Regions queried: " + scannedRegions);
                output.AppendLine("Readable regions sampled: " + readableRegions);
                output.AppendLine("Text records collected: " + interesting.Count);
                output.AppendLine();

                foreach (string line in interesting)
                    output.AppendLine(line);
            }
            catch (Exception error)
            {
                output.AppendLine("Scanner error: " + error.Message);
            }
            finally
            {
                NativeMethods.CloseHandle(process);
            }

            return output.ToString();
        }

        private static IntPtr OpenReadableProcess(int processId)
        {
            return NativeMethods.OpenProcess(
                NativeMethods.ProcessVmRead |
                NativeMethods.ProcessQueryInformation,
                false,
                processId);
        }

        private static void FindText(
            byte[] bytes,
            ulong baseAddress,
            string text,
            List<string> output)
        {
            byte[] needle = Encoding.ASCII.GetBytes(text);

            for (int offset = 0;
                offset + needle.Length <= bytes.Length;
                offset++)
            {
                bool match = true;

                for (int i = 0; i < needle.Length; i++)
                {
                    if (bytes[offset + i] != needle[i])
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
                    (baseAddress + (ulong)offset).ToString("X"));

                if (output.Count > 250)
                    return;
            }
        }
    }
}
