using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace HypershotLite
{
    public sealed class ClientScanner
    {
        private const uint MemCommit = 0x1000;
        private const uint MemPrivate = 0x20000;
        private const uint MemMapped = 0x40000;
        private const uint MemImage = 0x1000000;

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

        private sealed class Region
        {
            public ulong Base;
            public ulong Size;
            public bool PrivateMemory;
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
            var scanner = new ClientScanner();
            return scanner.Run(memory);
        }

        private string Run(RobloxMemory memory)
        {
            var output = new StringBuilder();

            output.AppendLine(
                "HypershotLite V2 client discovery v4");

            output.AppendLine(
                "Roblox version: " + memory.Version);

            output.AppendLine(
                "Roblox main module: 0x" +
                memory.ImageBase.ToString("X"));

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
                List<Region> regions = ReadRegions(process);

                output.AppendLine(
                    "Readable regions: " + regions.Count);

                var descriptors = new HashSet<ulong>();
                long scannedBytes = 0;

                // DataModel has nine characters. When stored as an MSVC
                // short std::string, size=9 and capacity=15.
                foreach (Region region in regions)
                {
                    ScanChunks(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            scannedBytes += bytes.LongLength;
                            FindDescriptorCandidates(
                                memory,
                                address,
                                bytes,
                                descriptors);

                            return descriptors.Count < 300;
                        });
                }

                output.AppendLine(
                    "Bytes scanned: " + scannedBytes);

                output.AppendLine(
                    "Candidate DataModel descriptors: " +
                    descriptors.Count);

                var reader = new GameReader(memory);

                ulong discoveredModel = 0;
                ulong discoveredPlayers = 0;
                ulong discoveredWorkspace = 0;
                ulong discoveredChildrenOffset = 0;

                int checkedInstances = 0;
                int descriptorMatches = 0;

                if (descriptors.Count != 0)
                {
                    foreach (Region region in regions)
                    {
                        // Live Instance allocations are normally private.
                        if (!region.PrivateMemory)
                            continue;

                        bool found = false;

                        ScanChunks(
                            memory,
                            region,
                            (address, bytes) =>
                            {
                                for (int index = 0;
                                    index + 8 <= bytes.Length;
                                    index += 8)
                                {
                                    ulong value =
                                        BitConverter.ToUInt64(
                                            bytes,
                                            index);

                                    if (!descriptors.Contains(value))
                                        continue;

                                    descriptorMatches++;

                                    ulong location =
                                        address + (ulong)index;

                                    if (location < 0x18)
                                        continue;

                                    ulong instance =
                                        location - 0x18;

                                    if (!RobloxMemory.ValidPointer(
                                        instance))
                                        continue;

                                    checkedInstances++;

                                    if (reader.ClassName(instance) !=
                                        "DataModel")
                                        continue;

                                    if (!FindServices(
                                        memory,
                                        reader,
                                        instance,
                                        out ulong players,
                                        out ulong workspace,
                                        out ulong childrenOffset))
                                        continue;

                                    discoveredModel = instance;
                                    discoveredPlayers = players;
                                    discoveredWorkspace = workspace;
                                    discoveredChildrenOffset =
                                        childrenOffset;

                                    found = true;
                                    return false;
                                }

                                return true;
                            });

                        if (found)
                            break;
                    }
                }

                output.AppendLine(
                    "Descriptor references found: " +
                    descriptorMatches);

                output.AppendLine(
                    "Instance candidates checked: " +
                    checkedInstances);

                output.AppendLine();

                if (discoveredModel != 0)
                {
                    output.AppendLine("DISCOVERY: SUCCESS");
                    output.AppendLine(
                        "DataModel: 0x" +
                        discoveredModel.ToString("X"));

                    output.AppendLine(
                        "Players: 0x" +
                        discoveredPlayers.ToString("X"));

                    output.AppendLine(
                        "Workspace: 0x" +
                        discoveredWorkspace.ToString("X"));

                    output.AppendLine(
                        "Children offset: 0x" +
                        discoveredChildrenOffset.ToString("X"));

                    output.AppendLine(
                        "Players children: " +
                        CountChildren(
                            memory,
                            discoveredPlayers,
                            discoveredChildrenOffset));

                    output.AppendLine(
                        "Workspace children: " +
                        CountChildren(
                            memory,
                            discoveredWorkspace,
                            discoveredChildrenOffset));
                }
                else
                {
                    output.AppendLine(
                        "DISCOVERY: no validated DataModel yet");

                    output.AppendLine(
                        descriptors.Count == 0
                            ? "No DataModel std::string descriptor matched. " +
                              "The descriptor/name profile may differ."
                            : "Descriptors were found, but the Instance or " +
                              "children layout needs another pass.");
                }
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

        private static void FindDescriptorCandidates(
            RobloxMemory memory,
            ulong baseAddress,
            byte[] bytes,
            HashSet<ulong> descriptors)
        {
            byte[] needle = Encoding.ASCII.GetBytes("DataModel");

            for (int index = 0;
                index + needle.Length <= bytes.Length;
                index++)
            {
                bool match = true;

                for (int i = 0; i < needle.Length; i++)
                {
                    if (bytes[index + i] != needle[i])
                    {
                        match = false;
                        break;
                    }
                }

                if (!match)
                    continue;

                ulong textAddress =
                    baseAddress + (ulong)index;

                if (!memory.Read(
                    textAddress + 0x10,
                    out ulong length) ||
                    length != 9)
                    continue;

                if (!memory.Read(
                    textAddress + 0x18,
                    out ulong capacity) ||
                    capacity != 15)
                    continue;

                if (textAddress < 0x08)
                    continue;

                // ClassDescriptorName is assumed at descriptor+0x08,
                // with the short string buffer beginning there.
                ulong descriptor = textAddress - 0x08;

                if (RobloxMemory.ValidPointer(descriptor))
                    descriptors.Add(descriptor);
            }
        }

        private static bool FindServices(
            RobloxMemory memory,
            GameReader reader,
            ulong model,
            out ulong players,
            out ulong workspace,
            out ulong foundOffset)
        {
            players = 0;
            workspace = 0;
            foundOffset = 0;

            for (ulong offset = 0x40;
                offset <= 0xC0;
                offset += 8)
            {
                ulong holder = memory.Pointer(model + offset);

                if (!RobloxMemory.ValidPointer(holder))
                    continue;

                ulong begin = memory.Pointer(holder);
                ulong end = memory.Pointer(holder + 8);

                if (!RobloxMemory.ValidPointer(begin) ||
                    end <= begin)
                    continue;

                ulong span = end - begin;

                if (span % 0x10 != 0)
                    continue;

                ulong count = span / 0x10;

                if (count < 3 || count > 100)
                    continue;

                ulong possiblePlayers = 0;
                ulong possibleWorkspace = 0;

                for (ulong index = 0;
                    index < count;
                    index++)
                {
                    ulong child = memory.Pointer(
                        begin + index * 0x10);

                    if (!RobloxMemory.ValidPointer(child))
                        continue;

                    string className = reader.ClassName(child);

                    if (className == "Players")
                        possiblePlayers = child;
                    else if (className == "Workspace")
                        possibleWorkspace = child;
                }

                if (possiblePlayers == 0 ||
                    possibleWorkspace == 0)
                    continue;

                players = possiblePlayers;
                workspace = possibleWorkspace;
                foundOffset = offset;
                return true;
            }

            return false;
        }

        private static int CountChildren(
            RobloxMemory memory,
            ulong instance,
            ulong childrenOffset)
        {
            ulong holder = memory.Pointer(
                instance + childrenOffset);

            if (!RobloxMemory.ValidPointer(holder))
                return 0;

            ulong begin = memory.Pointer(holder);
            ulong end = memory.Pointer(holder + 8);

            if (!RobloxMemory.ValidPointer(begin) ||
                end <= begin)
                return 0;

            ulong count = (end - begin) / 0x10;

            return count <= 512 ? (int)count : 0;
        }

        private static void ScanChunks(
            RobloxMemory memory,
            Region region,
            Func<ulong, byte[], bool> callback)
        {
            const ulong chunkSize = 1024 * 1024;

            ulong end = region.Base + region.Size;

            for (ulong address = region.Base;
                address < end;
                address += chunkSize)
            {
                ulong remaining = end - address;

                int length = (int)Math.Min(
                    chunkSize,
                    remaining);

                if (!memory.ReadBytes(
                    address,
                    length,
                    out byte[] bytes))
                    continue;

                if (!callback(address, bytes))
                    break;
            }
        }

        private static List<Region> ReadRegions(
            IntPtr process)
        {
            var regions = new List<Region>();

            ulong address = 0;
            int queries = 0;

            while (address < 0x00007FFFFFFFF000 &&
                   queries < 30000)
            {
                UIntPtr returned = VirtualQueryEx(
                    process,
                    (UIntPtr)address,
                    out MemoryBasicInformation64 info,
                    (UIntPtr)Marshal.SizeOf<
                        MemoryBasicInformation64>());

                if (returned == UIntPtr.Zero)
                    break;

                queries++;

                ulong next = info.BaseAddress + info.RegionSize;

                if (next <= address)
                    break;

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

                bool usefulType =
                    info.Type == MemPrivate ||
                    info.Type == MemMapped ||
                    info.Type == MemImage;

                if (committed &&
                    readable &&
                    !guarded &&
                    usefulType &&
                    info.RegionSize != 0 &&
                    info.RegionSize <= 0x40000000)
                {
                    regions.Add(new Region
                    {
                        Base = info.BaseAddress,
                        Size = info.RegionSize,
                        PrivateMemory =
                            info.Type == MemPrivate
                    });
                }

                address = next;
            }

            return regions;
        }
    }
}
