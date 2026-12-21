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

        private const int ChunkSize = 1024 * 1024;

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
            return new ClientScanner().Run(memory);
        }

        private string Run(RobloxMemory memory)
        {
            var output = new StringBuilder();

            output.AppendLine(
                "HypershotLite V2 client discovery v5");

            output.AppendLine(
                "Roblox version: " + memory.Version);

            output.AppendLine(
                "Roblox module base: 0x" +
                memory.ImageBase.ToString("X"));

            IntPtr handle = NativeMethods.OpenProcess(
                NativeMethods.ProcessVmRead |
                NativeMethods.ProcessQueryInformation,
                false,
                memory.Process.Id);

            if (handle == IntPtr.Zero)
                return output + "\nOpenProcess failed.";

            try
            {
                var regions = ReadRegions(handle);

                output.AppendLine(
                    "Readable regions: " + regions.Count);

                var descriptors = new HashSet<ulong>();
                long bytesScanned = 0;

                // First pass: locate a short std::string containing
                // exactly "DataModel", with length 9 and capacity 15.
                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (baseAddress, bytes) =>
                        {
                            bytesScanned += bytes.LongLength;

                            FindDescriptors(
                                memory,
                                baseAddress,
                                bytes,
                                descriptors);

                            return descriptors.Count < 100;
                        });
                }

                output.AppendLine(
                    "Bytes scanned: " + bytesScanned);

                output.AppendLine(
                    "Candidate descriptors: " +
                    descriptors.Count);

                if (descriptors.Count == 0)
                {
                    output.AppendLine(
                        "No valid exact DataModel string record found.");

                    output.AppendLine(
                        "The class-name profile needs a wider probe.");

                    return output.ToString();
                }

                foreach (ulong descriptor in descriptors)
                {
                    output.AppendLine(
                        "Descriptor: 0x" +
                        descriptor.ToString("X"));

                    if (memory.ReadBytes(
                        descriptor,
                        0x50,
                        out byte[] bytes))
                    {
                        output.AppendLine(
                            "Descriptor bytes: " +
                            BitConverter.ToString(bytes));
                    }
                }

                output.AppendLine();

                var references = new List<ulong>();
                int referenceLimit = 10000;

                // Second pass: find actual references to that descriptor.
                // Test every byte offset, not only 8-byte aligned addresses.
                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (baseAddress, bytes) =>
                        {
                            for (int index = 0;
                                index + 8 <= bytes.Length;
                                index++)
                            {
                                ulong value = ReadUInt64(
                                    bytes,
                                    index);

                                if (!descriptors.Contains(value))
                                    continue;

                                ulong referenceAddress =
                                    baseAddress + (ulong)index;

                                references.Add(referenceAddress);

                                if (references.Count >= referenceLimit)
                                    return false;
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Descriptor references: " + references.Count);

                int shown = Math.Min(30, references.Count);

                for (int index = 0; index < shown; index++)
                {
                    output.AppendLine(
                        "Reference[" + index + "]: 0x" +
                        references[index].ToString("X"));

                    if (memory.ReadBytes(
                        references[index] - 0x30,
                        0x70,
                        out byte[] around))
                    {
                        output.AppendLine(
                            "Nearby bytes: " +
                            BitConverter.ToString(around));
                    }
                }

                output.AppendLine();

                // Try both the old ClassDescriptor offset and nearby
                // candidates, so one stale offset doesn't stop discovery.
                var reader = new GameReader(memory);

                ulong model = 0;
                ulong players = 0;
                ulong workspace = 0;
                ulong childrenOffset = 0;
                ulong selectedDescriptorOffset = 0;

                int validatedClasses = 0;

                foreach (ulong reference in references)
                {
                    for (ulong offset = 0x10;
                        offset <= 0x28;
                        offset += 8)
                    {
                        if (reference < offset)
                            continue;

                        ulong instance = reference - offset;

                        if (!RobloxMemory.ValidPointer(instance))
                            continue;

                        string className = ClassNameUsing(
                            memory,
                            instance,
                            offset);

                        if (className != "DataModel")
                            continue;

                        validatedClasses++;

                        if (!FindServices(
                            memory,
                            reader,
                            instance,
                            out players,
                            out workspace,
                            out childrenOffset))
                            continue;

                        model = instance;
                        selectedDescriptorOffset = offset;
                        break;
                    }

                    if (model != 0)
                        break;
                }

                output.AppendLine(
                    "Validated DataModel classes: " +
                    validatedClasses);

                if (model != 0)
                {
                    output.AppendLine("DISCOVERY: SUCCESS");
                    output.AppendLine("DataModel: 0x" + model.ToString("X"));
                    output.AppendLine("Players: 0x" + players.ToString("X"));
                    output.AppendLine("Workspace: 0x" + workspace.ToString("X"));
                    output.AppendLine("ClassDescriptor offset: 0x" +
                        selectedDescriptorOffset.ToString("X"));
                    output.AppendLine("Children offset: 0x" +
                        childrenOffset.ToString("X"));
                    output.AppendLine("Players children: " +
                        CountChildren(memory, players, childrenOffset));
                    output.AppendLine("Workspace children: " +
                        CountChildren(memory, workspace, childrenOffset));
                }
                else
                {
                    output.AppendLine(
                        "DISCOVERY: references found, " +
                        "but no complete object profile yet");
                }
            }
            catch (Exception error)
            {
                output.AppendLine(
                    "Scanner exception: " + error);
            }
            finally
            {
                NativeMethods.CloseHandle(handle);
            }

            return output.ToString();
        }

        private static string ClassNameUsing(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            ulong name = memory.Pointer(descriptor + 0x08);
            return memory.ReadString(name);
        }

        private static bool FindServices(
            RobloxMemory memory,
            GameReader reader,
            ulong model,
            out ulong players,
            out ulong workspace,
            out ulong childrenOffset)
        {
            players = 0;
            workspace = 0;
            childrenOffset = 0;

            for (ulong offset = 0x40;
                offset <= 0xC8;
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
                childrenOffset = offset;
                return true;
            }

            return false;
        }

        private static int CountChildren(
            RobloxMemory memory,
            ulong instance,
            ulong offset)
        {
            ulong holder = memory.Pointer(instance + offset);
            ulong begin = memory.Pointer(holder);
            ulong end = memory.Pointer(holder + 8);

            if (!RobloxMemory.ValidPointer(begin) ||
                end <= begin)
                return 0;

            ulong count = (end - begin) / 0x10;
            return count <= 512 ? (int)count : 0;
        }

        private static void FindDescriptors(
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
                    length != 9 ||
                    !memory.Read(
                        textAddress + 0x18,
                        out ulong capacity) ||
                    capacity != 15 ||
                    textAddress < 0x08)
                    continue;

                ulong descriptor = textAddress - 0x08;

                if (RobloxMemory.ValidPointer(descriptor))
                    descriptors.Add(descriptor);
            }
        }

        private static void ScanRegion(
            RobloxMemory memory,
            Region region,
            Func<ulong, byte[], bool> callback)
        {
            ulong end = region.Base + region.Size;

            ulong address = region.Base;

            // One extra 8-byte window at the end catches values spanning
            // adjacent chunks.
            while (address < end)
            {
                ulong remaining = end - address;
                int length = (int)Math.Min(
                    (ulong)ChunkSize,
                    remaining);

                if (!memory.ReadBytes(
                    address,
                    length,
                    out byte[] bytes))
                {
                    address += ChunkSize;
                    continue;
                }

                if (!callback(address, bytes))
                    break;

                address += ChunkSize;
            }
        }

        private static ulong ReadUInt64(
            byte[] bytes,
            int index)
        {
            ulong value = 0;

            for (int i = 0; i < 8; i++)
                value |= (ulong)bytes[index + i] << (i * 8);

            return value;
        }

        private static List<Region> ReadRegions(
            IntPtr process)
        {
            var result = new List<Region>();
            ulong address = 0;
            int count = 0;

            while (address < 0x00007FFFFFFFF000 &&
                   count < 40000)
            {
                UIntPtr returned = VirtualQueryEx(
                    process,
                    (UIntPtr)address,
                    out MemoryBasicInformation64 info,
                    (UIntPtr)Marshal.SizeOf<
                        MemoryBasicInformation64>());

                if (returned == UIntPtr.Zero)
                    break;

                count++;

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

                bool useful =
                    info.Type == MemPrivate ||
                    info.Type == MemMapped ||
                    info.Type == MemImage;

                if (committed &&
                    readable &&
                    !guarded &&
                    useful &&
                    info.RegionSize != 0 &&
                    info.RegionSize <= 0x40000000)
                {
                    result.Add(new Region
                    {
                        Base = info.BaseAddress,
                        Size = info.RegionSize
                    });
                }

                address = next;
            }

            return result;
        }
    }
}
