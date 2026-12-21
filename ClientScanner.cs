using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace HypershotLite
{
    public sealed class ClientScanner
    {
        private const int ChunkSize = 1024 * 1024;
        private const uint MemCommit = 0x1000;
        private const uint MemPrivate = 0x20000;
        private const uint MemMapped = 0x40000;
        private const uint MemImage = 0x1000000;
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
                "HypershotLite V2 client discovery v7");

            output.AppendLine(
                "Roblox version: " + memory.Version);

            IntPtr process = NativeMethods.OpenProcess(
                NativeMethods.ProcessVmRead |
                NativeMethods.ProcessQueryInformation,
                false,
                memory.Process.Id);

            if (process == IntPtr.Zero)
                return output + "\r\nOpenProcess failed.";

            try
            {
                var regions = ReadRegions(process);
                var descriptors = new HashSet<ulong>();

                // Find the reliable, exact inline DataModel string object.
                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            FindDataModelDescriptors(
                                memory,
                                address,
                                bytes,
                                descriptors);

                            return descriptors.Count < 16;
                        });

                    if (descriptors.Count >= 16)
                        break;
                }

                output.AppendLine(
                    "Descriptor candidates: " + descriptors.Count);

                if (descriptors.Count == 0)
                {
                    output.AppendLine(
                        "No exact inline DataModel string object found.");

                    return output.ToString();
                }

                foreach (ulong descriptor in descriptors)
                    output.AppendLine(
                        "Candidate descriptor: 0x" +
                        descriptor.ToString("X"));

                /*
                   Look for the descriptor address in any field, allowing
                   the inline string to be part of the actual class metadata.
                   Also search pointers stored in private heaps, where live
                   service/model instances are likely allocated.
                */
                var references = new List<ulong>();
                var candidates = new HashSet<ulong>();

                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            for (int index = 0;
                                index + 8 <= bytes.Length;
                                index++)
                            {
                                ulong value = ReadUInt64(
                                    bytes,
                                    index);

                                if (descriptors.Contains(value))
                                {
                                    ulong reference =
                                        address + (ulong)index;

                                    references.Add(reference);

                                    /*
                                       Test plausible object start addresses.
                                       We do not assume ClassDescriptor is
                                       exactly 0x18 before validating a model.
                                    */
                                    for (int distance = 0x08;
                                        distance <= 0x100;
                                        distance += 8)
                                    {
                                        if (reference >=
                                            (ulong)distance)
                                        {
                                            candidates.Add(
                                                reference -
                                                (ulong)distance);
                                        }
                                    }
                                }
                            }

                            return true;
                        });

                    if (references.Count > 100)
                        break;
                }

                output.AppendLine(
                    "Direct descriptor references: " +
                    references.Count);

                output.AppendLine(
                    "Object candidates: " + candidates.Count);

                ulong foundModel = 0;
                ulong foundDescriptorOffset = 0;
                ulong foundChildrenOffset = 0;
                ulong foundPlayers = 0;
                ulong foundWorkspace = 0;
                ulong foundNameOffset = 0;

                int attempts = 0;

                foreach (ulong candidate in candidates)
                {
                    attempts++;

                    for (ulong descriptorOffset = 0x08;
                        descriptorOffset <= 0x100;
                        descriptorOffset += 8)
                    {
                        if (!RobloxMemory.ValidPointer(candidate))
                            continue;

                        ulong descriptor = memory.Pointer(
                            candidate + descriptorOffset);

                        if (!descriptors.Contains(descriptor))
                            continue;

                        // Validate this candidate as a real DataModel.
                        for (ulong childrenOffset = 0x40;
                            childrenOffset <= 0xC8;
                            childrenOffset += 8)
                        {
                            ulong holder = memory.Pointer(
                                candidate + childrenOffset);

                            if (!RobloxMemory.ValidPointer(holder))
                                continue;

                            ulong begin = memory.Pointer(holder);
                            ulong end = memory.Pointer(holder + 8);

                            if (!RobloxMemory.ValidPointer(begin) ||
                                end <= begin ||
                                (end - begin) % 0x10 != 0)
                                continue;

                            ulong count = (end - begin) / 0x10;

                            if (count < 3 || count > 100)
                                continue;

                            ulong players = 0;
                            ulong workspace = 0;

                            for (ulong index = 0;
                                index < count;
                                index++)
                            {
                                ulong child = memory.Pointer(
                                    begin + index * 0x10);

                                if (!RobloxMemory.ValidPointer(child))
                                    continue;

                                string type = ReadClassName(
                                    memory,
                                    child,
                                    descriptorOffset);

                                if (type == "Players")
                                    players = child;
                                else if (type == "Workspace")
                                    workspace = child;
                            }

                            if (players == 0 || workspace == 0)
                                continue;

                            foundModel = candidate;
                            foundDescriptorOffset =
                                descriptorOffset;
                            foundChildrenOffset =
                                childrenOffset;
                            foundPlayers = players;
                            foundWorkspace = workspace;
                            foundNameOffset =
                                DiscoverNameOffset(
                                    memory,
                                    candidate);

                            break;
                        }

                        if (foundModel != 0)
                            break;
                    }

                    if (foundModel != 0)
                        break;
                }

                output.AppendLine(
                    "Attempts: " + attempts);

                if (foundModel != 0)
                {
                    output.AppendLine();
                    output.AppendLine("DISCOVERY: SUCCESS");

                    output.AppendLine(
                        "DataModel: 0x" +
                        foundModel.ToString("X"));

                    output.AppendLine(
                        "ClassDescriptor offset: 0x" +
                        foundDescriptorOffset.ToString("X"));

                    output.AppendLine(
                        "Children offset: 0x" +
                        foundChildrenOffset.ToString("X"));

                    output.AppendLine(
                        "Name pointer offset: 0x" +
                        foundNameOffset.ToString("X"));

                    output.AppendLine(
                        "Players: 0x" +
                        foundPlayers.ToString("X"));

                    output.AppendLine(
                        "Workspace: 0x" +
                        foundWorkspace.ToString("X"));
                }
                else if (references.Count == 0)
                {
                    /*
                       A modern Roblox client might keep class information
                       behind a different metadata object. Find instance-like
                       objects by validating service-name/class relationships.
                    */
                    output.AppendLine();
                    output.AppendLine(
                        "No direct pointer to the selected descriptor object.");
                    output.AppendLine(
                        "Need inline-name pointer table discovery (v8).");
                }
                else
                {
                    output.AppendLine();
                    output.AppendLine(
                        "References exist but no complete DataModel profile.");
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

        private static ulong DiscoverNameOffset(
            RobloxMemory memory,
            ulong instance)
        {
            for (ulong offset = 0x50;
                offset <= 0x120;
                offset += 8)
            {
                ulong pointer = memory.Pointer(instance + offset);
                string text = memory.ReadString(pointer);

                if (text == "Game" ||
                    text == "DataModel" ||
                    text == "Workspace" ||
                    text == "Players")
                    return offset;
            }

            return 0;
        }

        private static string ReadClassName(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            if (!RobloxMemory.ValidPointer(instance))
                return "";

            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            string text = memory.ReadString(
                descriptor + 0x08);

            if (text.Length != 0)
                return text;

            // Compatibility with older pointer-to-string layouts.
            ulong pointer = memory.Pointer(
                descriptor + 0x08);

            return memory.ReadString(pointer);
        }

        private static void FindDataModelDescriptors(
            RobloxMemory memory,
            ulong baseAddress,
            byte[] bytes,
            HashSet<ulong> descriptors)
        {
            byte[] text = Encoding.ASCII.GetBytes("DataModel");

            for (int index = 0;
                index + text.Length <= bytes.Length;
                index++)
            {
                bool match = true;

                for (int i = 0; i < text.Length; i++)
                {
                    if (bytes[index + i] != text[i])
                    {
                        match = false;
                        break;
                    }
                }

                if (!match)
                    continue;

                ulong location = baseAddress + (ulong)index;

                if (location < 0x08)
                    continue;

                if (!memory.Read(
                    location + 0x10,
                    out ulong length) ||
                    length != 9)
                    continue;

                if (!memory.Read(
                    location + 0x18,
                    out ulong capacity) ||
                    capacity != 15)
                    continue;

                descriptors.Add(location - 0x08);
            }
        }

        private static bool IsReadable(uint protection)
        {
            uint baseProtection = protection & 0xFF;

            return
                baseProtection == 0x02 ||
                baseProtection == 0x04 ||
                baseProtection == 0x08 ||
                baseProtection == 0x10 ||
                baseProtection == 0x20 ||
                baseProtection == 0x40 ||
                baseProtection == 0x80;
        }

        private static List<Region> ReadRegions(IntPtr process)
        {
            var regions = new List<Region>();

            ulong address = 0;
            int count = 0;

            while (address < 0x00007FFFFFFFF000 &&
                   count < 50000)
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

                ulong next =
                    info.BaseAddress + info.RegionSize;

                if (next <= address)
                    break;

                bool usefulType =
                    info.Type == MemPrivate ||
                    info.Type == MemMapped ||
                    info.Type == MemImage;

                if (info.State == MemCommit &&
                    usefulType &&
                    (info.Protect & PageGuard) == 0 &&
                    IsReadable(info.Protect) &&
                    info.RegionSize != 0 &&
                    info.RegionSize <= 0x400000000)
                {
                    regions.Add(new Region
                    {
                        Base = info.BaseAddress,
                        Size = info.RegionSize
                    });
                }

                address = next;
            }

            return regions;
        }

        private static void ScanRegion(
            RobloxMemory memory,
            Region region,
            Func<ulong, byte[], bool> callback)
        {
            ulong end = region.Base + region.Size;
            ulong address = region.Base;

            while (address < end)
            {
                int amount = (int)Math.Min(
                    (ulong)ChunkSize,
                    end - address);

                if (memory.ReadBytes(
                    address,
                    amount,
                    out byte[] bytes))
                {
                    if (!callback(address, bytes))
                        break;
                }

                address += ChunkSize;
            }
        }

        private static ulong ReadUInt64(
            byte[] bytes,
            int offset)
        {
            ulong value = 0;

            for (int i = 0; i < 8; i++)
                value |= (ulong)bytes[offset + i] << (i * 8);

            return value;
        }
    }
}
