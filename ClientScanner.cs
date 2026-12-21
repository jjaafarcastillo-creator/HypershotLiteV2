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

        private sealed class PointerMatches
        {
            public int Descriptor;
            public int InlineName;
            public int Vtable;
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
                "HypershotLite V2 client discovery v8.1");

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
                List<Region> regions = ReadRegions(process);
                var descriptors = new HashSet<ulong>();

                output.AppendLine(
                    "Readable committed regions: " + regions.Count);

                // A single region list is used for every pass. This avoids
                // heap-address changes making different passes inconsistent.
                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            FindDescriptors(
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
                        "No exact short-string DataModel descriptor found.");
                    return output.ToString();
                }

                ulong descriptor = 0;

                foreach (ulong candidate in descriptors)
                {
                    string text = memory.ReadString(
                        candidate + 0x08);

                    output.AppendLine(
                        "Candidate 0x" +
                        candidate.ToString("X") +
                        " gives class text: '" +
                        text + "'");

                    if (text == "DataModel")
                    {
                        descriptor = candidate;
                        break;
                    }
                }

                if (descriptor == 0)
                {
                    output.AppendLine(
                        "Candidate validation failed using ReadString(+0x08).");
                    return output.ToString();
                }

                ulong vtable = memory.Pointer(descriptor);
                ulong inlineNameAddress = descriptor + 0x08;

                output.AppendLine(
                    "Verified DataModel descriptor: 0x" +
                    descriptor.ToString("X"));

                output.AppendLine(
                    "Descriptor vtable: 0x" +
                    vtable.ToString("X"));

                output.AppendLine(
                    "Inline name address: 0x" +
                    inlineNameAddress.ToString("X"));

                var counts = new PointerMatches();

                var descriptorReferences = new List<ulong>();
                var inlineNameReferences = new List<ulong>();

                const int storedReferenceLimit = 40;

                // Search all readable committed memory for references.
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

                                ulong location =
                                    address + (ulong)index;

                                if (value == descriptor)
                                {
                                    counts.Descriptor++;

                                    if (descriptorReferences.Count <
                                        storedReferenceLimit)
                                    {
                                        descriptorReferences.Add(location);
                                    }
                                }

                                if (value == inlineNameAddress)
                                {
                                    counts.InlineName++;

                                    if (inlineNameReferences.Count <
                                        storedReferenceLimit)
                                    {
                                        inlineNameReferences.Add(location);
                                    }
                                }

                                if (value == vtable)
                                    counts.Vtable++;
                            }

                            return true;
                        });
                }

                output.AppendLine();
                output.AppendLine(
                    "Descriptor references: " + counts.Descriptor);

                output.AppendLine(
                    "Inline-name references: " + counts.InlineName);

                output.AppendLine(
                    "Descriptor-vtable references: " + counts.Vtable);

                output.AppendLine();
                output.AppendLine(
                    "=== Inline-name pointer table samples ===");

                ShowReferences(
                    memory,
                    inlineNameReferences,
                    output);

                output.AppendLine();
                output.AppendLine(
                    "=== Descriptor pointer samples ===");

                ShowReferences(
                    memory,
                    descriptorReferences,
                    output);

                output.AppendLine();
                output.AppendLine(
                    "=== Object validation ===");

                var possibleModels = new HashSet<ulong>();

                foreach (ulong reference in descriptorReferences)
                {
                    for (int distance = 0x08;
                        distance <= 0x80;
                        distance += 8)
                    {
                        if (reference >= (ulong)distance)
                        {
                            possibleModels.Add(
                                reference - (ulong)distance);
                        }
                    }
                }

                ulong foundModel = 0;
                ulong foundDescriptorOffset = 0;
                ulong foundChildrenOffset = 0;
                ulong foundPlayers = 0;
                ulong foundWorkspace = 0;

                foreach (ulong instance in possibleModels)
                {
                    if (foundModel != 0)
                        break;

                    for (ulong descriptorOffset = 0x08;
                        descriptorOffset <= 0x80;
                        descriptorOffset += 8)
                    {
                        if (memory.Pointer(
                            instance + descriptorOffset) !=
                            descriptor)
                            continue;

                        // Inline short strings are stored at descriptor+0x08.
                        if (ClassNameAt(
                            memory,
                            instance,
                            descriptorOffset) != "DataModel")
                            continue;

                        if (!FindServices(
                            memory,
                            instance,
                            descriptorOffset,
                            out ulong players,
                            out ulong workspace,
                            out ulong childrenOffset))
                            continue;

                        foundModel = instance;
                        foundDescriptorOffset = descriptorOffset;
                        foundPlayers = players;
                        foundWorkspace = workspace;
                        foundChildrenOffset = childrenOffset;
                        break;
                    }
                }

                output.AppendLine(
                    "Object candidates checked: " +
                    possibleModels.Count);

                if (foundModel != 0)
                {
                    output.AppendLine("DISCOVERY: SUCCESS");

                    output.AppendLine(
                        "DataModel: 0x" +
                        foundModel.ToString("X"));

                    output.AppendLine(
                        "Players: 0x" +
                        foundPlayers.ToString("X"));

                    output.AppendLine(
                        "Workspace: 0x" +
                        foundWorkspace.ToString("X"));

                    output.AppendLine(
                        "ClassDescriptor offset: 0x" +
                        foundDescriptorOffset.ToString("X"));

                    output.AppendLine(
                        "Children offset: 0x" +
                        foundChildrenOffset.ToString("X"));
                }
                else
                {
                    output.AppendLine(
                        "Descriptor confirmed, but DataModel's live " +
                        "pointer-metadata graph is still unresolved.");

                    output.AppendLine(
                        "Next: follow inline-name records and inspect their " +
                        "parent metadata. No project restart is needed.");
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

        private static void ShowReferences(
            RobloxMemory memory,
            List<ulong> references,
            StringBuilder output)
        {
            if (references.Count == 0)
            {
                output.AppendLine("(none)");
                return;
            }

            for (int index = 0;
                index < references.Count;
                index++)
            {
                ulong location = references[index];

                output.AppendLine(
                    "[" + index + "] at 0x" +
                    location.ToString("X"));

                if (location < 0x20)
                    continue;

                if (memory.ReadBytes(
                    location - 0x20,
                    0x50,
                    out byte[] bytes))
                {
                    output.AppendLine(
                        "Nearby bytes: " +
                        BitConverter.ToString(bytes));
                }
            }
        }

        private static string ClassNameAt(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            // V6 descriptor bytes prove short names are inline here.
            return memory.ReadString(descriptor + 0x08);
        }

        private static bool FindServices(
            RobloxMemory memory,
            ulong model,
            ulong descriptorOffset,
            out ulong players,
            out ulong workspace,
            out ulong childrenOffset)
        {
            players = 0;
            workspace = 0;
            childrenOffset = 0;

            for (ulong offset = 0x30;
                offset <= 0xD0;
                offset += 8)
            {
                ulong holder = memory.Pointer(
                    model + offset);

                if (!RobloxMemory.ValidPointer(holder))
                    continue;

                ulong begin = memory.Pointer(holder);
                ulong end = memory.Pointer(holder + 8);

                if (!RobloxMemory.ValidPointer(begin) ||
                    end <= begin ||
                    (end - begin) % 0x10 != 0)
                    continue;

                ulong count = (end - begin) / 0x10;

                if (count < 3 || count > 128)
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

                    string type = ClassNameAt(
                        memory,
                        child,
                        descriptorOffset);

                    if (type == "Players")
                        possiblePlayers = child;
                    else if (type == "Workspace")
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

        private static void FindDescriptors(
            RobloxMemory memory,
            ulong baseAddress,
            byte[] bytes,
            HashSet<ulong> descriptors)
        {
            byte[] needle =
                Encoding.ASCII.GetBytes("DataModel");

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

                ulong textAddress =
                    baseAddress + (ulong)start;

                if (textAddress < 0x08)
                    continue;

                // Based on your V6 raw descriptor bytes:
                // text+0x10 = length 9
                // text+0x18 = capacity 15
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

                ulong descriptor = textAddress - 0x08;

                if (memory.ReadString(
                    descriptor + 0x08) == "DataModel")
                {
                    descriptors.Add(descriptor);
                }
            }
        }

        private static bool IsReadable(uint protection)
        {
            // Preserve modifier bits; compare only the low protection byte.
            uint basic = protection & 0xFF;

            return basic == 0x02 ||
                   basic == 0x04 ||
                   basic == 0x08 ||
                   basic == 0x10 ||
                   basic == 0x20 ||
                   basic == 0x40 ||
                   basic == 0x80;
        }

        private static List<Region> ReadRegions(
            IntPtr process)
        {
            var result = new List<Region>();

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

                if (info.State == MemCommit &&
                    (info.Protect & PageGuard) == 0 &&
                    IsReadable(info.Protect) &&
                    (info.Type == MemPrivate ||
                     info.Type == MemMapped ||
                     info.Type == MemImage) &&
                    info.RegionSize != 0 &&
                    info.RegionSize <= 0x400000000)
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

        private static void ScanRegion(
            RobloxMemory memory,
            Region region,
            Func<ulong, byte[], bool> callback)
        {
            ulong end = region.Base + region.Size;
            ulong address = region.Base;

            while (address < end)
            {
                int length = (int)Math.Min(
                    (ulong)ChunkSize,
                    end - address);

                if (memory.ReadBytes(
                    address,
                    length,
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
            int index)
        {
            ulong value = 0;

            for (int indexByte = 0;
                indexByte < 8;
                indexByte++)
            {
                value |=
                    (ulong)bytes[index + indexByte] <<
                    (indexByte * 8);
            }

            return value;
        }
    }
}
