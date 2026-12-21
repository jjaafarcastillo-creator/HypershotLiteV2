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
                "HypershotLite V2 client discovery v10");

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
                }

                ulong dataModelDescriptor = 0;

                foreach (ulong candidate in descriptors)
                {
                    if (ReadClassName(
                        memory,
                        candidate) == "DataModel")
                    {
                        dataModelDescriptor = candidate;
                        break;
                    }
                }

                output.AppendLine(
                    "Validated DataModel descriptor: 0x" +
                    dataModelDescriptor.ToString("X"));

                if (dataModelDescriptor == 0)
                {
                    output.AppendLine(
                        "No validated class descriptor/string metadata.");

                    return output.ToString();
                }

                /*
                   Inspect all valid string-like fields in the descriptor.
                   Each is an actual pointer, not an invented relative offset.
                */
                var classNameRecords = new List<ulong>();

                for (ulong offset = 0x08;
                    offset <= 0x50;
                    offset += 8)
                {
                    ulong pointer = memory.Pointer(
                        dataModelDescriptor + offset);

                    if (!RobloxMemory.ValidPointer(pointer))
                        continue;

                    string text = memory.ReadString(pointer);

                    if (text.Length == 0)
                        continue;

                    output.AppendLine(
                        "Descriptor+" + offset.ToString("X") +
                        " -> string at 0x" +
                        pointer.ToString("X") +
                        " = '" + text + "'");

                    if (text == "DataModel")
                        classNameRecords.Add(pointer);
                }

                /*
                   An Instance might have class descriptor with valid type
                   metadata at +0x08 or at +0x18/+0x20. Generic graph search:

                   For any potential instance pointer, inspect every reasonable
                   ClassDescriptor slot and read its type name from all
                   possible pointer-name fields.
                */
                var typeNameAddresses = new HashSet<ulong>();

                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            for (int index = 0;
                                index + 8 <= bytes.Length;
                                index += 8)
                            {
                                ulong value = ReadUInt64(
                                    bytes,
                                    index);

                                if (value == dataModelDescriptor ||
                                    classNameRecords.Contains(value))
                                {
                                    typeNameAddresses.Add(
                                        address + (ulong)index);
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Class metadata reference locations: " +
                    typeNameAddresses.Count);

                /*
                   Scan all heap-sized candidate object records. Require two
                   independent indicators:
                     1) a valid ClassDescriptor-like record that names
                        DataModel,
                     2) a children vector containing Players and Workspace.
                   Then output the entire discovered profile, even if name
                   resolution is unresolved.
                */
                var testedInstances = new HashSet<ulong>();
                int validClassNames = 0;
                int serviceGraphMatches = 0;
                ulong bestModel = 0;
                ulong bestDescriptorOffset = 0;
                ulong bestChildrenOffset = 0;
                ulong bestPlayers = 0;
                ulong bestWorkspace = 0;

                /*
                   Discover instance candidates from each metadata reference.
                   Object starts need not point straight at descriptor itself;
                   also scan memory for nearby 8-byte descriptor slots.
                */
                foreach (ulong reference in typeNameAddresses)
                {
                    for (ulong instanceOffset = 0x08;
                        instanceOffset <= 0x80;
                        instanceOffset += 8)
                    {
                        if (reference < instanceOffset)
                            continue;

                        ulong possible = reference - instanceOffset;

                        if (!RobloxMemory.ValidPointer(possible))
                            continue;

                        if (!testedInstances.Add(possible))
                            continue;
                    }
                }

                output.AppendLine(
                    "Object candidates from metadata: " +
                    testedInstances.Count);

                foreach (ulong instance in testedInstances)
                {
                    for (ulong descriptorOffset = 0x08;
                        descriptorOffset <= 0x80;
                        descriptorOffset += 8)
                    {
                        ulong descriptor = memory.Pointer(
                            instance + descriptorOffset);

                        if (!RobloxMemory.ValidPointer(descriptor))
                            continue;

                        string className = ReadClassName(
                            memory,
                            descriptor);

                        if (className != "DataModel")
                            continue;

                        validClassNames++;

                        if (!FindServices(
                            memory,
                            instance,
                            descriptorOffset,
                            out ulong players,
                            out ulong workspace,
                            out ulong childrenOffset))
                            continue;

                        bestModel = instance;
                        bestDescriptorOffset = descriptorOffset;
                        bestPlayers = players;
                        bestWorkspace = workspace;
                        bestChildrenOffset = childrenOffset;
                        serviceGraphMatches++;
                        break;
                    }

                    if (bestModel != 0)
                        break;
                }

                output.AppendLine(
                    "DataModel class-name matches: " +
                    validClassNames);

                output.AppendLine(
                    "Service graph matches: " +
                    serviceGraphMatches);

                if (bestModel != 0)
                {
                    output.AppendLine();
                    output.AppendLine("DISCOVERY: SUCCESS");
                    output.AppendLine(
                        "DataModel: 0x" + bestModel.ToString("X"));
                    output.AppendLine(
                        "ClassDescriptor offset: 0x" +
                        bestDescriptorOffset.ToString("X"));
                    output.AppendLine(
                        "Children offset: 0x" +
                        bestChildrenOffset.ToString("X"));
                    output.AppendLine(
                        "Players: 0x" + bestPlayers.ToString("X"));
                    output.AppendLine(
                        "Workspace: 0x" + bestWorkspace.ToString("X"));
                    output.AppendLine("USE THIS PROFILE IN LIVE READER NEXT");
                }
                else
                {
                    output.AppendLine();
                    output.AppendLine(
                        "No complete DataModel profile validated.");
                    output.AppendLine(
                        "Next phase: direct heap-instance metadata table " +
                        "or Luau fallback if desired.");
                }
            }
            catch (Exception error)
            {
                output.AppendLine("Scanner exception: " + error);
            }
            finally
            {
                NativeMethods.CloseHandle(process);
            }

            return output.ToString();
        }

        private static string ReadClassName(
            RobloxMemory memory,
            ulong descriptor)
        {
            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            // Entire record could itself be a name-bearing ClassDescriptor.
            // Search each pointer field first; this is different from blindly
            // treating descriptor+8 as another entire std::string.
            for (ulong offset = 0x08;
                offset <= 0x50;
                offset += 8)
            {
                ulong record = memory.Pointer(
                    descriptor + offset);

                if (!RobloxMemory.ValidPointer(record))
                    continue;

                string text = memory.ReadString(record);

                if (text == "DataModel" ||
                    text == "Players" ||
                    text == "Workspace")
                    return text;
            }

            // Known short string object at descriptor+8 fallback.
            string inline = memory.ReadString(descriptor + 0x08);

            if (inline.Length != 0)
                return inline;

            return "";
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

                ulong playersCandidate = 0;
                ulong workspaceCandidate = 0;

                for (ulong index = 0;
                    index < count;
                    index++)
                {
                    ulong child = memory.Pointer(
                        begin + index * 0x10);

                    if (!RobloxMemory.ValidPointer(child))
                        continue;

                    ulong descriptor = memory.Pointer(
                        child + descriptorOffset);

                    string className = ReadClassName(
                        memory,
                        descriptor);

                    if (className == "Players")
                        playersCandidate = child;
                    else if (className == "Workspace")
                        workspaceCandidate = child;
                }

                if (playersCandidate != 0 &&
                    workspaceCandidate != 0)
                {
                    players = playersCandidate;
                    workspace = workspaceCandidate;
                    childrenOffset = offset;
                    return true;
                }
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

                // Accept a name record whose inline text is at +0x08.
                if (memory.ReadString(
                    descriptor + 0x08) == "DataModel")
                {
                    descriptors.Add(descriptor);
                }
            }
        }

        private static bool IsReadable(uint protection)
        {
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

                if (info.State == MemCommit &&
                    (info.Protect & PageGuard) == 0 &&
                    IsReadable(info.Protect) &&
                    (info.Type == MemPrivate ||
                     info.Type == MemMapped ||
                     info.Type == MemImage) &&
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

            for (int i = 0; i < 8; i++)
                value |= (ulong)bytes[index + i] << (i * 8);

            return value;
        }
    }
}
