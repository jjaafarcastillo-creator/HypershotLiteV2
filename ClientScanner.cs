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

        private struct ServiceMatch
        {
            public ulong Instance;
            public ulong DescriptorOffset;
            public ulong ChildrenOffset;
            public ulong Players;
            public ulong Workspace;
            public ulong NameOffset;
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
                "HypershotLite V2 client discovery v9");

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

                // Find exactly the DataModel short string record.
                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            FindDataModelMetadata(
                                memory,
                                address,
                                bytes,
                                descriptors);

                            return descriptors.Count < 8;
                        });

                    if (descriptors.Count >= 8)
                        break;
                }

                ulong dataModelDescriptor = 0;

                foreach (ulong descriptor in descriptors)
                {
                    string text = memory.ReadString(
                        descriptor + 0x08);

                    output.AppendLine(
                        "Candidate 0x" +
                        descriptor.ToString("X") +
                        " class text: '" + text + "'");

                    if (text == "DataModel")
                    {
                        dataModelDescriptor = descriptor;
                        break;
                    }
                }

                if (dataModelDescriptor == 0)
                {
                    output.AppendLine(
                        "No validated DataModel metadata record.");

                    return output.ToString();
                }

                ulong inlineStringAddress =
                    dataModelDescriptor + 0x08;

                output.AppendLine(
                    "Verified DataModel metadata: 0x" +
                    dataModelDescriptor.ToString("X"));

                output.AppendLine(
                    "Inline name address: 0x" +
                    inlineStringAddress.ToString("X"));

                ulong descriptorVtable =
                    memory.Pointer(dataModelDescriptor);

                output.AppendLine(
                    "Descriptor vtable: 0x" +
                    descriptorVtable.ToString("X"));

                /*
                   IMPORTANT:
                   Reflection descriptors can have an intermediate abstract
                   type descriptor before the concrete DataModel descriptor.
                   A live instance does not necessarily store the descriptor
                   we initially found. Track BOTH class descriptor pointers
                   and inline string metadata references.

                   For every pointer to descriptor+8, collected from all
                   committed memory, test descriptor base candidates in a
                   nearby metadata window rather than assuming that the
                   caller's location itself is the instance descriptor.
                */
                var graphAnchors = new HashSet<ulong>();
                var anchorLocations = new List<ulong>();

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

                                bool pointsAtName =
                                    value == inlineStringAddress;

                                bool pointsAtRecord =
                                    value == dataModelDescriptor;

                                if (!pointsAtName && !pointsAtRecord)
                                    continue;

                                ulong location =
                                    address + (ulong)index;

                                anchorLocations.Add(location);

                                // Include the descriptor itself. The code
                                // that consumed this pointer may refer to an
                                // adjacent structure too.
                                Add16ByteNeighborhood(
                                    graphAnchors,
                                    dataModelDescriptor);

                                if (pointsAtName)
                                {
                                    // A common string-ref metadata layout is
                                    // metadata+8 == inline string address.
                                    ulong candidate =
                                        location - 0x08;

                                    Add16ByteNeighborhood(
                                        graphAnchors,
                                        candidate);
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Metadata anchor pointer locations: " +
                    anchorLocations.Count);

                output.AppendLine(
                    "Potential descriptor anchors: " +
                    graphAnchors.Count);

                int graphHits = 0;
                var possibleInstances = new HashSet<ulong>();

                // Find live object references to any candidate anchor.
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

                                if (!graphAnchors.Contains(value))
                                    continue;

                                graphHits++;

                                ulong location =
                                    address + (ulong)index;

                                // Try object-start relationships using the
                                // reference as a presumed class-descriptor
                                // field. Save object+offset as validation
                                // context later.
                                for (ulong offset = 0x08;
                                    offset <= 0x40;
                                    offset += 8)
                                {
                                    if (location >= offset)
                                    {
                                        possibleInstances.Add(
                                            location - offset);
                                    }
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Potential object-reference hits: " + graphHits);

                output.AppendLine(
                    "Potential object instances: " +
                    possibleInstances.Count);

                /*
                   The main mistake of V8 was treating service descriptors
                   as if they equal DataModel's metadata. Here each child
                   descriptor is recognized only by reading its inline name,
                   not comparing it to the DataModel descriptor itself.
                */
                var matches = new List<ServiceMatch>();
                int inspected = 0;

                foreach (ulong instance in possibleInstances)
                {
                    if (matches.Count >= 10)
                        break;

                    for (ulong descriptorOffset = 0x08;
                        descriptorOffset <= 0x40;
                        descriptorOffset += 8)
                    {
                        inspected++;

                        if (!HasDataModelDescriptor(
                            memory,
                            instance,
                            descriptorOffset,
                            dataModelDescriptor,
                            inlineStringAddress,
                            graphAnchors))
                            continue;

                        // Validate DataModel service children as a profile.
                        if (!TryServiceGraph(
                            memory,
                            instance,
                            descriptorOffset,
                            out ulong players,
                            out ulong workspace,
                            out ulong childrenOffset))
                            continue;

                        matches.Add(new ServiceMatch
                        {
                            Instance = instance,
                            DescriptorOffset = descriptorOffset,
                            ChildrenOffset = childrenOffset,
                            Players = players,
                            Workspace = workspace,
                            NameOffset = DiscoverNameOffset(
                                memory,
                                instance)
                        });

                        break;
                    }
                }

                output.AppendLine(
                    "Profile validation attempts: " + inspected);

                output.AppendLine();

                if (matches.Count != 0)
                {
                    ServiceMatch result = matches[0];

                    output.AppendLine("DISCOVERY: SUCCESS");

                    PrintMatch(
                        result,
                        output);
                }
                else
                {
                    output.AppendLine(
                        "Direct pointer graph not complete.");
                    output.AppendLine(
                        "Starting generic DataModel heap heuristic...");

                    /*
                       Generic heap-instance heuristic:
                       search private committed regions for a candidate's
                       children-holder + begin/end vector values directly.
                       For each plausible holder+pair list, find the
                       Players/Workspace pair through live inline names.
                    */
                    ulong foundModel = 0;
                    ulong foundDescriptorOffset = 0;
                    ulong foundChildrenOffset = 0;
                    ulong foundPlayers = 0;
                    ulong foundWorkspace = 0;

                    int fallbackChecks = 0;

                    foreach (Region region in regions)
                    {
                        // Focus on private heap for live instances.
                        ScanRegion(
                            memory,
                            region,
                            (address, bytes) =>
                            {
                                for (int index = 0x08;
                                    index <= 0x40;
                                    index += 8)
                                {
                                    if (index + 0xD0 >= bytes.Length)
                                        break;

                                    ulong possibleInstance =
                                        address + (ulong)index;

                                    ulong descriptor =
                                        memory.Pointer(
                                            possibleInstance);

                                    if (!RobloxMemory.ValidPointer(
                                        descriptor))
                                        continue;

                                    string name =
                                        memory.ReadString(
                                            descriptor + 0x08);

                                    if (name != "DataModel")
                                        continue;

                                    fallbackChecks++;

                                    if (TryServiceGraph(
                                        memory,
                                        possibleInstance,
                                        0,
                                        out ulong players,
                                        out ulong workspace,
                                        out ulong childrenOffset))
                                    {
                                        foundModel = possibleInstance;
                                        foundDescriptorOffset = 0;
                                        foundPlayers = players;
                                        foundWorkspace = workspace;
                                        foundChildrenOffset =
                                            childrenOffset;
                                        return false;
                                    }
                                }

                                return true;
                            });

                        if (foundModel != 0)
                            break;
                    }

                    output.AppendLine(
                        "Fallback object attempts: " +
                        fallbackChecks);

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
                }

                // Print limited metadata evidence if discovery needs
                // a code-level profile/signature update next.
                if (output.ToString().IndexOf(
                    "DISCOVERY: SUCCESS") < 0)
                {
                    output.AppendLine();
                    output.AppendLine(
                        "No validated DataModel yet. Send these last lines.");
                    output.AppendLine(
                        "Static DataModel descriptor RVA is not the model.");

                    for (int index = 0;
                        index < Math.Min(
                            8,
                            anchorLocations.Count);
                        index++)
                    {
                        ulong location = anchorLocations[index];
                        output.AppendLine(
                            "Metadata location[" + index + "]: 0x" +
                            location.ToString("X"));

                        if (location >= 0x20 &&
                            memory.ReadBytes(
                                location - 0x18,
                                0x60,
                                out byte[] nearby))
                        {
                            output.AppendLine(
                                BitConverter.ToString(nearby));
                        }
                    }

                    output.AppendLine(
                        "RESULT: Need direct instance/profile pointer probe, " +
                        "not another string-layout change.");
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

        private static void PrintMatch(
            ServiceMatch result,
            StringBuilder output)
        {
            output.AppendLine(
                "DataModel: 0x" +
                result.Instance.ToString("X"));

            output.AppendLine(
                "ClassDescriptor offset: 0x" +
                result.DescriptorOffset.ToString("X"));

            output.AppendLine(
                "Children offset: 0x" +
                result.ChildrenOffset.ToString("X"));

            output.AppendLine(
                "Name offset: 0x" +
                result.NameOffset.ToString("X"));

            output.AppendLine(
                "Players: 0x" +
                result.Players.ToString("X"));

            output.AppendLine(
                "Workspace: 0x" +
                result.Workspace.ToString("X"));
        }

        private static bool HasDataModelDescriptor(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset,
            ulong descriptor,
            ulong inlineNameAddress,
            HashSet<ulong> anchors)
        {
            ulong value = memory.Pointer(
                instance + descriptorOffset);

            if (value == descriptor ||
                value == inlineNameAddress ||
                anchors.Contains(value))
            {
                string text = ClassNameAt(
                    memory,
                    instance,
                    descriptorOffset);

                if (text == "DataModel")
                    return true;
            }

            return false;
        }

        private static bool TryServiceGraph(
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
                offset <= 0xD8;
                offset += 8)
            {
                ulong holder = memory.Pointer(
                    model + offset);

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

        private static string ClassNameAt(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            string inline = memory.ReadString(
                descriptor + 0x08);

            if (inline.Length != 0)
                return inline;

            // Optional support for a pointer-to-string layout.
            ulong namePointer = memory.Pointer(
                descriptor + 0x08);

            return memory.ReadString(namePointer);
        }

        private static ulong DiscoverNameOffset(
            RobloxMemory memory,
            ulong instance)
        {
            for (ulong offset = 0x50;
                offset <= 0x120;
                offset += 8)
            {
                ulong location = memory.Pointer(
                    instance + offset);

                string text = memory.ReadString(location);

                if (text == "Game" ||
                    text == "DataModel" ||
                    text == "Players" ||
                    text == "Workspace" ||
                    text.StartsWith("game."))
                    return offset;
            }

            return 0;
        }

        private static void Add16ByteNeighborhood(
            HashSet<ulong> values,
            ulong address)
        {
            if (address >= 0x10)
            {
                for (int offset = -0x10;
                    offset <= 0x10;
                    offset += 8)
                {
                    ulong possible =
                        (ulong)((long)address + offset);

                    if (RobloxMemory.ValidPointer(possible))
                        values.Add(possible);
                }
            }
        }

        private static void FindDataModelMetadata(
            RobloxMemory memory,
            ulong baseAddress,
            byte[] bytes,
            HashSet<ulong> descriptors)
        {
            byte[] name = Encoding.ASCII.GetBytes(
                "DataModel");

            for (int start = 0;
                start + name.Length <= bytes.Length;
                start++)
            {
                bool match = true;

                for (int index = 0;
                    index < name.Length;
                    index++)
                {
                    if (bytes[start + index] != name[index])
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

            for (int i = 0; i < 8; i++)
                value |= (ulong)bytes[index + i] << (i * 8);

            return value;
        }
    }
}
