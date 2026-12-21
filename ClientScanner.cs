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
                "HypershotLite V2 client discovery v8");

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
                    return output + "\r\nNo exact DataModel descriptor found.";

                ulong descriptor = 0;

                foreach (ulong possible in descriptors)
                {
                    string text = memory.ReadString(
                        possible + 0x08);

                    output.AppendLine(
                        "Candidate 0x" +
                        possible.ToString("X") +
                        " gives class text: '" +
                        text + "'");

                    if (text == "DataModel")
                        descriptor = possible;
                }

                if (descriptor == 0)
                    return output + "\r\nCandidate validation failed.";

                output.AppendLine(
                    "Verified DataModel descriptor: 0x" +
                    descriptor.ToString("X"));

                /*
                   Critical step:
                   DataModel's inherited class-name metadata can live in a
                   separate Reflection::ClassDescriptor metadata entry.
                   Search for actual object references to that descriptor.
                */
                var references = new List<ulong>();
                int maxStoredReferences = 500;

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

                                if (value == descriptor)
                                {
                                    references.Add(
                                        address + (ulong)index);

                                    if (references.Count >=
                                        maxStoredReferences)
                                        return false;
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Descriptor references: " + references.Count);

                /*
                   v8 also examines "DataModel" inline-string VA references.
                   If no descriptor reference is found, these pointers tell
                   me which metadata records point at the string buffer.
                */
                ulong inlineNameAddress = descriptor + 0x08;
                var stringReferences = new List<ulong>();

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

                                if (value == inlineNameAddress)
                                {
                                    stringReferences.Add(
                                        address + (ulong)index);

                                    if (stringReferences.Count >=
                                        maxStoredReferences)
                                        return false;
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine(
                    "Inline-name references: " +
                    stringReferences.Count);

                int shown = Math.Min(
                    30,
                    descriptor == 0
                        ? 0
                        : references.Count);

                for (int i = 0; i < shown; i++)
                {
                    ulong location = references[i];

                    output.AppendLine(
                        "Descriptor reference[" + i + "]: 0x" +
                        location.ToString("X"));

                    if (location >= 0x40 &&
                        memory.ReadBytes(
                            location - 0x40,
                            0x80,
                            out byte[] memoryAround))
                    {
                        output.AppendLine(
                            "Nearby: " +
                            BitConverter.ToString(memoryAround));
                    }
                }

                if (references.Count == 0)
                {
                    // Heap can be allocated after the initial scan.
                    // Also probe any 8-byte aligned pointer that refers
                    // directly to the inline name field.
                    namedReferences:
                    for (int i = 0;
                        i < Math.Min(stringReferences.Count, 30);
                        i++)
                    {
                        output.AppendLine(
                            "Inline-name pointer[" + i + "]: 0x" +
                            stringReferences[i].ToString("X"));
                    }
                }

                /*
                   Candidate instances will be tested with every likely
                   ClassDescriptor offset. The reader now handles inline
                   strings, so class validation no longer fails solely
                   because descriptor+8 contains a short inline string.
                */
                var possibleModels = new HashSet<ulong>();

                foreach (ulong reference in references)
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

                output.AppendLine(
                    "Possible object instances: " +
                    possibleModels.Count);

                ulong foundModel = 0;
                ulong foundDescriptorOffset = 0;
                ulong foundChildrenOffset = 0;
                ulong foundPlayers = 0;
                ulong foundWorkspace = 0;

                foreach (ulong instance in possibleModels)
                {
                    for (ulong descriptorOffset = 0x08;
                        descriptorOffset <= 0x80;
                        descriptorOffset += 8)
                    {
                        if (memory.Pointer(
                            instance + descriptorOffset) !=
                            descriptor)
                            continue;

                        string modelClass = ClassNameAt(
                            memory,
                            instance,
                            descriptorOffset);

                        if (modelClass != "DataModel")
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

                    if (foundModel != 0)
                        break;
                }

                if (foundModel != 0)
                {
                    output.AppendLine();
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
                    output.AppendLine();
                    output.AppendLine(
                        "No complete DataModel graph yet.");
                    output.AppendLine(
                        "If descriptor references remain zero, " +
                        "v9 will follow inline name pointer metadata.");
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

        private static string ClassNameAt(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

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

                if (possiblePlayers != 0 &&
                    possibleWorkspace != 0)
                {
                    players = possiblePlayers;
                    workspace = possibleWorkspace;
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
            byte[] name = Encoding.ASCII.GetBytes("DataModel");

            for (int start = 0;
                start + name.Length <= bytes.Length;
                start++)
            {
                bool match = true;

                for (int i = 0; i < name.Length; i++)
                {
                    if (bytes[start + i] != name[i])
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
                    out ulong capacity) ||
                    capacity != 15)
                    continue;

                if (!memory.Read(
                    textAddress + 0x18,
                    out ulong length) ||
                    length != 9)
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
