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

        private sealed class PointerTarget
        {
            public string Label;
            public ulong Value;
            public int ExactMatches;
            public int MaskedMatches;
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
                "HypershotLite V2 client discovery v6");

            output.AppendLine(
                "Roblox version: " + memory.Version);

            output.AppendLine(
                "Roblox image base: 0x" +
                memory.ImageBase.ToString("X"));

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

                output.AppendLine(
                    "Readable committed regions: " +
                    regions.Count);

                var descriptors = new HashSet<ulong>();
                long descriptorsBytesScanned = 0;

                foreach (Region region in regions)
                {
                    ScanRegion(
                        memory,
                        region,
                        (address, bytes) =>
                        {
                            descriptorsBytesScanned +=
                                bytes.LongLength;

                            FindDataModelDescriptors(
                                memory,
                                address,
                                bytes,
                                descriptors);

                            return descriptors.Count < 20;
                        });
                }

                output.AppendLine(
                    "Bytes scanned for descriptors: " +
                    descriptorsBytesScanned);

                output.AppendLine(
                    "Candidate descriptors: " +
                    descriptors.Count);

                if (descriptors.Count == 0)
                {
                    output.AppendLine(
                        "No exact DataModel descriptor string found.");

                    return output.ToString();
                }

                var targets = new List<PointerTarget>();

                foreach (ulong descriptor in descriptors)
                {
                    ulong vtable = memory.Pointer(descriptor);

                    output.AppendLine();

                    output.AppendLine(
                        "DataModel descriptor: 0x" +
                        descriptor.ToString("X"));

                    output.AppendLine(
                        "Descriptor vtable: 0x" +
                        vtable.ToString("X"));

                    if (vtable >= memory.ImageBase)
                    {
                        output.AppendLine(
                            "Descriptor vtable module RVA: 0x" +
                            (vtable - memory.ImageBase)
                            .ToString("X"));
                    }

                    if (memory.ReadBytes(
                        descriptor,
                        0x50,
                        out byte[] descriptorBytes))
                    {
                        output.AppendLine(
                            "Descriptor bytes: " +
                            BitConverter.ToString(
                                descriptorBytes));
                    }

                    targets.Add(new PointerTarget
                    {
                        Label = "DESCRIPTOR",
                        Value = descriptor
                    });

                    targets.Add(new PointerTarget
                    {
                        Label = "DESCRIPTOR_VTABLE",
                        Value = vtable
                    });

                    targets.Add(new PointerTarget
                    {
                        Label = "INLINE_NAME_ADDRESS",
                        Value = descriptor + 0x08
                    });
                }

                var descriptorReferences =
                    new List<ulong>();

                var maskedReferences =
                    new List<ulong>();

                const int storedReferenceLimit = 60;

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

                                foreach (PointerTarget target
                                    in targets)
                                {
                                    if (value == target.Value)
                                    {
                                        target.ExactMatches++;

                                        if (target.Label ==
                                            "DESCRIPTOR" &&
                                            descriptorReferences.Count <
                                            storedReferenceLimit)
                                        {
                                            descriptorReferences.Add(
                                                location);
                                        }
                                    }

                                    const ulong pointerMask =
                                        0x0000FFFFFFFFFFFF;

                                    if ((value & pointerMask) ==
                                        (target.Value & pointerMask) &&
                                        value != target.Value)
                                    {
                                        target.MaskedMatches++;

                                        if (target.Label ==
                                            "DESCRIPTOR" &&
                                            maskedReferences.Count <
                                            storedReferenceLimit)
                                        {
                                            maskedReferences.Add(
                                                location);
                                        }
                                    }
                                }
                            }

                            return true;
                        });
                }

                output.AppendLine();
                output.AppendLine("=== Pointer-reference results ===");

                foreach (PointerTarget target in targets)
                {
                    output.AppendLine(
                        target.Label +
                        " 0x" +
                        target.Value.ToString("X") +
                        ": exact=" +
                        target.ExactMatches +
                        ", high-bit-masked=" +
                        target.MaskedMatches);
                }

                output.AppendLine();
                output.AppendLine(
                    "Direct descriptor reference samples:");

                foreach (ulong reference
                    in descriptorReferences)
                {
                    output.AppendLine(
                        "  reference @ 0x" +
                        reference.ToString("X"));

                    if (reference >= 0x40 &&
                        memory.ReadBytes(
                            reference - 0x40,
                            0xA0,
                            out byte[] nearby))
                    {
                        output.AppendLine(
                            "  bytes: " +
                            BitConverter.ToString(nearby));
                    }
                }

                output.AppendLine();
                output.AppendLine(
                    "Masked/tagged descriptor reference samples:");

                foreach (ulong reference in maskedReferences)
                {
                    output.AppendLine(
                        "  masked @ 0x" +
                        reference.ToString("X"));
                }

                output.AppendLine();
                output.AppendLine(
                    "=== Object-profile validation ===");

                ulong model = 0;
                ulong modelDescriptorOffset = 0;
                ulong players = 0;
                ulong workspace = 0;
                ulong childrenOffset = 0;

                foreach (ulong reference
                    in descriptorReferences)
                {
                    for (ulong offset = 0x08;
                        offset <= 0x40;
                        offset += 8)
                    {
                        if (reference < offset)
                            continue;

                        ulong candidate = reference - offset;

                        if (!RobloxMemory.ValidPointer(
                            candidate))
                            continue;

                        string className = ClassNameUsing(
                            memory,
                            candidate,
                            offset);

                        if (className != "DataModel")
                            continue;

                        output.AppendLine(
                            "Instance-like address: 0x" +
                            candidate.ToString("X") +
                            " with descriptor offset 0x" +
                            offset.ToString("X"));

                        if (!FindServices(
                            memory,
                            candidate,
                            offset,
                            out players,
                            out workspace,
                            out childrenOffset))
                            continue;

                        model = candidate;
                        modelDescriptorOffset = offset;
                        break;
                    }

                    if (model != 0)
                        break;
                }

                if (model != 0)
                {
                    output.AppendLine("DISCOVERY: SUCCESS");

                    output.AppendLine(
                        "DataModel: 0x" + model.ToString("X"));

                    output.AppendLine(
                        "ClassDescriptor offset: 0x" +
                        modelDescriptorOffset.ToString("X"));

                    output.AppendLine(
                        "Players: 0x" + players.ToString("X"));

                    output.AppendLine(
                        "Workspace: 0x" +
                        workspace.ToString("X"));

                    output.AppendLine(
                        "Children offset: 0x" +
                        childrenOffset.ToString("X"));

                    output.AppendLine(
                        "Players children: " +
                        CountChildren(
                            memory,
                            players,
                            childrenOffset));
                }
                else if (descriptorReferences.Count == 0)
                {
                    output.AppendLine(
                        "No direct descriptor references. " +
                        "This is a pointer-layout probe result, " +
                        "not a Roblox access failure.");
                }
                else
                {
                    output.AppendLine(
                        "Descriptor references exist, but no " +
                        "complete DataModel/service graph was " +
                        "validated yet.");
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

        private static string ClassNameUsing(
            RobloxMemory memory,
            ulong instance,
            ulong descriptorOffset)
        {
            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            ulong name = memory.Pointer(
                descriptor + 0x08);

            return memory.ReadString(name);
        }

        private static bool FindServices(
            RobloxMemory memory,
            ulong model,
            ulong descriptorOffset,
            out ulong players,
            out ulong workspace,
            out ulong foundChildrenOffset)
        {
            players = 0;
            workspace = 0;
            foundChildrenOffset = 0;

            for (ulong offset = 0x20;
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

                    string className = ClassNameUsing(
                        memory,
                        child,
                        descriptorOffset);

                    if (className == "Players")
                        possiblePlayers = child;
                    else if (className == "Workspace")
                        possibleWorkspace = child;
                }

                if (possiblePlayers != 0 &&
                    possibleWorkspace != 0)
                {
                    players = possiblePlayers;
                    workspace = possibleWorkspace;
                    foundChildrenOffset = offset;
                    return true;
                }
            }

            return false;
        }

        private static int CountChildren(
            RobloxMemory memory,
            ulong instance,
            ulong offset)
        {
            ulong holder = memory.Pointer(
                instance + offset);

            ulong begin = memory.Pointer(holder);
            ulong end = memory.Pointer(holder + 8);

            if (!RobloxMemory.ValidPointer(begin) ||
                end <= begin)
                return 0;

            ulong count = (end - begin) / 0x10;

            return count <= 512 ? (int)count : 0;
        }

        private static void FindDataModelDescriptors(
            RobloxMemory memory,
            ulong baseAddress,
            byte[] bytes,
            HashSet<ulong> descriptors)
        {
            byte[] needle =
                Encoding.ASCII.GetBytes("DataModel");

            for (int index = 0;
                index + needle.Length <= bytes.Length;
                index++)
            {
                bool matches = true;

                for (int i = 0; i < needle.Length; i++)
                {
                    if (bytes[index + i] != needle[i])
                    {
                        matches = false;
                        break;
                    }
                }

                if (!matches)
                    continue;

                ulong textAddress =
                    baseAddress + (ulong)index;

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

                if (RobloxMemory.ValidPointer(descriptor))
                    descriptors.Add(descriptor);
            }
        }

        private static bool IsReadable(uint protection)
        {
            // Windows can append PAGE_NOCACHE, PAGE_WRITECOMBINE,
            // PAGE_TARGETS_* and other modifier flags. Compare the
            // base protection, not the entire DWORD.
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

        private static List<Region> ReadRegions(
            IntPtr process)
        {
            var regions = new List<Region>();

            ulong address = 0;
            int queries = 0;

            while (address < 0x00007FFFFFFFF000 &&
                   queries < 50000)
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

                ulong next =
                    info.BaseAddress + info.RegionSize;

                if (next <= address)
                    break;

                bool committed = info.State == MemCommit;

                bool guarded =
                    (info.Protect & PageGuard) != 0;

                bool usefulType =
                    info.Type == MemPrivate ||
                    info.Type == MemMapped ||
                    info.Type == MemImage;

                if (committed &&
                    usefulType &&
                    !guarded &&
                    IsReadable(info.Protect) &&
                    info.RegionSize != 0 &&
                    // Include larger committed regions this time.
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
            ulong result = 0;

            for (int i = 0; i < 8; i++)
            {
                result |=
                    (ulong)bytes[index + i] <<
                    (i * 8);
            }

            return result;
        }
    }
}
