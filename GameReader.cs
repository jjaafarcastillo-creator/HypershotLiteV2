using System;
using System.Collections.Generic;

namespace HypershotLite
{
    public static class ClientOffsets
    {
        public const ulong Children = 0x70;
        public const ulong Name = 0x88;
        public const ulong ClassDescriptor = 0x18;
        public const ulong DescriptorName = 0x08;

        public const ulong LocalPlayer = 0x128;
        public const ulong Character = 0x348;
        public const ulong Team = 0x108;

        public const ulong Primitive = 0x150;
        public const ulong Position = 0x12C;

        public const ulong Health = 0x19C;
        public const ulong MaximumHealth = 0x1BC;

        public const ulong CameraMatrix = 0x100;
        public const ulong CameraPosition = 0x124;
        public const ulong CameraFov = 0x160;
    }

    public sealed class GameReader
    {
        private readonly RobloxMemory memory;

        public ulong DataModel { get; private set; }
        public ulong Players { get; private set; }
        public ulong Workspace { get; private set; }
        public ulong LocalPlayer { get; private set; }

        public string ProfileDescription { get; private set; } = "";
        public string Error { get; private set; } = "";

        // Public profile candidates only. These are not universal constants.
        private static readonly ulong[] VisualEngineCandidates =
        {
            0x67D7F60,
            0x68C8EA0,
            0x6CD8BD0,
            0x6D8D5E0,
            0x74C2AA8,
            0x77459C8,
            0x76A9978,
            0x7854F28
        };

        private static readonly (ulong First, ulong Second)[] Chains =
        {
            (0x700, 0x1C0),
            (0x700, 0x1B8),
            (0x710, 0x1C0)
        };

        public GameReader(RobloxMemory memory)
        {
            this.memory = memory;
        }

        public bool Attach()
        {
            Error = "";
            DataModel = 0;

            foreach (ulong candidate in VisualEngineCandidates)
            {
                ulong visualEngine = memory.Pointer(
                    memory.ImageBase + candidate);

                if (!RobloxMemory.ValidPointer(visualEngine))
                    continue;

                foreach (var chain in Chains)
                {
                    try
                    {
                        ulong fakeDataModel = memory.Pointer(
                            visualEngine + chain.First);

                        ulong model = memory.Pointer(
                            fakeDataModel + chain.Second);

                        if (!ValidDataModel(model))
                            continue;

                        DataModel = model;

                        ProfileDescription =
                            "VisualEngine+0x" +
                            candidate.ToString("X") +
                            " -> 0x" +
                            chain.First.ToString("X") +
                            " -> 0x" +
                            chain.Second.ToString("X");

                        break;
                    }
                    catch
                    {
                    }
                }

                if (DataModel != 0)
                    break;
            }

            if (DataModel == 0)
            {
                Error =
                    "No known DataModel profile matched this Roblox build. " +
                    "Update is required; no memory was written.";

                return false;
            }

            Players = FindClass(DataModel, "Players");
            Workspace = FindClass(DataModel, "Workspace");

            if (Players == 0 || Workspace == 0)
            {
                Error = "Found DataModel, but Players/Workspace validation failed.";
                return false;
            }

            LocalPlayer = memory.Pointer(
                Players + ClientOffsets.LocalPlayer);

            if (!RobloxMemory.ValidPointer(LocalPlayer))
            {
                List<ulong> allPlayers = Children(Players);

                if (allPlayers.Count != 0)
                    LocalPlayer = allPlayers[0];
            }

            Error = "";
            return true;
        }

        private bool ValidDataModel(ulong instance)
        {
            if (!RobloxMemory.ValidPointer(instance))
                return false;

            if (ClassName(instance) != "DataModel")
                return false;

            return FindClass(instance, "Players") != 0 &&
                   FindClass(instance, "Workspace") != 0;
        }

        public string Name(ulong instance)
        {
            return memory.ReadString(
                memory.Pointer(instance + ClientOffsets.Name));
        }

        public string ClassName(ulong instance)
        {
            ulong descriptor = memory.Pointer(
                instance + ClientOffsets.ClassDescriptor);

            return memory.ReadString(
                memory.Pointer(
                    descriptor + ClientOffsets.DescriptorName));
        }

        public List<ulong> Children(ulong instance)
        {
            var result = new List<ulong>();

            if (!RobloxMemory.ValidPointer(instance))
                return result;

            ulong container = memory.Pointer(
                instance + ClientOffsets.Children);

            if (!RobloxMemory.ValidPointer(container))
                return result;

            ulong current = memory.Pointer(container);
            ulong end = memory.Pointer(container + 8);

            if (!RobloxMemory.ValidPointer(current) ||
                end <= current)
                return result;

            ulong count = (end - current) / 0x10;

            if (count == 0 || count > 512)
                return result;

            for (ulong index = 0; index < count; index++)
            {
                ulong child = memory.Pointer(
                    current + index * 0x10);

                if (RobloxMemory.ValidPointer(child))
                    result.Add(child);
            }

            return result;
        }

        public ulong FindClass(ulong parent, string className)
        {
            foreach (ulong child in Children(parent))
            {
                if (ClassName(child) == className)
                    return child;
            }

            return 0;
        }

        public ulong FindName(ulong parent, string name)
        {
            foreach (ulong child in Children(parent))
            {
                if (Name(child) == name)
                    return child;
            }

            return 0;
        }

        public int PlayerCount()
        {
            if (!RobloxMemory.ValidPointer(Players))
                return 0;

            return Children(Players).Count;
        }

        public string LocalPlayerName()
        {
            return RobloxMemory.ValidPointer(LocalPlayer)
                ? Name(LocalPlayer)
                : "(unknown)";
        }

        public string DiagnosticSummary()
        {
            if (!string.IsNullOrEmpty(Error))
                return Error;

            return
                "Roblox version: " + memory.Version +
                "\nProfile: " + ProfileDescription +
                "\nPlayers found: " + PlayerCount() +
                "\nLocal player: " + LocalPlayerName();
        }
    }
}
