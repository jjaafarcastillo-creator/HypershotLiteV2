using System;
using System.Collections.Generic;

namespace HypershotLite
{
    public sealed class GameReader
    {
        private readonly RobloxMemory memory;

        private ulong nameOffset = 0x88;
        private ulong descriptorOffset = 0x18;
        private ulong descriptorNameOffset = 0x08;
        private bool inlineDescriptorName = true;

        public ulong DataModel { get; private set; }
        public ulong Players { get; private set; }
        public ulong Workspace { get; private set; }
        public ulong LocalPlayer { get; private set; }

        public string ProfileDescription { get; private set; } = "";
        public string Error { get; private set; } = "";

        public GameReader(RobloxMemory memory)
        {
            this.memory = memory;
        }

        public bool AttachDiscovered(
            ulong dataModel,
            ulong discoveredNameOffset,
            ulong discoveredDescriptorOffset,
            ulong discoveredDescriptorNameOffset,
            bool descriptorNameIsInline,
            ulong discoveredChildrenOffset)
        {
            Error = "";

            ulong oldNameOffset = nameOffset;
            ulong oldDescriptorOffset = descriptorOffset;
            ulong oldDescriptorNameOffset = descriptorNameOffset;
            bool oldInline = inlineDescriptorName;

            nameOffset = discoveredNameOffset;
            descriptorOffset = discoveredDescriptorOffset;
            descriptorNameOffset = discoveredDescriptorNameOffset;
            inlineDescriptorName = descriptorNameIsInline;

            try
            {
                if (!RobloxMemory.ValidPointer(dataModel) ||
                    ClassName(dataModel) != "DataModel")
                {
                    Error = "The discovered DataModel no longer validates.";
                    return false;
                }

                DataModel = dataModel;
                ChildrenOffset = discoveredChildrenOffset;

                Players = FindClass(dataModel, "Players");
                Workspace = FindClass(dataModel, "Workspace");

                if (Players == 0 || Workspace == 0)
                {
                    Error = "Players/Workspace were not found.";
                    return false;
                }

                LocalPlayer = memory.Pointer(
                    Players + 0x128);

                ProfileDescription =
                    "Name=0x" + nameOffset.ToString("X") +
                    ", ClassDescriptor=0x" +
                    descriptorOffset.ToString("X") +
                    ", DescriptorName=0x" +
                    descriptorNameOffset.ToString("X") +
                    ", inline=" + inlineDescriptorName +
                    ", Children=0x" +
                    discoveredChildrenOffset.ToString("X");

                return true;
            }
            catch (Exception error)
            {
                Error = error.Message;
                return false;
            }
        }

        public ulong ChildrenOffset { get; private set; } = 0x70;

        public bool Attach()
        {
            Error = "";

            // First try every filename/name descriptor offset, allowing
            // inline short strings as discovered by scanner v6.
            foreach (ulong possibleNameOffset in
                new ulong[] { 0x88, 0x90, 0x80, 0x78, 0x98, 0xA0 })
            {
                foreach (ulong possibleDescriptorOffset in
                    new ulong[] { 0x18, 0x10, 0x20, 0x08, 0x28 })
                {
                    nameOffset = possibleNameOffset;
                    descriptorOffset = possibleDescriptorOffset;
                    descriptorNameOffset = 0x08;

                    // Try inline short strings first.
                    inlineDescriptorName = true;

                    ulong[] candidates =
                    {
                        0x67D7F60, 0x68C8EA0, 0x6CD8BD0, 0x6D8D5E0,
                        0x74C2AA8, 0x77459C8, 0x76A9978, 0x7854F28,
                        0x817F5B0, 0x7D7D520, 0x87316A8
                    };

                    foreach (ulong candidate in candidates)
                    {
                        ulong visualEngine = memory.Pointer(
                            memory.ImageBase + candidate);

                        if (!RobloxMemory.ValidPointer(visualEngine))
                            continue;

                        foreach (var chain in new (ulong, ulong)[]
                        {
                            (0x700, 0x1C0),
                            (0x700, 0x1B8),
                            (0x710, 0x1C0),
                            (0x708, 0x1C0)
                        })
                        {
                            ulong fake = memory.Pointer(
                                visualEngine + chain.Item1);

                            ulong model = memory.Pointer(
                                fake + chain.Item2);

                            if (TryModel(model))
                            {
                                ProfileDescription =
                                    "VisualEngine RVA 0x" +
                                    candidate.ToString("X") +
                                    ", chain 0x" +
                                    chain.Item1.ToString("X") +
                                    " -> 0x" +
                                    chain.Item2.ToString("X") +
                                    ", Name=0x" +
                                    nameOffset.ToString("X");

                                return true;
                            }
                        }
                    }

                    // Also support older pointer-to-C-string profiles.
                    inlineDescriptorName = false;

                    foreach (ulong candidate in
                        new ulong[] { 0x7854F28, 0x76A9978 })
                    {
                        ulong visualEngine = memory.Pointer(
                            memory.ImageBase + candidate);

                        ulong fake = memory.Pointer(
                            visualEngine + 0x700);

                        ulong model = memory.Pointer(fake + 0x1C0);

                        if (TryModel(model))
                            return true;
                    }
                }
            }

            Error =
                "The old static profiles did not match. " +
                "Use the discovery scanner to find the live DataModel.";

            return false;
        }

        private bool TryModel(ulong model)
        {
            if (!RobloxMemory.ValidPointer(model) ||
                ClassName(model) != "DataModel")
                return false;

            for (ulong offset = 0x50;
                offset <= 0xB0;
                offset += 8)
            {
                ulong holder = memory.Pointer(model + offset);

                if (!RobloxMemory.ValidPointer(holder))
                    continue;

                ulong begin = memory.Pointer(holder);
                ulong end = memory.Pointer(holder + 8);

                if (!RobloxMemory.ValidPointer(begin) ||
                    end < begin ||
                    (end - begin) % 0x10 != 0)
                    continue;

                ulong count = (end - begin) / 0x10;

                if (count < 3 || count > 100)
                    continue;

                ulong players = 0;
                ulong workspace = 0;

                for (ulong index = 0; index < count; index++)
                {
                    ulong child = memory.Pointer(
                        begin + index * 0x10);

                    if (!RobloxMemory.ValidPointer(child))
                        continue;

                    string type = ClassName(child);

                    if (type == "Players")
                        players = child;
                    else if (type == "Workspace")
                        workspace = child;
                }

                if (players == 0 || workspace == 0)
                    continue;

                DataModel = model;
                Players = players;
                Workspace = workspace;
                ChildrenOffset = offset;

                LocalPlayer = memory.Pointer(
                    Players + 0x128);

                return true;
            }

            return false;
        }

        public string Name(ulong instance)
        {
            ulong address = memory.Pointer(
                instance + nameOffset);

            return memory.ReadString(address);
        }

        public string ClassName(ulong instance)
        {
            if (!RobloxMemory.ValidPointer(instance))
                return "";

            ulong descriptor = memory.Pointer(
                instance + descriptorOffset);

            if (!RobloxMemory.ValidPointer(descriptor))
                return "";

            ulong stringLocation =
                descriptor + descriptorNameOffset;

            if (inlineDescriptorName)
                return memory.ReadString(stringLocation);

            return memory.ReadString(
                memory.Pointer(stringLocation));
        }

        public List<ulong> Children(ulong instance)
        {
            return ChildrenAt(instance, ChildrenOffset);
        }

        public List<ulong> ChildrenAt(
            ulong instance,
            ulong offset)
        {
            var result = new List<ulong>();

            if (!RobloxMemory.ValidPointer(instance))
                return result;

            ulong holder = memory.Pointer(instance + offset);

            if (!RobloxMemory.ValidPointer(holder))
                return result;

            ulong begin = memory.Pointer(holder);
            ulong end = memory.Pointer(holder + 8);

            if (!RobloxMemory.ValidPointer(begin) ||
                end <= begin)
                return result;

            ulong count = (end - begin) / 0x10;

            if (count == 0 || count > 512)
                return result;

            for (ulong index = 0; index < count; index++)
            {
                ulong child = memory.Pointer(
                    begin + index * 0x10);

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
            return RobloxMemory.ValidPointer(Players)
                ? Children(Players).Count
                : 0;
        }

        public string LocalPlayerName()
        {
            return RobloxMemory.ValidPointer(LocalPlayer)
                ? Name(LocalPlayer)
                : "(not resolved yet)";
        }

        public string DiagnosticSummary()
        {
            if (!string.IsNullOrEmpty(Error))
                return Error;

            return
                "Roblox version: " + memory.Version +
                "\nDataModel: 0x" +
                DataModel.ToString("X") +
                "\nProfile: " + ProfileDescription +
                "\nPlayers found: " + PlayerCount() +
                "\nLocal player: " + LocalPlayerName();
        }
    }
}
