using System;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace HypershotLite
{
    public sealed class RobloxMemory : IDisposable
    {
        private IntPtr handle;

        public Process Process { get; private set; }
        public ulong ImageBase { get; private set; }
        public string Version { get; private set; } = "unknown";
        public string LastError { get; private set; } = "";

        public bool Open()
        {
            Close();

            Process = Process.GetProcessesByName(
                "RobloxPlayerBeta").FirstOrDefault(candidate =>
                {
                    try
                    {
                        return candidate.MainWindowHandle !=
                            IntPtr.Zero;
                    }
                    catch
                    {
                        return false;
                    }
                });

            if (Process == null)
            {
                LastError =
                    "Normal Roblox Player is not open.";

                return false;
            }

            try
            {
                ImageBase =
                    (ulong)Process.MainModule.BaseAddress;

                Version =
                    Process.MainModule
                    .FileVersionInfo.FileVersion;
            }
            catch (Exception error)
            {
                LastError =
                    "Could not read Roblox's main module: " +
                    error.Message;

                return false;
            }

            handle = NativeMethods.OpenProcess(
                NativeMethods.ProcessVmRead |
                NativeMethods.ProcessQueryInformation,
                false,
                Process.Id);

            if (handle == IntPtr.Zero)
            {
                LastError =
                    "OpenProcess failed. Try administrator mode.";

                return false;
            }

            LastError = "";
            return true;
        }

        public bool ReadBytes(
            ulong address,
            int size,
            out byte[] bytes)
        {
            bytes = null;

            if (handle == IntPtr.Zero ||
                address < 0x10000 ||
                size <= 0 ||
                size > 1024 * 1024)
                return false;

            bytes = new byte[size];

            if (!NativeMethods.ReadProcessMemory(
                handle,
                (UIntPtr)address,
                bytes,
                (UIntPtr)size,
                out UIntPtr count))
            {
                bytes = null;
                return false;
            }

            if ((long)count != size)
                Array.Resize(ref bytes, (int)count);

            return bytes.Length == size;
        }

        public bool Read<T>(
            ulong address,
            out T value)
            where T : unmanaged
        {
            unsafe
            {
                value = default;

                if (!ReadBytes(
                    address,
                    sizeof(T),
                    out byte[] bytes))
                    return false;

                value = MemoryMarshal.Read<T>(bytes);
                return true;
            }
        }

        public ulong Pointer(ulong address)
        {
            return Read(
                address,
                out ulong value) ? value : 0;
        }

        public static bool ValidPointer(ulong pointer)
        {
            return pointer >= 0x10000 &&
                   pointer < 0x0000800000000000;
        }

        public string ReadString(ulong address)
        {
            if (!ValidPointer(address))
                return "";

            /*
               Roblox/MSVC std::string:
               +0x00 inline buffer or heap pointer
               +0x10 length
               +0x18 capacity

               A short string, such as "DataModel", is stored
               directly inside the object. Long strings use
               the pointer at +0x00.
            */
            if (!Read(
                address + 0x10,
                out ulong length) ||
                length == 0 ||
                length > 160)
                return "";

            if (!Read(
                address + 0x18,
                out ulong capacity) ||
                capacity > 4096)
                return "";

            ulong buffer = address;

            if (capacity >= 16)
            {
                buffer = Pointer(address);

                if (!ValidPointer(buffer))
                    return "";
            }

            if (!ReadBytes(
                buffer,
                (int)length,
                out byte[] bytes))
                return "";

            foreach (byte value in bytes)
            {
                if (value < 0x20 || value > 0x7E)
                    return "";
            }

            return Encoding.ASCII.GetString(bytes);
        }

        public void Close()
        {
            if (handle != IntPtr.Zero)
            {
                NativeMethods.CloseHandle(handle);
                handle = IntPtr.Zero;
            }

            Process?.Dispose();
            Process = null;
        }

        public void Dispose()
        {
            Close();
        }
    }

    internal static class NativeMethods
    {
        public const uint ProcessVmRead = 0x0010;
        public const uint ProcessQueryInformation = 0x0400;

        [DllImport(
            "kernel32.dll",
            SetLastError = true)]
        public static extern IntPtr OpenProcess(
            uint access,
            bool inherit,
            int processId);

        [DllImport(
            "kernel32.dll",
            SetLastError = true)]
        public static extern bool ReadProcessMemory(
            IntPtr process,
            UIntPtr address,
            byte[] buffer,
            UIntPtr size,
            out UIntPtr read);

        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(
            IntPtr handle);
    }
}
