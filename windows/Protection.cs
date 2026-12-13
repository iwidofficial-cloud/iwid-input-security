// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace IWID.KeyGuard
{
    [Flags]
    internal enum Signals { None = 0, Input = 1, Storage = 2, Network = 4, Context = 8 }

    // Inspects the contents of executable files only. No keyboard APIs are called.
    internal static class Inspector
    {
        internal static Signals Classify(string block)
        {
            Signals result = Signals.None;
            if (Has(block, "GetAsyncKeyState", "SetWindowsHookExW", "SetWindowsHookExA",
                    "RegisterRawInputDevices", "GetKeyboardState")) result |= Signals.Input;
            if (Has(block, "WriteFile", "fwrite", "AppendAllText", "WriteAllText")) result |= Signals.Storage;
            if (Has(block, "WinHttpSendRequest", "HttpSendRequest", "InternetWriteFile",
                    "WSASend", "UploadString", "SendAsync")) result |= Signals.Network;
            if (Has(block, "GetForegroundWindow", "GetWindowText", "GetClipboardData"))
                result |= Signals.Context;
            return result;
        }

        private static bool Has(string s, params string[] names)
        {
            foreach (var name in names)
                if (s.IndexOf(name, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        internal static bool Review(Signals flags)
        {
            return (flags & Signals.Input) != 0 && (flags & Signals.Context) != 0 &&
                   (flags & (Signals.Network | Signals.Storage)) != 0;
        }

        internal static bool IsImage(Stream input)
        {
            if (input.Length < 128 || input.Length > 256L * 1024 * 1024) return false;
            using (var r = new BinaryReader(input, Encoding.ASCII, true))
            {
                input.Position = 0;
                if (r.ReadUInt16() != 0x5a4d) return false;
                input.Position = 60;
                int pe = r.ReadInt32();
                if (pe < 64 || pe > input.Length - 24) return false;
                input.Position = pe;
                if (r.ReadUInt32() != 0x4550) return false;
                input.Position = pe + 22;
                int flags = r.ReadUInt16();
                return (flags & 2) != 0 && (flags & 0x2000) == 0;
            }
        }

        internal static Signals Analyze(Stream input)
        {
            if (!IsImage(input)) throw new InvalidDataException();
            input.Position = 0;
            const int window = 65536, overlap = 40;
            var buf = new byte[window + overlap];
            int carry = 0, read;
            Signals flags = Signals.None;
            while ((read = input.Read(buf, carry, window)) > 0)
            {
                int n = carry + read;
                flags |= Classify(Encoding.ASCII.GetString(buf, 0, n));
                if (flags == (Signals)15) break;
                carry = Math.Min(overlap, n);
                Buffer.BlockCopy(buf, n - carry, buf, 0, carry);
            }
            return flags;
        }

        internal static string Digest(Stream input)
        {
            input.Position = 0;
            using (var sha = SHA256.Create()) return Codes.Hex(sha.ComputeHash(input));
        }

        internal static bool Local(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                !Char.IsLetter(path[0]) || path.IndexOf(':', 2) >= 0 ||
                !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
            var drive = new DriveInfo(path.Substring(0, 3));
            return drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS";
        }
    }

    internal sealed class Report
    {
        internal int Inspected, Skipped;
        internal bool Known;
        internal readonly List<string> Review = new List<string>();
        internal bool Available { get { return Inspected != 0 && !Known; } }
    }

    internal sealed class Protection
    {
        private sealed class Entry
        {
            internal DateTime Changed;
            internal long Size;
            internal Signals Flags;
            internal string Hash;
        }

        private readonly string folder;
        private Dictionary<string, Entry> cache =
            new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        internal Protection(string storage) { folder = storage; }

        internal Report Snapshot(bool force)
        {
            var next = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
            var checkedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result = new Report();
            bool needHashes = Directory.GetFiles(folder, "*.hold").Length != 0;
            foreach (var process in Process.GetProcesses())
            using (process)
            {
                try
                {
                    string path = process.MainModule.FileName;
                    if (!checkedPaths.Add(path)) continue;
                    if (!Inspector.Local(path)) { result.Skipped++; continue; }
                    var info = new FileInfo(path);
                    Entry item;
                    if (force || !cache.TryGetValue(path, out item) || item.Changed != info.LastWriteTimeUtc ||
                        item.Size != info.Length || (needHashes && item.Hash == null))
                    {
                        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            item = new Entry { Size = info.Length, Changed = info.LastWriteTimeUtc,
                                Flags = Inspector.Analyze(file), Hash = needHashes ? Inspector.Digest(file) : null };
                        }
                    }
                    next[path] = item;
                    result.Inspected++;
                    bool known = needHashes && Directory.GetFiles(folder, item.Hash + "-*.hold").Length > 0;
                    if (known) result.Known = true;
                    if (known || Inspector.Review(item.Flags)) result.Review.Add(path);
                }
                catch (Exception) { result.Skipped++; }
            }
            cache = next;
            return result;
        }

        internal static bool Fresh(Report report, long sample, long now)
        {
            return report != null && report.Available && sample >= 0 && sample <= now && now - sample < 45000;
        }
    }
}
