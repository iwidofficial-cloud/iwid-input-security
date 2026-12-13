// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace IWID.InputSecurity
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

        private struct Section
        {
            internal uint Start, Size, Offset;
        }

        private static long Resolve(Section[] sections, uint rva, long length)
        {
            foreach (var s in sections)
                if (rva >= s.Start && rva - s.Start < s.Size)
                {
                    long pos = (long)s.Offset + (rva - s.Start);
                    if (pos < length) return pos;
                }
            throw new InvalidDataException();
        }

        // Bound work to the PE import region and managed metadata. No code is loaded.
        private static Signals Region(Stream input, long start, long count)
        {
            var buf = new byte[65536 + 40];
            input.Position = start;
            int carry = 0;
            Signals flags = Signals.None;
            while (count > 0)
            {
                int read = input.Read(buf, carry, (int)Math.Min(65536L, count));
                if (read <= 0) break;
                count -= read;
                int n = carry + read;
                flags |= Classify(Encoding.ASCII.GetString(buf, 0, n));
                if (flags == (Signals)15) break;
                carry = Math.Min(40, n);
                Buffer.BlockCopy(buf, n - carry, buf, 0, carry);
            }
            return flags;
        }

        internal static Signals Analyze(Stream input)
        {
            if (!IsImage(input)) throw new InvalidDataException();
            using (var br = new BinaryReader(input, Encoding.ASCII, true))
            {
                input.Position = 60;
                int header = br.ReadInt32();
                input.Position = header + 6;
                int count = br.ReadUInt16();
                if (count < 1 || count > 96) throw new InvalidDataException();
                input.Position = header + 20;
                int optional = br.ReadUInt16();
                input.Position = header + 24;
                int format = br.ReadUInt16();
                int directory = format == 0x20b ? 112 : format == 0x10b ? 96 : 0;
                if (directory == 0 || optional < directory + 16) throw new InvalidDataException();
                input.Position = header + 24 + directory - 4;
                uint tables = br.ReadUInt32();
                input.Position += 8;
                uint imports = tables > 1 ? br.ReadUInt32() : 0;
                uint metadata = 0;
                if (optional >= directory + 120 && tables >= 15)
                {
                    input.Position = header + 24 + directory + 112;
                    metadata = br.ReadUInt32();
                }
                var sections = new Section[count];
                for (int i = 0; i < count; i++)
                {
                    input.Position = header + 24 + optional + i * 40 + 12;
                    sections[i] = new Section { Start = br.ReadUInt32(), Size = br.ReadUInt32(),
                                                Offset = br.ReadUInt32() };
                }
                Signals flags = Signals.None;
                if (imports != 0)
                {
                    long position = Resolve(sections, imports, input.Length);
                    flags |= Region(input, Math.Max(0L, position - 65536), 512 * 1024);
                }
                if (metadata != 0)
                {
                    input.Position = Resolve(sections, metadata, input.Length) + 8;
                    uint rva = br.ReadUInt32(), bytes = br.ReadUInt32();
                    if (rva != 0) flags |= Region(input, Resolve(sections, rva, input.Length),
                                                  Math.Min(8L * 1024 * 1024, bytes));
                }
                return flags;
            }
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

        internal bool NewConcern(Report previous)
        {
            if (!Available || previous == null) return true;
            var existing = new HashSet<string>(previous.Review, StringComparer.OrdinalIgnoreCase);
            foreach (string path in Review)
                if (!existing.Contains(path)) return true;
            return false;
        }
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
            var held = new HashSet<string>(StringComparer.Ordinal);
            var sizes = new HashSet<long>();
            foreach (string item in Directory.GetFiles(folder, "*.hold"))
            {
                var fields = Path.GetFileNameWithoutExtension(item).Split('-');
                long size;
                if (fields.Length != 3 || fields[0].Length != 64 || !long.TryParse(fields[1], out size))
                    throw new InvalidDataException();
                held.Add(fields[0]);
                sizes.Add(size);
            }
            foreach (var process in Process.GetProcesses())
            using (process)
            {
                try
                {
                    string path = process.MainModule.FileName;
                    if (!checkedPaths.Add(path)) continue;
                    if (!Inspector.Local(path)) { result.Skipped++; continue; }
                    var info = new FileInfo(path);
                    bool needHashes = sizes.Contains(info.Length);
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
                    bool known = needHashes && held.Contains(item.Hash);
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
