// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace IWID.InputSecurity
{
    // This file is always opened as data. No elevation or privileges are requested.
    internal sealed class FileGuard : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInfoNative
        {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoNative data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder text,
                                                           uint size, uint flags);

        private static readonly SecurityIdentifier Everyone =
            new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        private static readonly FileSystemAccessRule Deny = new FileSystemAccessRule(
            Everyone, FileSystemRights.ExecuteFile, AccessControlType.Deny);

        private readonly FileStream file;
        private readonly string receipt;
        private readonly byte[] entropy;
        private readonly string opened;
        internal readonly string Hash;
        internal readonly Signals Flags;
        internal readonly bool Held;
        internal readonly string Name;

        private static string Fingerprint(FileSecurity acl)
        {
            // Windows may set SE_DACL_AUTO_INHERITED when persisting an unchanged
            // inherited ACL. Retain protection, ACE order, identities and rights.
            var bytes = Encoding.UTF8.GetBytes(acl.GetSecurityDescriptorSddlForm(AccessControlSections.Access)
                .Replace("D:AI(", "D:(").Replace("D:PAI(", "D:P("));
            using (var sha = SHA256.Create()) return Codes.Hex(sha.ComputeHash(bytes));
        }

        private static bool Denied(FileSecurity acl)
        {
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                if (rule.IdentityReference.Equals(Everyone) && rule.AccessControlType == AccessControlType.Deny)
                    return true;
            return false;
        }

        private static string Identity(FileStream handle, string name)
        {
            var buf = new StringBuilder(1024);
            FileInfoNative info;
            uint n = GetFinalPathNameByHandle(handle.SafeFileHandle, buf, (uint)buf.Capacity, 0);
            if (n == 0 || n >= buf.Capacity ||
                !String.Equals(buf.ToString(), @"\\?\" + name, StringComparison.OrdinalIgnoreCase) ||
                !GetFileInformationByHandle(handle.SafeFileHandle, out info) || info.Links != 1 ||
                (info.Attributes & (uint)(FileAttributes.ReparsePoint | FileAttributes.System |
                                           FileAttributes.Directory)) != 0)
                throw new InvalidDataException();
            return info.Volume.ToString("X8") + info.IndexHigh.ToString("X8") + info.IndexLow.ToString("X8");
        }

        internal FileGuard(string name, string storage)
        {
            if (!Inspector.Local(name)) throw new InvalidDataException();
            var path = Path.GetFullPath(name);
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (String.IsNullOrEmpty(home) || !path.StartsWith(home + "\\", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(Path.Combine(home, "AppData") + "\\", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(AppDomain.CurrentDomain.BaseDirectory, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
            Name = path;
            file = new FileStream(path, FileMode.Open, FileSystemRights.Read | FileSystemRights.ChangePermissions,
                                  FileShare.Read, 65536, FileOptions.None);
            try
            {
                string identity = Identity(file, path);
                var acl = file.GetAccessControl();
                if (!WindowsIdentity.GetCurrent().User.Equals(acl.GetOwner(typeof(SecurityIdentifier))) ||
                    !acl.AreAccessRulesCanonical) throw new InvalidDataException();
                opened = Fingerprint(acl);
                Flags = Inspector.Analyze(file);
                Hash = Inspector.Digest(file);
                receipt = Path.Combine(storage, Hash + "-" + file.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "-" + identity + ".hold");
                entropy = Encoding.ASCII.GetBytes("IWID/hold/v1/" + identity + "/" + Hash);
                Held = Denied(acl);
                if (Held && ReadRecord()[1] != opened) throw new InvalidDataException();
            }
            catch { file.Dispose(); throw; }
        }

        private string[] ReadRecord()
        {
            if (!File.Exists(receipt) || new FileInfo(receipt).Length > 4096)
                throw new InvalidDataException();
            var record = ProtectedData.Unprotect(File.ReadAllBytes(receipt), entropy, DataProtectionScope.CurrentUser);
            string[] parts = Encoding.ASCII.GetString(record).Split('.');
            if (parts.Length != 2 || parts[0].Length != 64 || parts[1].Length != 64)
                throw new InvalidDataException();
            return parts;
        }

        internal void Apply()
        {
            string id = Identity(file, Name);
            var acl = file.GetAccessControl();
            if (Fingerprint(acl) != opened || Denied(acl) != Held ||
                !receipt.EndsWith("-" + id + ".hold", StringComparison.Ordinal) ||
                Inspector.Digest(file) != Hash) throw new InvalidDataException();

            string expected;
            if (Held)
            {
                var record = ReadRecord();
                if (record[1] != opened) throw new InvalidDataException();
                acl.RemoveAccessRuleSpecific(Deny);
                expected = Fingerprint(acl);
                if (Denied(acl) || expected != record[0]) throw new InvalidDataException("restore");
            }
            else
            {
                acl.AddAccessRule(Deny);
                expected = Fingerprint(acl);
                if (!Denied(acl) || expected == opened) throw new InvalidDataException();
                byte[] values = Encoding.ASCII.GetBytes(opened + "." + expected);
                var sealedRecord = ProtectedData.Protect(values, entropy, DataProtectionScope.CurrentUser);
                if (File.Exists(receipt))
                {
                    var old = ReadRecord();
                    if (old[0] != opened || old[1] != expected) throw new InvalidDataException();
                }
                else
                {
                    using (var stream = new FileStream(receipt, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        stream.Write(sealedRecord, 0, sealedRecord.Length);
                        stream.Flush(true);
                    }
                }
            }
            if (Identity(file, Name) != id || Fingerprint(file.GetAccessControl()) != opened)
                throw new InvalidDataException();
            file.SetAccessControl(acl);
            if (Fingerprint(file.GetAccessControl()) != expected) throw new InvalidDataException("written");
            if (Held) File.Delete(receipt);
        }

        public void Dispose() { file.Dispose(); }
    }
}
