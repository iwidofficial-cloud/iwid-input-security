// SPDX-License-Identifier: MIT
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;

namespace IWID.InputSecurity
{
    internal static class FileGuardTest
    {
        private static int Run(string path)
        {
            using (var proc = Process.Start(new ProcessStartInfo {
                FileName = path, UseShellExecute = false, CreateNoWindow = true
            }))
            {
                if (!proc.WaitForExit(5000)) throw new TimeoutException();
                return proc.ExitCode;
            }
        }

        public static int Main()
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var dir = Path.Combine(home, "IWID-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "fixture.exe");
            var second = Path.Combine(dir, "other.exe");
            string source = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Fixture.exe");
            try
            {
                File.Copy(source, path);
                File.Copy(source, second);
                var owner = System.Security.Principal.WindowsIdentity.GetCurrent().User;
                var security = File.GetAccessControl(path);
                if (!owner.Equals(security.GetOwner(typeof(System.Security.Principal.SecurityIdentifier))))
                {
                    security.SetOwner(owner);
                    File.SetAccessControl(path, security);
                }
                var before = File.GetAccessControl(path).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                if (Run(path) != 37) return 11;
                using (var subject = new FileGuard(path, dir))
                {
                    if (subject.Held) return 12;
                    subject.Apply();
                }
                bool denied = false;
                try { Run(path); }
                catch (Win32Exception ex) { denied = ex.NativeErrorCode == 5; }
                if (!denied || Run(second) != 37) return 13;
                var journal = Directory.GetFiles(dir, "*.hold")[0];
                var original = File.ReadAllBytes(journal);
                bool tamperBlocked = false;
                try
                {
                    File.WriteAllBytes(journal, new byte[] { 3, 2, 1 });
                    try { using (new FileGuard(path, dir)) { } }
                    catch (System.Security.Cryptography.CryptographicException) { tamperBlocked = true; }
                    if (!tamperBlocked) return 17;
                }
                finally { File.WriteAllBytes(journal, original); }
                using (var blocked = new FileGuard(path, dir))
                {
                    if (!blocked.Held) return 14;
                    blocked.Apply();
                }
                var after = File.GetAccessControl(path).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                if (before.Replace("D:AI(", "D:(") != after.Replace("D:AI(", "D:(") || Run(path) != 37 || Directory.GetFiles(dir, "*.hold").Length != 0) return 15;
                Console.WriteLine("Original ran, block denied launch, distinct file unaffected, original ACL and launch restored.");
                return 0;
            }
            catch (Exception failure)
            {
                Console.Error.WriteLine(failure.GetType().Name + " " + failure.HResult);
                foreach (StackFrame frame in new StackTrace(failure, false).GetFrames())
                    Console.Error.WriteLine(frame.GetMethod().Name);
                return 16;
            }
            finally
            {
                File.Delete(path);
                File.Delete(second);
                if (Directory.GetFiles(dir).Length == 0) Directory.Delete(dir);
            }
        }
    }
}
