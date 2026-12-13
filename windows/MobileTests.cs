// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace IWID.InputSecurity
{
    internal static class MobileTests
    {
        private static void Check(bool passed, [System.Runtime.CompilerServices.CallerLineNumber] int line = 0)
        {
            if (!passed) throw new InvalidOperationException(line.ToString());
        }

        internal static int Run()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IWID-Input-Security-" + Guid.NewGuid().ToString("N"));
            string path = Path.Combine(dir, "pair.v3");
            try
            {
                var report = new Report { Inspected = 1 };
                Check(!Protection.Fresh(report, 0, 45000) && Protection.Fresh(report, 1, 45000));
                var current = new Report { Inspected = 1 };
                current.Review.Add("trial.exe");
                Check(current.NewConcern(report));
                report.Review.Add("TRIAL.exe");
                Check(!current.NewConcern(report));
                report.Known = true;
                Check(!Protection.Fresh(report, 0, 1) && !Protection.Fresh(null, 0, 1));
                Check(!Inspector.Review(Signals.Input) && !Inspector.Review(Signals.Context | Signals.Network));
                Check(Inspector.Review(Signals.Context | Signals.Input | Signals.Storage));
                Check(Inspector.Review(Inspector.Classify("GetKeyboardState WriteFile GetForegroundWindow")));
                Check(!Inspector.Review(Inspector.Classify("WriteFile")));
                Check(!Inspector.IsImage(new MemoryStream(new byte[130])));
                Check(!Inspector.Local("invalid"));
                var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
                string message = "IWID3.C." + new string('A', 16) + "." + new string('B', 32) + ".1800000000";
                Check(Codes.Response(key, message) == 7165678);
                Check(Codes.RequestTag(key, message) ==
                    "EF354932C6FDA32D81419819402683485E60B838905032BF7140464B6C837747");
                Check(Codes.Totp(Encoding.ASCII.GetBytes(String.Concat(Enumerable.Repeat("1234567890", 2))), 1) == 287082);
                Check(Codes.Base32(Encoding.ASCII.GetBytes("foobar")) == "MZXW6YTBOI");
                using (var store = new PhoneStore(dir))
                {
                    Check(store.Read() == null);
                    bool blocked = false;
                    try { using (new PhoneStore(dir)) { } }
                    catch (IOException) { blocked = true; }
                    Check(blocked);
                    long now = Codes.Now;
                    foreach (Kind kind in new[] {Kind.Android, Kind.Standard})
                    {
                        int digits = kind == Kind.Android ? 8 : 6;
                        using (var phone = new Profile(kind))
                        using (var pair = new Challenge(phone, 'P', now, 0))
                        using (var qr = pair.Image(phone))
                        {
                            Check(qr.Width > 100 && qr.Width == qr.Height);
                            Check(!pair.Open(now + 120, 1) && !pair.Open(now, 120000) && !pair.Open(now - 1, 0));
                            int first = kind == Kind.Android ? Codes.Response(phone.Key, pair.Body) :
                                Codes.Totp(phone.Key, now / 30);
                            Check(pair.Verify(store, first, digits - 1, now, 1) == Result.Rejected);
                            Check(pair.Verify(store, first, digits, now, 1) == Result.Accepted);
                            Check(pair.Verify(store, first, digits, now, 1) == Result.Expired);
                            using (var saved = store.Read())
                            using (var otherProfile = new Profile(kind))
                            using (var other = new Challenge(otherProfile, 'P', now, 0))
                            using (var start = new Challenge(saved, 'C', now, 0))
                            using (var image = start.Image(saved))
                            {
                                Check((image != null) == (kind == Kind.Android));
                                Check(other.Verify(store, first, digits, now, 2) == Result.Stale);
                                Check(saved.Id == phone.Id && saved.Key.SequenceEqual(phone.Key));
                                if (kind == Kind.Standard)
                                    Check(start.Verify(store, first, digits, now, 3) == Result.Rejected);
                                int code = kind == Kind.Android ? Codes.Response(saved.Key, start.Body) :
                                    Codes.Totp(saved.Key, now / 30 + 2);
                                Check(start.Verify(store, code, digits, now + 60, 60000) == Result.Accepted);
                            }
                            using (var attempt = new Challenge(phone, 'C', now + 60, 60000))
                            {
                                for (int i = 1; i <= 5; i++)
                                    Check(attempt.Verify(store, -1, digits, now + 60, 60001) ==
                                        (i == 5 ? Result.Locked : Result.Rejected));
                            }
                            using (var remove = new Challenge(phone, 'U', now + 60, 60000))
                            {
                                int last = kind == Kind.Android ? Codes.Response(phone.Key, remove.Body) :
                                    Codes.Totp(phone.Key, now / 30 + 4);
                                Check(remove.Verify(store, last, digits, now + 61, 61000) == Result.Locked);
                                Check(remove.Verify(store, last, digits, now + 120, 120000) == Result.Accepted);
                                Check(store.Read() == null);
                            }
                        }
                    }
                    using (var profile = new Profile(Kind.Android)) store.Write(profile);
                    byte[] sealedData = File.ReadAllBytes(path);
                    sealedData[sealedData.Length - 1] ^= 1;
                    File.WriteAllBytes(path, sealedData);
                    bool rejected = false;
                    try { using (store.Read()) { } }
                    catch (CryptographicException) { rejected = true; }
                    Check(rejected);
                }
                return 0;
            }
            finally
            {
                File.Delete(path);
                File.Delete(Path.Combine(dir, "session.lock"));
                Directory.Delete(dir);
            }
        }
    }
}
