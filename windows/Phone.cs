// SPDX-License-Identifier: MIT
using System;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using QRCoder;

namespace IWID.InputSecurity
{
    internal enum Kind : byte { Android = 1, Standard = 2 }
    internal enum Result { Accepted, Rejected, Locked, Expired, Stale }

    internal static class Codes
    {
        internal static long Now { get { return DateTimeOffset.UtcNow.ToUnixTimeSeconds(); } }

        internal static byte[] Random(int count)
        {
            var bytes = new byte[count];
            using (var generator = RandomNumberGenerator.Create()) generator.GetBytes(bytes);
            return bytes;
        }

        internal static string Hex(byte[] data) { return BitConverter.ToString(data).Replace("-", ""); }

        internal static string Base32(byte[] bytes)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            int bits = 0, value = 0;
            var result = new StringBuilder();
            foreach (byte b in bytes)
            {
                value = (value << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    bits -= 5;
                    result.Append(alphabet[(value >> bits) & 31]);
                }
            }
            if (bits != 0) result.Append(alphabet[(value << (5 - bits)) & 31]);
            return result.ToString();
        }

        internal static byte[] Mac(byte[] key, string domain)
        {
            using (var h = new HMACSHA256(key)) return h.ComputeHash(Encoding.ASCII.GetBytes(domain));
        }

        private static int Truncate(byte[] hash, int modulo)
        {
            int i = hash[hash.Length - 1] & 15;
            int value = ((hash[i] & 127) << 24) | hash[i+1] << 16 | hash[i+2] << 8 | hash[i+3];
            Array.Clear(hash, 0, hash.Length);
            return value % modulo;
        }

        internal static int Response(byte[] key, string message)
        {
            var response = Mac(key, "IWID3/response");
            try { return Truncate(Mac(response, message), 100000000); }
            finally { Array.Clear(response, 0, response.Length); }
        }

        internal static string RequestTag(byte[] key, string message)
        {
            var request = Mac(key, "IWID3/request");
            try { return Hex(Mac(request, message)); }
            finally { Array.Clear(request, 0, request.Length); }
        }

        internal static int Totp(byte[] key, long step)
        {
            byte[] bytes = BitConverter.GetBytes(step);
            if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
            using (var h = new HMACSHA1(key)) return Truncate(h.ComputeHash(bytes), 1000000);
        }

        internal static Bitmap Render(string text)
        {
            using (var generator = new QRCodeGenerator())
            using (var data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M))
            using (var qr = new QRCode(data))
                return qr.GetGraphic(5, Color.Black, Color.White, true);
        }
    }

    internal sealed class Profile : IDisposable
    {
        internal readonly Kind Mode;
        internal readonly byte[] Key;
        internal readonly string Id;
        internal long LastStep = -1;
        internal int Failures;
        internal long WaitUntil;

        internal Profile(Kind mode) : this(mode, Codes.Random(mode == Kind.Android ? 32 : 20),
                                             Codes.Hex(Codes.Random(8))) { }

        internal Profile(Kind mode, byte[] key, string id)
        {
            if ((mode != Kind.Android && mode != Kind.Standard) ||
                key.Length != (mode == Kind.Android ? 32 : 20) || id.Length != 16 ||
                !System.Text.RegularExpressions.Regex.IsMatch(id, "^[0-9A-F]{16}$"))
                throw new InvalidDataException();
            Mode = mode;
            Key = key;
            Id = id;
        }

        public void Dispose() { Array.Clear(Key, 0, Key.Length); }
    }

    internal sealed class Challenge : IDisposable
    {
        internal readonly string Body;
        internal readonly string Id;
        internal readonly Kind Mode;
        internal readonly char Purpose;
        internal readonly long Issued;
        internal readonly long Expiry;
        internal readonly long StartTick;
        private Profile pending;
        private bool used;

        internal Challenge(Profile profile, char purpose, long now, long tick)
        {
            if (purpose != 'P' && purpose != 'C' && purpose != 'U')
                throw new ArgumentException();
            if (purpose == 'P') pending = profile;
            Id = profile.Id;
            Mode = profile.Mode;
            Purpose = purpose;
            Issued = now;
            Expiry = now + 120;
            StartTick = tick;
            Body = "IWID3." + purpose + "." + Id + "." + Codes.Hex(Codes.Random(16)) + "." +
                   Expiry.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        internal int Digits { get { return Mode == Kind.Android ? 8 : 6; } }
        internal bool Open(long now, long tick)
        {
            return !used && now >= Issued && now < Expiry && tick >= StartTick && tick - StartTick < 120000;
        }

        internal Bitmap Image(Profile profile)
        {
            if (used || profile.Id != Id || profile.Mode != Mode) throw new InvalidOperationException();
            if (Mode == Kind.Android)
                return Codes.Render(Body + "." + (Purpose == 'P' ? Codes.Hex(profile.Key) :
                                                    Codes.RequestTag(profile.Key, Body)));
            if (Purpose != 'P') return null;
            return Codes.Render("otpauth://totp/IWID%20Input%20Security:PC-" + Id.Substring(0,8) +
                "?secret=" + Codes.Base32(profile.Key) + "&issuer=IWID%20Input%20Security&algorithm=SHA1&digits=6&period=30");
        }

        internal Result Verify(PhoneStore store, int number, int digits, long now, long tick)
        {
            if (!Open(now, tick)) return Result.Expired;
            using (var current = store.Read())
            {
                var phone = Purpose == 'P' ? pending : current;
                if (phone == null || (Purpose == 'P' && current != null) || phone.Id != Id ||
                    phone.Mode != Mode) return Result.Stale;
                if (now < phone.WaitUntil) return Result.Locked;
                bool valid = false;
                long accepted = -1;
                if (Mode == Kind.Android)
                    valid = Codes.Response(phone.Key, Body) == number;
                else
                {
                    for (long step = now / 30 - 1; step <= now / 30 + 1; step++)
                    {
                        if (Codes.Totp(phone.Key, step) == number && step > phone.LastStep)
                            accepted = step;
                    }
                    valid = accepted >= 0;
                }
                if (!valid || Digits != digits)
                {
                    phone.Failures++;
                    if (phone.Failures >= 5)
                    {
                        phone.Failures = 0;
                        phone.WaitUntil = now + 60;
                        used = true;
                    }
                    if (Purpose != 'P') store.Write(phone);
                    return used ? Result.Locked : Result.Rejected;
                }
                used = true;
                if (Purpose == 'U') store.Forget();
                else
                {
                    phone.LastStep = accepted;
                    phone.Failures = 0;
                    phone.WaitUntil = 0;
                    store.Write(phone);
                }
                return Result.Accepted;
            }
        }

        public void Dispose()
        {
            used = true;
            if (pending != null) pending.Dispose();
            pending = null;
        }
    }

    // The lock belongs to this application instance and covers read/check/replace.
    internal sealed class PhoneStore : IDisposable
    {
        internal readonly string Folder;
        private readonly string path;
        private readonly FileStream lease;
        // The original DPAPI context must stay stable across product renames.
        private static readonly byte[] context = Encoding.ASCII.GetBytes("IWID/KeyGuard/mobile/3");

        internal PhoneStore(string folder)
        {
            Folder = folder;
            Directory.CreateDirectory(folder);
            lease = new FileStream(Path.Combine(folder, "session.lock"), FileMode.OpenOrCreate,
                                   FileAccess.ReadWrite, FileShare.None);
            path = Path.Combine(folder, "pair.v3");
        }

        internal Profile Read()
        {
            if (!File.Exists(path)) return null;
            if (new FileInfo(path).Length > 4096) throw new InvalidDataException();
            var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), context,
                                                DataProtectionScope.CurrentUser);
            try
            {
                using (var stream = new MemoryStream(plain, false))
                using (var reader = new BinaryReader(stream))
                {
                    if (reader.ReadByte() != 3) throw new InvalidDataException();
                    Kind mode = (Kind)reader.ReadByte();
                    var profile = new Profile(mode, reader.ReadBytes(mode == Kind.Android ? 32 : 20),
                                              Encoding.ASCII.GetString(reader.ReadBytes(16)));
                    profile.LastStep = reader.ReadInt64();
                    profile.Failures = reader.ReadInt32();
                    profile.WaitUntil = reader.ReadInt64();
                    if (stream.Position != stream.Length || profile.Failures < 0 || profile.Failures > 4)
                        throw new InvalidDataException();
                    return profile;
                }
            }
            finally { Array.Clear(plain, 0, plain.Length); }
        }

        internal void Write(Profile profile)
        {
            byte[] encrypted;
            byte[] data = new byte[38 + profile.Key.Length];
            try
            {
                using (var memory = new MemoryStream(data, true))
                using (var writer = new BinaryWriter(memory))
                {
                    writer.Write((byte)3);
                    writer.Write((byte)profile.Mode);
                    writer.Write(profile.Key);
                    writer.Write(Encoding.ASCII.GetBytes(profile.Id));
                    writer.Write(profile.LastStep);
                    writer.Write(profile.Failures);
                    writer.Write(profile.WaitUntil);
                }
                encrypted = ProtectedData.Protect(data, context, DataProtectionScope.CurrentUser);
            }
            finally { Array.Clear(data, 0, data.Length); }
            string temp = path + "." + Codes.Hex(Codes.Random(12));
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(encrypted, 0, encrypted.Length);
                file.Flush(true);
            }
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        }

        internal void Forget() { File.Delete(path); }
        public void Dispose() { lease.Dispose(); }
    }
}
