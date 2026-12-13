// SPDX-License-Identifier: MIT
// Test-only bridge. Built separately from the desktop app. No installed profiles.
using System;
using System.Drawing.Imaging;
using System.IO;

namespace IWID.InputSecurity
{
    internal static class QrRoundTrip
    {
        public static int Main()
        {
            if (!Console.IsInputRedirected || !Console.IsOutputRedirected) return 2;
            string folder = Path.Combine(Path.GetTempPath(), "IWID-Test-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var store = new PhoneStore(folder))
                {
                    foreach (char action in "PCU")
                    using (var phone = action == 'P' ? new Profile(Kind.Android) : store.Read())
                    using (var request = new Challenge(phone, action, Codes.Now, 0))
                    using (var image = request.Image(phone))
                    using (var stream = new MemoryStream())
                    {
                        image.Save(stream, ImageFormat.Png);
                        Console.WriteLine(Convert.ToBase64String(stream.ToArray()));
                        string reply = Console.ReadLine();
                        int response;
                        if (reply == null || reply.Length != 8 || !int.TryParse(reply, out response) ||
                            request.Verify(store, response, reply.Length, Codes.Now, 1) != Result.Accepted ||
                            request.Verify(store, response, reply.Length, Codes.Now, 2) != Result.Expired) return 3;
                    }
                    if (store.Read() != null) return 4;
                }
            }
            finally
            {
                File.Delete(Path.Combine(folder, "pair.v3"));
                File.Delete(Path.Combine(folder, "session.lock"));
                Directory.Delete(folder);
            }
            return 0;
        }
    }
}
