// SPDX-License-Identifier: MIT
// IWID KeyGuard. A visible, time-limited Windows device-change notice.
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("IWID KeyGuard")]
[assembly: AssemblyProduct("IWID KeyGuard")]
[assembly: AssemblyCompany("IWID")]
[assembly: AssemblyCopyright("Copyright © 2026 IWID")]
[assembly: AssemblyVersion("0.3.0.0")]
[assembly: AssemblyFileVersion("0.3.0.0")]

namespace IWID.KeyGuard
{
    internal enum Phase { Idle, Watching, Changed, Expired, Unavailable }

    // The UI thread owns this state. A notice stays visible until acknowledged.
    internal sealed class Session
    {
        internal const long Duration = 300000;
        internal Phase State { get; private set; }
        internal long Remaining { get; private set; }
        private long deadline;
        private long last;

        internal void Start(long now)
        {
            if (State == Phase.Changed || State == Phase.Unavailable) return;
            last = now;
            deadline = now + Duration;
            Remaining = Duration;
            State = Phase.Watching;
        }

        internal void Tick(long now, bool changed)
        {
            if (State != Phase.Watching) return;
            if (changed || now < last || now - last > 5000) State = Phase.Changed;
            else if (now >= deadline) State = Phase.Expired;
            last = now;
            Remaining = Math.Max(0, deadline - now);
        }

        internal void Reset()
        {
            if (State != Phase.Unavailable) State = Phase.Idle;
        }

        internal void Disable() { State = Phase.Unavailable; }
    }

    internal sealed class Notifications : IDisposable
    {
        [StructLayout(LayoutKind.Explicit, Size = 416)]
        private struct Filter
        {
            [FieldOffset(0)] internal uint Size;
            [FieldOffset(16)] internal Guid InterfaceClass;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate uint Notice(IntPtr subscription, IntPtr context, uint action,
                                      IntPtr ignored, uint length);

        [DllImport("cfgmgr32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Register_Notification(
            ref Filter filter, IntPtr context, Notice callback, out IntPtr subscription);

        [DllImport("cfgmgr32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Unregister_Notification(IntPtr subscription);

        private readonly Notice callback;
        private IntPtr handle;
        private int pending;
        internal bool Listening { get { return handle != IntPtr.Zero; } }
        internal bool FailedToClose { get; private set; }

        internal Notifications()
        {
            callback = OnChange;
            var filter = new Filter {
                Size = (uint)Marshal.SizeOf(typeof(Filter)),
                InterfaceClass = new Guid("884b96c3-56ef-11d1-bc8c-00a0c91405dd")
            };
            IntPtr subscription;
            if (CM_Register_Notification(ref filter, IntPtr.Zero, callback, out subscription) == 0)
                handle = subscription;
        }

        private uint OnChange(IntPtr subscription, IntPtr context, uint action,
                              IntPtr ignored, uint length)
        {
            // Never dereference event data. Only interface arrival/removal matters.
            if (action == 0 || action == 1) Signal();
            return 0;
        }

        internal void Signal() { Interlocked.Exchange(ref pending, 1); }
        internal bool Take() { return Interlocked.Exchange(ref pending, 0) != 0; }

        public void Dispose()
        {
            if (!Listening) return;
            // Always unregister outside the native callback.
            FailedToClose = CM_Unregister_Notification(handle) != 0;
            if (!FailedToClose) handle = IntPtr.Zero;
            GC.KeepAlive(callback);
        }
    }

    internal static class Program
    {
        private static int Check(Notifications source)
        {
            if (!source.Listening) return 11;
            var s = new Session();
            s.Start(0);
            source.Signal();
            s.Tick(20, source.Take());
            s.Start(30);
            if (s.State != Phase.Changed) return 12;
            s.Reset();
            s.Start(0);
            for (int i = 1; i <= 300; i++) s.Tick(i * 1000, false);
            if (s.State != Phase.Expired) return 13;
            s.Start(0);
            s.Tick(6000, false);
            if (s.State != Phase.Changed) return 14;
            s.Disable();
            s.Start(50);
            return s.State == Phase.Unavailable ? MobileTests.Run() : 15;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                var source = new Notifications();
                int result = 0;
                using (source)
                {
                    if (args.Length == 1 && args[0] == "--self-test") result = Check(source);
                    else if (args.Length == 1 && args[0] == "--check-defender")
                        result = Defender.Read() == Health.Ready ? 0 : 20;
                    else if (args.Length == 0)
                    {
                        Application.EnableVisualStyles();
                        Application.SetCompatibleTextRenderingDefault(false);
                        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
                        var folder = Path.Combine(Environment.GetFolderPath(
                            Environment.SpecialFolder.LocalApplicationData), "IWID", "KeyGuard");
                        using (var store = new PhoneStore(folder))
                        using (var view = new MonitorForm(source, store)) Application.Run(view);
                    }
                    else result = 2;
                }
                return source.FailedToClose ? 16 : result;
            }
            catch (Exception error)
            {
                int line;
                if (args.Length == 1 && args[0] == "--self-test" &&
                    error is InvalidOperationException && int.TryParse(error.Message, out line)) return 100 + line;
                if (args.Length == 0) MessageBox.Show("실행 중인 KeyGuard 창과 설치 파일을 확인하세요.",
                    "IWID KeyGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
        }
    }
}
