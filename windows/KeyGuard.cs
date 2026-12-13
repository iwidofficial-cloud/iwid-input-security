// SPDX-License-Identifier: MIT
// IWID KeyGuard. A visible, time-limited Windows device-change notice.
using System;
using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("IWID KeyGuard")]
[assembly: AssemblyProduct("IWID KeyGuard")]
[assembly: AssemblyCompany("IWID")]
[assembly: AssemblyCopyright("Copyright © 2026 IWID")]
[assembly: AssemblyVersion("0.2.0.0")]
[assembly: AssemblyFileVersion("0.2.0.0")]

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

    internal sealed class MonitorForm : Form
    {
        private readonly Session session = new Session();
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly Notifications notices;
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        private readonly Label phase = new Label();
        private readonly Label countdown = new Label();
        private readonly Label hint = new Label();
        private readonly Button primary = new Button();
        private readonly Button simulate = new Button();
        private readonly Color ink = Color.FromArgb(17, 40, 56);
        private readonly Color green = Color.FromArgb(4, 104, 87);

        internal MonitorForm(Notifications source)
        {
            notices = source;
            Text = "IWID KeyGuard  ·  키보드 연결 알림";
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(242, 246, 248);
            ForeColor = ink;
            ClientSize = new Size(454, 492);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Font = new Font("Malgun Gothic", 10);
            AddLabel(new Label(), "IWID   /   KEYGUARD                                  0.2.0", 25, 28, 10);
            AddLabel(phase, "", 76, 44, 19);
            AddLabel(countdown, "", 121, 64, 30);
            AddLabel(hint, "", 197, 65, 11);
            StyleButton(primary, 276);
            StyleButton(simulate, 338);
            simulate.Text = "변경 알림 시험";
            simulate.BackColor = Color.White;
            AddLabel(new Label(), "키 입력과 장치 식별자를 읽거나 저장하지 않습니다.\n연결 알림만 제공하며 다른 앱의 입력을 차단하지 않습니다.", 405, 67, 9);
            primary.Click += delegate { Toggle(); };
            simulate.Click += delegate { notices.Signal(); RefreshState(); };
            if (!notices.Listening) session.Disable();
            timer.Interval = 200;
            timer.Tick += delegate { RefreshState(); };
            timer.Start();
            RefreshState();
        }

        private void AddLabel(Label label, string title, int y, int height, float size)
        {
            label.Text = title;
            label.Font = new Font("Malgun Gothic", size, size >= 19 ? FontStyle.Bold : FontStyle.Regular);
            label.SetBounds(28, y, 398, height);
            label.TextAlign = ContentAlignment.MiddleLeft;
            Controls.Add(label);
        }

        private void StyleButton(Button button, int y)
        {
            button.SetBounds(28, y, 398, 50);
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.Cursor = Cursors.Hand;
            Controls.Add(button);
        }

        private void Toggle()
        {
            var previous = session.State;
            RefreshState();
            if (session.State != previous) return;
            if (previous == Phase.Watching || previous == Phase.Changed) session.Reset();
            else session.Start(clock.ElapsedMilliseconds);
            RefreshState();
        }

        private void RefreshState()
        {
            var previous = session.State;
            session.Tick(clock.ElapsedMilliseconds, notices.Take());
            if (session.State == Phase.Changed && previous == Phase.Watching)
            {
                TopMost = true;
                WindowState = FormWindowState.Normal;
            }
            else if (session.State != Phase.Changed) TopMost = false;
            var alert = session.State == Phase.Changed || session.State == Phase.Unavailable;
            phase.ForeColor = primary.BackColor = alert ? Color.FromArgb(164, 54, 36) : green;
            primary.ForeColor = Color.White;
            primary.Enabled = session.State != Phase.Unavailable;
            simulate.Enabled = session.State == Phase.Watching;
            countdown.Text = "05:00";
            switch (session.State)
            {
                case Phase.Watching:
                    phase.Text = "연결 변화 확인 중";
                    countdown.Text = TimeSpan.FromSeconds((session.Remaining + 999) / 1000).ToString(@"mm\:ss");
                    hint.Text = "키보드 연결이 바뀌거나 확인이 중단되면\n알림을 표시합니다.";
                    primary.Text = "이번 확인 종료";
                    break;
                case Phase.Changed:
                    phase.Text = "입력을 잠시 멈추세요";
                    countdown.Text = "확인 필요";
                    hint.Text = "장치 변경, 일시 중단 또는 시험 신호가 있습니다.\n연결 상태를 직접 확인한 뒤 다시 시작하세요.";
                    primary.Text = "확인 후 대기로 돌아가기";
                    break;
                case Phase.Unavailable:
                    phase.Text = "알림을 시작할 수 없습니다";
                    countdown.Text = "중단";
                    hint.Text = "Windows 장치 알림을 등록하지 못했습니다.";
                    primary.Text = "사용 불가";
                    break;
                default:
                    bool expired = session.State == Phase.Expired;
                    phase.Text = expired ? "확인 시간이 끝났습니다" : "키보드 연결 알림";
                    if (expired) countdown.Text = "00:00";
                    hint.Text = "먼저 현재 연결된 키보드를 확인하세요.\n시작한 뒤 발생하는 변경만 알려 드립니다.";
                    primary.Text = "5분간 연결 변화 확인";
                    break;
            }
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            SystemEvents.PowerModeChanged += OnPower;
            SystemEvents.SessionSwitch += OnSwitch;
        }

        private void OnPower(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend || e.Mode == PowerModes.Resume) notices.Signal();
        }

        private void OnSwitch(object sender, SessionSwitchEventArgs e) { notices.Signal(); }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Dispose();
                SystemEvents.PowerModeChanged -= OnPower;
                SystemEvents.SessionSwitch -= OnSwitch;
            }
            base.Dispose(disposing);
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
            return s.State == Phase.Unavailable ? 0 : 15;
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
                    else if (args.Length == 0)
                    {
                        Application.EnableVisualStyles();
                        Application.SetCompatibleTextRenderingDefault(false);
                        using (var view = new MonitorForm(source)) Application.Run(view);
                    }
                    else result = 2;
                }
                return source.FailedToClose ? 16 : result;
            }
            catch (Exception) { return 1; }
        }
    }
}
