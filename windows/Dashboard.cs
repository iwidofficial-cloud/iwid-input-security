// SPDX-License-Identifier: MIT
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace IWID.KeyGuard
{
    internal class Window : Form
    {
        protected static readonly Color Green = Color.FromArgb(0, 98, 79);
        protected static readonly Color Red = Color.FromArgb(156, 48, 28);
        protected static readonly Color Ink = Color.FromArgb(15, 43, 55);
        protected Window(int width, int height)
        {
            Text = "IWID KeyGuard  ·  0.3.0";
            Font = new Font("Malgun Gothic", 10);
            BackColor = Color.FromArgb(243, 248, 247);
            ForeColor = Ink;
            ClientSize = new Size(width, height);
            AutoScroll = true;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
        }

        protected Label Line(string text, int x, int y, int w, int h, float size = 10)
        {
            var result = new Label { Text = text, TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Malgun Gothic", size, size >= 15 ? FontStyle.Bold : FontStyle.Regular) };
            result.SetBounds(x, y, w, h);
            Controls.Add(result);
            return result;
        }

        protected Button ActionButton(string text, int x, int y, int w, int h, Action action, bool primary = false)
        {
            var button = new Button { Text = text, BackColor = primary ? Green : Color.White,
                ForeColor = primary ? Color.White : Ink, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            button.FlatAppearance.BorderSize = 0;
            button.SetBounds(x, y, w, h);
            button.Click += delegate { action(); };
            Controls.Add(button);
            return button;
        }
    }

    internal sealed class Approval : Window
    {
        private readonly Challenge request;
        private readonly PhoneStore store;
        private readonly Stopwatch clock;
        private readonly Func<bool> healthy;
        private readonly Label feedback, dots, remaining;
        private readonly Bitmap image;
        private readonly Button submit;
        private int count, value;
        internal bool Accepted { get; private set; }
        internal string Outcome { get; private set; }

        internal Approval(PhoneStore data, Challenge challenge, Profile phone, Stopwatch time,
                          Func<bool> check) : base(646, 470)
        {
            request = challenge;
            store = data;
            clock = time;
            healthy = check;
            bool enroll = request.Purpose == 'P';
            bool auth = request.Mode == Kind.Android;
            Outcome = "요청을 취소했습니다.";
            Line(enroll ? "새 PC 연결" : request.Purpose == 'U' ? "PC 연결 해제" :
                 "5분간 키보드 연결 확인", 22, 14, 460, 40, 17);
            remaining = Line("", 500, 14, 120, 40);
            Line("연결 ID   " + phone.Id, 22, 55, 315, 30).ForeColor = Green;
            image = request.Image(phone);
            if (image != null)
            {
                var box = new PictureBox { BackColor = Color.White, Image = image,
                    SizeMode = PictureBoxSizeMode.Zoom };
                box.SetBounds(22, 89, 292, 292);
                Controls.Add(box);
            }
            else Line("휴대폰의 표준 인증 앱에서\nIWID KeyGuard 번호를 확인하세요.\n\n이미 사용한 번호는 다시 쓸 수 없습니다.\n새 번호가 나타날 때까지 기다리세요.",
                      22, 90, 292, 255);
            Line(auth ? "IWID Auth로 스캔하고 ID를 대조하세요.\n기기 인증 후 승인번호 8자리를 누르세요." :
                 "표준 인증 앱의 일회용 번호 6자리를\n오른쪽 버튼으로 입력하세요.", 22, 390, 304, 55, 9);
            Line(enroll ? "등록 QR은 비밀입니다. 공유하지 마세요." :
                 auth ? "직접 시작한 요청만 승인하세요." : "앱에 표시된 시간 기반 번호를 사용합니다.",
                 340, 55, 296, 35, 9);
            dots = Line("", 340, 92, 280, 44, 17);
            dots.TextAlign = ContentAlignment.MiddleCenter;
            for (int i = 0; i < 12; i++)
            {
                int index = i;
                string title = i == 9 ? "지우기" : i == 10 ? "0" : i == 11 ? "전체 삭제" : (i + 1).ToString();
                ActionButton(title, 340 + i % 3 * 96, 142 + i / 3 * 48, 90, 42, () => Press(index));
            }
            feedback = Line("", 340, 335, 282, 48, 9);
            feedback.ForeColor = Red;
            submit = ActionButton("확인", 340, 393, 174, 45, Verify, true);
            ActionButton("취소", 520, 393, 102, 45, Close);
            PaintDigits();
            remaining.Text = "2분 이내";
        }

        private void PaintDigits()
        {
            dots.Text = new string('●', count) + new string('○', request.Digits - count);
            submit.Enabled = count == request.Digits;
        }

        private void Press(int i)
        {
            if (i == 11) count = value = 0;
            else if (i == 9) { count = Math.Max(0, count - 1); value /= 10; }
            else if (count < request.Digits) { count++; value = 10 * value + (i == 10 ? 0 : i + 1); }
            PaintDigits();
        }

        internal void UpdateClock(bool valid)
        {
            if (IsDisposed || !Visible) return;
            if (!valid || !request.Open(Codes.Now, clock.ElapsedMilliseconds))
            {
                Outcome = valid ? "요청이 만료되었습니다." : "연결 또는 보호 상태가 달라져 취소했습니다.";
                Close();
                return;
            }
            remaining.Text = "남은 시간  " + Math.Min(request.Expiry - Codes.Now,
                120 - (clock.ElapsedMilliseconds - request.StartTick) / 1000) + "초";
        }

        private void Verify()
        {
            if (count != request.Digits) return;
            if (!healthy()) { UpdateClock(false); return; }
            Result result;
            try { result = request.Verify(store, value, count, Codes.Now, clock.ElapsedMilliseconds); }
            catch (Exception) { Outcome = "연결 파일을 확인하지 못했습니다."; Close(); return; }
            value = count = 0;
            PaintDigits();
            if (result == Result.Rejected)
            {
                feedback.Text = "번호가 틀렸거나 이미 사용했습니다.\n다시 확인해 주세요.";
                return;
            }
            Accepted = result == Result.Accepted;
            Outcome = Accepted ? "휴대폰 확인 완료" : result == Result.Locked ?
                "입력 횟수를 초과했습니다. 잠시 후 다시 시도하세요." : "요청이 만료되었거나 변경되었습니다.";
            Close();
        }

        protected override void Dispose(bool disposing)
        {
            value = count = 0;
            if (disposing && image != null) image.Dispose();
            base.Dispose(disposing);
        }
    }

    internal sealed class MonitorForm : Window
    {
        private readonly Session session = new Session();
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly Notifications notices;
        private readonly PhoneStore store;
        private readonly Timer timer = new Timer();
        private readonly Label title, info, defender, mobile, status;
        private readonly Button primary, alternate, unlink, simulate, quick, full;
        private bool paired, broken, reading, scanning, interrupted;
        private long sample = -1, lastTick, nextRead;
        private Health health;
        private Approval dialog;

        internal MonitorForm(Notifications source, PhoneStore data) : base(514, 587)
        {
            notices = source;
            store = data;
            Line("IWID   /   KEYGUARD                                           0.3.0", 24, 12, 466, 32);
            title = Line("", 24, 52, 468, 45, 18);
            info = Line("", 24, 97, 467, 53);
            primary = ActionButton("", 24, 163, 466, 48, MainAction, true);
            alternate = ActionButton("표준 인증 앱 연결  ·  iPhone 등", 24, 219, 466, 43,
                () => Ask('P', Kind.Standard));
            unlink = ActionButton("휴대폰 연결 해제", 24, 219, 466, 43, () => Ask('U', Kind.Android));
            simulate = ActionButton("변경 알림 시험", 24, 219, 466, 43, () => { notices.Signal(); RefreshState(); });
            mobile = Line("", 24, 267, 466, 32, 9);
            status = Line("", 24, 299, 466, 37, 9);
            status.ForeColor = Red;
            Line("Microsoft Defender", 24, 346, 464, 35, 15);
            defender = Line("상태를 확인하고 있습니다.", 24, 383, 466, 35);
            quick = ActionButton("빠른 검사", 24, 427, 130, 44, () => Scan(false));
            full = ActionButton("전체 검사", 162, 427, 130, 44, () => Scan(true));
            ActionButton("Windows 보안 열기", 300, 427, 190, 44, () => {
                try { Process.Start(new ProcessStartInfo("windowsdefender://threat/") { UseShellExecute = true }); }
                catch (Exception) { status.Text = "시작 메뉴에서 Windows 보안을 열어 주세요."; }
            });
            Line("PC 전체에서 알려진 위협의 탐지와 차단은 Defender가 담당합니다.\nKeyGuard는 키 입력을 수집하지 않으며, 키보드 연결이 바뀌거나\n보호 상태를 확인할 수 없으면 이번 확인을 중단합니다.", 24, 488, 468, 76, 9);
            if (!notices.Listening) session.Disable();
            LoadPhone();
            timer.Interval = 200;
            timer.Tick += delegate { RefreshState(); };
            RefreshState();
        }

        private void LoadPhone()
        {
            try
            {
                using (var profile = store.Read())
                {
                    paired = profile != null;
                    mobile.Text = !paired ? "연결된 휴대폰 없음" :
                        (profile.Mode == Kind.Android ? "IWID Auth" : "표준 인증 앱") + "   ·   " + profile.Id;
                }
            }
            catch (Exception) { broken = true; mobile.Text = "연결 파일을 읽을 수 없어 확인을 중단했습니다."; }
        }

        private async void CheckProtection()
        {
            reading = true;
            long started = clock.ElapsedMilliseconds;
            Health result = await Task.Run(() => Defender.Read());
            if (IsDisposed) return;
            sample = started;
            health = result;
            reading = false;
            nextRead = clock.ElapsedMilliseconds + 5000;
            RefreshState();
        }

        private async void Scan(bool all)
        {
            if (scanning || dialog != null || session.State == Phase.Watching) return;
            if (MessageBox.Show(this, "Microsoft Defender " + (all ? "전체" : "빠른") +
                " 검사를 실행합니다. Windows 보안 정책에 따라 위협이 격리될 수 있습니다.\n관리자 권한을 요청할 수 있으며 결과는 Windows 보안에서 확인할 수 있습니다.",
                "검사 시작", MessageBoxButtons.OKCancel, MessageBoxIcon.Information,
                MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            scanning = true;
            status.Text = "Defender 검사 진행 중  ·  창을 닫아도 검사가 계속될 수 있습니다.";
            RefreshState();
            int result = -1;
            try { result = await Task.Run(() => Defender.Scan(all)); }
            catch (Exception) { }
            if (IsDisposed) return;
            scanning = false;
            status.Text = result == 0 ? "검사 종료  ·  Windows 보안에서 결과를 확인하세요." :
                "검사 결과 또는 실행 권한을 Windows 보안에서 확인하세요.";
            nextRead = 0;
            sample = -1;
            RefreshState();
        }

        private bool Ready()
        {
            return notices.Listening && !broken && !scanning && Defender.Fresh(health, sample, clock.ElapsedMilliseconds);
        }

        private bool Allowed()
        {
            long now = clock.ElapsedMilliseconds;
            if (notices.Take() || now - lastTick > 5000 || !Ready()) interrupted = true;
            return !interrupted;
        }

        private void Ask(char purpose, Kind mode)
        {
            RefreshState();
            if (!Ready() || dialog != null || session.State == Phase.Watching || session.State == Phase.Changed) return;
            interrupted = false;
            try
            {
                using (var profile = purpose == 'P' ? new Profile(mode) : store.Read())
                using (var challenge = new Challenge(profile, purpose, Codes.Now, clock.ElapsedMilliseconds))
                using (var view = new Approval(store, challenge, profile, clock, Allowed))
                {
                    dialog = view;
                    try { view.ShowDialog(this); }
                    finally { dialog = null; }
                    status.Text = view.Outcome;
                    if (view.Accepted && purpose != 'U')
                    {
                        if (Allowed()) session.Start(clock.ElapsedMilliseconds);
                        else status.Text = "상태가 변경되었습니다. 연결을 확인하고 다시 시도하세요.";
                    }
                    if (view.Accepted && purpose == 'U') status.Text = "PC에서 해제했습니다. 휴대폰의 연결도 지우세요.";
                }
            }
            catch (Exception) { status.Text = "요청을 열 수 없습니다. 설치 파일과 연결 상태를 확인하세요."; }
            LoadPhone();
            RefreshState();
        }

        private void MainAction()
        {
            var previous = session.State;
            RefreshState();
            if (previous != session.State) return;
            if (previous == Phase.Watching || previous == Phase.Changed)
            {
                session.Reset();
                status.Text = "";
                RefreshState();
            }
            else Ask(paired ? 'C' : 'P', Kind.Android);
        }

        private void RefreshState()
        {
            long now = clock.ElapsedMilliseconds;
            if (!reading && now >= nextRead && IsHandleCreated) CheckProtection();
            var before = session.State;
            if (dialog != null) dialog.UpdateClock(Allowed());
            else session.Tick(now, notices.Take() || !Ready());
            lastTick = now;
            bool watch = session.State == Phase.Watching;
            bool alert = session.State == Phase.Changed;
            if (alert && before == Phase.Watching)
            {
                TopMost = true;
                WindowState = FormWindowState.Normal;
            }
            if (!alert) TopMost = false;
            bool ready = Ready();
            title.Text = alert ? "입력을 잠시 멈추세요" : watch ?
                "연결 확인 중   " + TimeSpan.FromSeconds((session.Remaining + 999) / 1000).ToString(@"mm\:ss") :
                !notices.Listening ? "장치 알림 사용 불가" :
                session.State == Phase.Expired ? "확인 시간이 끝났습니다" : "키보드 연결 확인";
            title.ForeColor = alert ? Red : Ink;
            info.Text = alert ? "장치 변경, 보호 중단 또는 시험 신호가 있었습니다.\n상태를 확인한 뒤 새 요청을 시작하세요." :
                watch ? "키보드의 연결과 해제를 확인하고 있습니다.\n다른 앱에서 입력하는 내용은 보호 대상에 포함되지 않습니다." :
                "현재 연결된 키보드를 먼저 확인하세요.\n휴대폰 승인 후 5분 동안 연결 변화를 알려 드립니다.";
            primary.Text = alert ? "확인 후 대기로 돌아가기" : watch ? "이번 확인 종료" :
                paired ? "휴대폰으로 확인 시작" : "IWID Auth 연결";
            primary.Enabled = alert || watch || ready;
            alternate.Visible = !paired && !watch && !alert;
            unlink.Visible = paired && !watch && !alert;
            unlink.Enabled = alternate.Enabled = ready;
            simulate.Visible = watch;
            quick.Enabled = full.Enabled = !watch && !scanning;
            defender.Text = sample < 0 && reading ? "상태를 확인하고 있습니다." :
                Defender.Describe(health == Health.Ready && !Defender.Fresh(health, sample, now) ? Health.Unknown : health);
            defender.ForeColor = Defender.Fresh(health, sample, now) ? Green : Red;
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            SystemEvents.PowerModeChanged += OnPower;
            SystemEvents.SessionSwitch += OnSwitch;
            timer.Start();
            RefreshState();
        }

        private void OnPower(object sender, PowerModeChangedEventArgs e) { notices.Signal(); }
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
}
