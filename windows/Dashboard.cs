// SPDX-License-Identifier: MIT
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace IWID.InputSecurity
{
    internal class Window : Form
    {
        protected static readonly Color Green = Color.FromArgb(0, 98, 79);
        protected static readonly Color Red = Color.FromArgb(156, 48, 28);
        protected static readonly Color Ink = Color.FromArgb(15, 43, 55);
        protected Window(int width, int height)
        {
            Text = "IWID Input Security  ·  1.4.1";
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
            else Line("휴대폰의 표준 인증 앱에서\n이 PC에 등록한 6자리 번호를 확인하세요.\n\n이미 사용한 번호는 다시 쓸 수 없습니다.\n새 번호가 나타날 때까지 기다리세요.",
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

    internal sealed class DecisionWindow : Window
    {
        internal DecisionWindow(string path, string hash, string action, string finding, string message) : base(556, 450)
        {
            Line(action + " 확인", 24, 18, 505, 40, 18);
            var location = new TextBox { Text = path, ReadOnly = true, Multiline = true,
                ScrollBars = ScrollBars.Vertical, BackColor = Color.White, RightToLeft = RightToLeft.No };
            location.SetBounds(24, 70, 508, 66);
            Controls.Add(location);
            Line("SHA-256\n" + hash.Substring(0, 32) + "\n" + hash.Substring(32), 24, 141, 508, 72, 9);
            Line(finding, 24, 220, 508, 55).ForeColor = Red;
            Line(message, 24, 276, 508, 85);
            var cancel = ActionButton("변경 없이 닫기", 24, 381, 243, 45, Close);
            CancelButton = cancel;
            ActiveControl = cancel;
            var approve = ActionButton(action, 283, 381, 249, 45, () => { DialogResult = DialogResult.OK; }, true);
            approve.TabIndex = 2;
        }
    }

    internal sealed class ReviewWindow : Window
    {
        internal string Selected { get; private set; }

        internal ReviewWindow(Report report) : base(586, 424)
        {
            Line("검토할 실행 파일", 24, 18, 540, 42, 17);
            Line("차단 기록과 일치하거나 여러 위험 신호가 나타난 파일입니다.\n정상 프로그램도 포함될 수 있습니다. 경로를 확인하세요.", 24, 66, 540, 59);
            var files = new ListBox { HorizontalScrollbar = true };
            files.SetBounds(24, 140, 538, 185);
            foreach (string item in report.Review) files.Items.Add(item);
            Controls.Add(files);
            ActionButton("닫기", 24, 353, 256, 46, Close);
            ActionButton("선택한 파일 확인", 298, 353, 264, 46, () => {
                Selected = files.SelectedItem as string;
                if (Selected != null) Close();
            }, true);
        }
    }

    internal sealed class MonitorForm : Window
    {
        private readonly Session session = new Session();
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly Notifications notices;
        private readonly PhoneStore store;
        private readonly Timer timer = new Timer();
        private readonly Label title, info, guardState, mobile, status;
        private readonly Button primary, alternate, unlink, simulate, quick, full, files;
        private readonly Protection guard;
        private bool paired, broken, reading, scanning, interrupted;
        private long sample = -1, lastTick, nextRead;
        private Report report;
        private Approval dialog;

        internal MonitorForm(Notifications source, PhoneStore data) : base(514, 587)
        {
            notices = source;
            store = data;
            guard = new Protection(store.Folder);
            Line("IWID Input Security", 24, 12, 350, 32, 13).ForeColor = Green;
            Line("1.4.1", 380, 12, 110, 32).TextAlign = ContentAlignment.MiddleRight;
            title = Line("", 24, 52, 468, 45, 18);
            info = Line("", 24, 97, 467, 53);
            primary = ActionButton("", 24, 163, 466, 48, MainAction, true);
            alternate = ActionButton("표준 인증 앱 연결  ·  6자리 TOTP", 24, 219, 466, 43,
                () => Ask('P', Kind.Standard));
            unlink = ActionButton("휴대폰 연결 해제", 24, 219, 466, 43, () => Ask('U', Kind.Android));
            simulate = ActionButton("변경 알림 시험", 24, 219, 466, 43, () => { notices.Signal(); RefreshState(); });
            mobile = Line("", 24, 267, 466, 32, 9);
            status = Line("", 24, 299, 466, 37, 9);
            status.ForeColor = Red;
            Line("IWID  ·  실행 파일 보호", 24, 340, 464, 35, 15);
            guardState = Line("실행 중인 파일을 확인하고 있습니다.", 24, 377, 466, 45, 9);
            quick = ActionButton("다시 검사", 24, 427, 120, 44, () => CheckProtection(true));
            full = ActionButton("검토 목록", 152, 427, 130, 44, ShowReport);
            files = ActionButton("EXE 차단 · 해제", 290, 427, 200, 44, () => Inspect());
            Line("내 사용자 폴더의 EXE를 선택하면 실행하지 않고 검사합니다.\n차단을 승인하면 해당 파일의 새 실행을 모든 계정에서 제한합니다.\n이미 실행 중인 앱, 복사본, 모든 키로거를 차단할 수는 없습니다.", 24, 488, 468, 76, 9);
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

        private async void CheckProtection(bool force = false)
        {
            if (reading || scanning) return;
            reading = true;
            long started = clock.ElapsedMilliseconds;
            Report result = null;
            try { result = await Task.Run(() => guard.Snapshot(force)); }
            catch (Exception) { }
            if (IsDisposed) return;
            if ((session.State == Phase.Watching || dialog != null) &&
                (result == null || result.NewConcern(report))) notices.Signal();
            sample = started;
            report = result;
            reading = false;
            nextRead = clock.ElapsedMilliseconds + 15000;
            RefreshState();
        }

        private void ShowReport()
        {
            if (report == null || report.Review.Count == 0 || dialog != null) return;
            string selection = null;
            using (var form = new ReviewWindow(report))
            {
                form.ShowDialog(this);
                selection = form.Selected;
            }
            if (selection != null) Inspect(selection);
        }

        private async void Inspect(string path = null)
        {
            if (reading || scanning || dialog != null || session.State == Phase.Watching) return;
            scanning = true;
            status.Text = "";
            try
            {
                if (path == null)
                {
                    using (var picker = new OpenFileDialog { Title = "내 실행 파일 선택",
                        Filter = "실행 파일 (*.exe)|*.exe", CheckFileExists = true, Multiselect = false,
                        DereferenceLinks = false, RestoreDirectory = true })
                    {
                        if (picker.ShowDialog(this) != DialogResult.OK) return;
                        path = picker.FileName;
                    }
                }
                status.Text = "실행하지 않고 파일을 확인하고 있습니다.";
                using (var subject = await Task.Run(() => new FileGuard(path, store.Folder)))
                {
                    if (IsDisposed) return;
                    var action = subject.Held ? "차단 해제" : "실행 차단";
                    var message = subject.Held ?
                        "이 앱이 추가한 실행 제한만 지웁니다. 안전성을 다시 확인했을 때만 해제하세요." :
                        "이 파일의 새 실행을 모든 계정에서 차단합니다. 실행 중인 앱과 다른 복사본에는 적용되지 않습니다.\n" +
                        "파일을 이동하거나 수정하기 전에 이 앱에서 해제하세요.";
                    string finding = Inspector.Review(subject.Flags) ?
                        "입력 관찰과 기록 또는 통신 관련 문자열이 함께 있습니다. 정상 프로그램일 수도 있습니다." :
                        "위험 신호 조합을 찾지 못했습니다. 안전성을 보장하지 않습니다.";
                    using (var view = new DecisionWindow(subject.Name, subject.Hash, action, finding, message))
                    {
                        if (view.ShowDialog(this) != DialogResult.OK)
                        {
                            status.Text = "파일 권한을 변경하지 않았습니다.";
                            return;
                        }
                    }
                    await Task.Run(() => subject.Apply());
                    if (!IsDisposed) status.Text = action + "을 확인했습니다. 파일은 삭제되지 않았습니다.";
                }
            }
            catch (Exception)
            {
                if (!IsDisposed) status.Text = "파일 위치·소유권·사용 상태와 기존 권한을 확인하세요.";
            }
            finally
            {
                scanning = false;
                if (!IsDisposed) { sample = -1; nextRead = 0; RefreshState(); }
            }
        }

        private bool Ready()
        {
            return notices.Listening && !broken && !scanning && Protection.Fresh(report, sample, clock.ElapsedMilliseconds);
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
            info.Text = alert ? "장치 변경, 검사 중단 또는 새 검토 항목이 있습니다.\n상태를 확인한 뒤 새 요청을 시작하세요." :
                watch ? "키보드의 연결과 해제를 확인하고 있습니다.\n다른 앱에서 입력하는 내용은 보호 대상에 포함되지 않습니다." :
                "현재 연결된 키보드를 먼저 확인하세요.\n휴대폰 승인 후 5분 동안 연결 변화를 알려 드립니다.";
            primary.Text = alert ? "확인 후 대기로 돌아가기" : watch ? "이번 확인 종료" :
                paired ? "휴대폰으로 확인 시작" : "IWID Auth 연결";
            primary.Enabled = alert || watch || ready;
            alternate.Visible = !paired && !watch && !alert;
            unlink.Visible = paired && !watch && !alert;
            unlink.Enabled = alternate.Enabled = ready;
            simulate.Visible = watch;
            quick.Enabled = files.Enabled = !watch && !reading && !scanning;
            full.Enabled = files.Enabled && report != null && report.Review.Count != 0;
            guardState.Text = scanning ? "파일 확인 중" : reading ? "실행 중인 파일을 확인하고 있습니다." :
                report == null || report.Inspected == 0 ? "검사를 마치지 못했습니다. 다시 검사하세요." :
                report.Known ? "차단한 파일과 동일한 실행 파일을 발견했습니다. 목록을 확인하세요." :
                "실행 파일 " + report.Inspected + "개 확인  ·  검토 " + report.Review.Count +
                "개  ·  접근 불가 등 제외 " + report.Skipped + "건";
            guardState.ForeColor = report != null && report.Available && report.Review.Count == 0 ? Green : Red;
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
