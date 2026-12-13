// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import android.Manifest;
import android.app.Activity;
import android.app.KeyguardManager;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.hardware.biometrics.BiometricManager.Authenticators;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import javax.crypto.Mac;

public final class Main extends Activity {
    private final Handler ui = new Handler(Looper.getMainLooper());
    private LinearLayout panel;
    private Vault vault;
    private Scanner scanner;
    private Request pending;
    private CancellationSignal auth;
    private long limit;
    private int generation;
    private boolean visibleCode;
    private static final int GREEN = 0xff00634f;
    private static final int INK = 0xff102c36;
    private static long now() { return System.currentTimeMillis() / 1000; }
    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
        try {
            vault = new Vault(this);
            if (vault.id().isEmpty()) vault.clear();
            home("");
        } catch (Exception e) {
            page("보안 저장소 확인 필요");
            label("기기 잠금을 설정한 다음 앱을 다시 실행하세요.", 17, INK);
        }
    }

    private void page(String title) {
        ScrollView screen = new ScrollView(this);
        screen.setBackgroundColor(0xfff4f8f7);
        screen.setFilterTouchesWhenObscured(true);
        screen.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets edges = insets.getInsets(
                android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
            view.setPadding(edges.left, edges.top, edges.right, edges.bottom);
            return insets;
        });
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(24), dp(32), dp(24), dp(30));
        screen.addView(panel);
        setContentView(screen);
        label("IWID   /   AUTH      1.4.1", 14, GREEN).setTypeface(Typeface.DEFAULT_BOLD);
        label(title, 26, INK).setTypeface(Typeface.DEFAULT_BOLD);
    }

    private TextView label(String s, int size, int color) {
        TextView v = new TextView(this);
        v.setText(s);
        v.setTextSize(size);
        v.setTextColor(color);
        v.setLineSpacing(dp(2), 1f);
        v.setPadding(0, 0, 0, dp(18));
        v.setSaveEnabled(false);
        panel.addView(v, -1, -2);
        return v;
    }

    private void button(String s, Runnable click) {
        Button b = new Button(this);
        b.setText(s);
        b.setTextSize(16);
        b.setTextColor(Color.WHITE);
        b.setAllCaps(false);
        b.setBackgroundColor(GREEN);
        b.setMinHeight(dp(56));
        b.setFilterTouchesWhenObscured(true);
        b.setOnClickListener(v -> click.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(12);
        panel.addView(b, lp);
    }

    private void reset() {
        generation++;
        ui.removeCallbacksAndMessages(null);
        if (auth != null) { auth.cancel(); auth = null; }
        if (scanner != null) { scanner.close(); scanner = null; }
        if (pending != null) { pending.close(); pending = null; }
        visibleCode = false;
    }

    void home(String message) {
        reset();
        boolean paired = !vault.id().isEmpty();
        page(paired ? "연결된 PC" : "내 PC 연결하기");
        if (!message.isEmpty()) label(message, 16, 0xffa13a27);
        if (paired) label(vault.id(), 20, GREEN).setTypeface(Typeface.MONOSPACE);
        label(paired ?
            "PC의 IWID Input Security에서 확인 시작 또는 연결 해제를 누르세요. 직접 요청한 QR만 스캔하세요." :
            "Windows에서 IWID Input Security를 열고 ‘IWID Auth 연결’을 선택하세요. 내 PC에 표시된 QR을 카메라로 읽습니다.", 17, INK);
        button(paired ? "요청 QR 스캔" : "연결 QR 스캔", this::scan);
        if (paired) button("이 휴대폰의 연결 지우기", () -> {
            page("연결을 지울까요?");
            label("먼저 PC에서 연결 해제를 완료하세요. 휴대폰에서만 지우면 이 PC의 승인번호를 다시 만들 수 없습니다.", 17, INK);
            button("기기 인증 후 지우기", () -> prompt(null, "이 휴대폰의 연결 지우기"));
            button("취소", () -> home(""));
        });
        label("이 앱은 IWID Input Security 전용입니다. 인터넷 연결이 필요 없으며 다른 계정의 QR을 등록할 수 없습니다.", 14, GREEN);
    }

    private void scan() {
        if (!getSystemService(KeyguardManager.class).isDeviceSecure()) {
            home("먼저 Android 설정에서 기기 잠금을 설정하세요."); return;
        }
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, 1); return;
        }
        reset();
        page("QR 스캔");
        label("QR 전체가 보이도록 맞춰 주세요. 화면에 비친 QR을 다른 사람과 공유하지 마세요.", 16, INK);
        scanner = new Scanner(this);
        panel.addView(scanner, -1, dp(290));
        button("취소", () -> home(""));
        ui.postDelayed(() -> home("스캔 시간이 끝났습니다."), 90000);
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code != 1) return;
        if (results.length == 1 && results[0] == PackageManager.PERMISSION_GRANTED) scan();
        else home("QR 스캔에는 카메라 권한이 필요합니다. 앱 설정에서 허용할 수 있습니다.");
    }

    void receive(String wire) {
        reset();
        try {
            pending = new Request(wire, now());
            limit = SystemClock.elapsedRealtime() + (pending.expires - now()) * 1000;
            if (pending.pairing() != vault.id().isEmpty() ||
                (!pending.pairing() && !pending.id.equals(vault.id()))) {
                home("연결 상태가 다릅니다. 등록한 PC와 요청 종류를 확인하세요."); return;
            }
            if (!pending.pairing()) vault.verify(pending);
            page(pending.action());
            label(pending.id, 20, GREEN).setTypeface(Typeface.MONOSPACE);
            label("PC의 연결 ID와 위 번호가 같고 직접 시작한 요청일 때만 승인하세요.", 17, INK);
            button("기기 인증으로 승인", () -> {
                try {
                    if (valid()) prompt(vault.prepare(pending), pending.action());
                    else home("요청이 만료되었습니다.");
                } catch (Exception e) { home("기기 잠금과 보안 저장소를 확인하세요."); }
            });
            button("취소", () -> home(""));
            ui.postDelayed(() -> home("요청이 만료되었습니다."), Math.max(0, limit - SystemClock.elapsedRealtime()));
        } catch (Exception e) { home("요청을 확인할 수 없습니다. QR과 두 기기의 자동 시간을 확인하세요."); }
    }

    private boolean valid() {
        return pending != null && pending.valid(now()) && SystemClock.elapsedRealtime() < limit;
    }

    private void prompt(Mac mac, String title) {
        if (auth != null) return;
        final int ticket = generation;
        try {
            auth = new CancellationSignal();
            BiometricPrompt prompt = new BiometricPrompt.Builder(this).setTitle(title)
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG | Authenticators.DEVICE_CREDENTIAL)
                .build();
            BiometricPrompt.AuthenticationCallback cb = new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationError(int code, CharSequence ignored) {
                    if (ticket == generation) home("인증을 완료하지 못했습니다.");
                }
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    if (ticket != generation) return;
                    auth = null;
                    try {
                        if (mac == null) {
                            vault.clear();
                            home("이 휴대폰에서 연결을 지웠습니다."); return;
                        }
                        if (!valid()) { home("요청이 만료되었습니다."); return; }
                        String answer = pending.respond(result.getCryptoObject().getMac());
                        vault.commit(pending);
                        boolean enrollment = pending.pairing();
                        boolean unlink = pending.purpose.equals("U");
                        reset();
                        visibleCode = true;
                        page("PC에 입력할 승인번호");
                        label(answer, 36, GREEN).setTypeface(Typeface.MONOSPACE);
                        label("요청을 시작한 PC 화면에만 입력하세요. 다른 사람에게 알려 주지 마세요.", 17, INK);
                        label(enrollment ? "PC에서 연결이 끝나지 않았다면 이 휴대폰의 연결을 지운 뒤 다시 등록하세요." :
                            unlink ? "PC에서 해제를 마친 후 휴대폰의 연결도 지우세요." : "이 번호는 이번 요청에만 사용됩니다.", 15, INK);
                        button("번호 숨기기", () -> home(""));
                        ui.postDelayed(() -> home(""), Math.max(0, limit - SystemClock.elapsedRealtime()));
                    } catch (Exception e) { home("승인에 실패했습니다. 다시 시도하세요."); }
                }
            };
            if (mac == null) prompt.authenticate(auth, getMainExecutor(), cb);
            else prompt.authenticate(new BiometricPrompt.CryptoObject(mac), auth, getMainExecutor(), cb);
        } catch (Exception e) { home("사용할 수 있는 기기 인증이 없습니다."); }
    }

    @Override protected void onPause() {
        if (visibleCode) home("");
        super.onPause();
    }

    @Override protected void onResume() {
        super.onResume();
        if (visibleCode && SystemClock.elapsedRealtime() >= limit) home("");
    }

    @Override protected void onStop() {
        if (scanner != null || visibleCode || (auth == null && pending != null)) home("");
        super.onStop();
    }

    @Override protected void onDestroy() { reset(); super.onDestroy(); }
}
