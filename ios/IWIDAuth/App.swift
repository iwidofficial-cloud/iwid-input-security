// SPDX-License-Identifier: MIT
import Combine
import LocalAuthentication
import SwiftUI

@main
struct IWIDAuthApp: App {
    var body: some Scene {
        WindowGroup { AuthView() }
    }
}

struct AuthView: View {
    @Environment(\.scenePhase) private var phase
    @State private var identifier: String?
    @State private var pending: Request?
    @State private var response: String?
    @State private var warning = ""
    @State private var scanning = false
    @State private var captured = UIScreen.main.isCaptured
    @State private var deleting = false
    @State private var busy: LAContext?
    @State private var remaining = 0
    @State private var scanDeadline: TimeInterval = 0
    @State private var generation = UUID()
    private let pulse = Timer.publish(every: 0.5, on: .main, in: .common).autoconnect()
    private let green = Color(red: 0.02, green: 0.35, blue: 0.29)

    var body: some View {
        ZStack {
            Color(red: 0.95, green: 0.97, blue: 0.96).ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    Label("IWID   /   AUTH     1.4.1", systemImage: "lock.shield.fill")
                        .foregroundStyle(green).font(.headline)
                    content
                }
                .padding(26).frame(maxWidth: 550, alignment: .leading)
                .disabled(busy != nil)
            }
            .privacySensitive()
            if phase != .active || captured {
                Color.white.ignoresSafeArea()
                Label(captured ? "화면 공유를 종료하세요." : "IWID Auth", systemImage: "lock.fill")
            }
        }
        .preferredColorScheme(.light)
        .tint(green)
        .onAppear { reload() }
        .onChange(of: phase) { state in
            if state == .background || (state != .active && response != nil) { reset() }
            if state == .active { reload(); tick() }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
            if captured { reset() }
        }
        .onReceive(pulse) { _ in tick() }
        .alert("이 iPhone에서 연결을 지울까요?", isPresented: $deleting) {
            Button("기기 인증 후 지우기", role: .destructive) { authenticate(removing: true) }
            Button("취소", role: .cancel) {}
        } message: {
            Text("먼저 PC에서 연결을 해제하세요. 휴대폰에서 지우면 승인번호를 다시 만들 수 없습니다.")
        }
    }

    @ViewBuilder private var content: some View {
        if scanning {
            Text("QR 스캔").font(.largeTitle.bold())
            Text("내 PC의 IWID Input Security에서 직접 요청한 QR 한 개만 비추세요.")
            Camera(result: receive).frame(height: 300).clipShape(RoundedRectangle(cornerRadius: 18))
            control("취소") { reset() }
        } else if let request = pending {
            Text(request.action.title).font(.largeTitle.bold())
            Text(request.identifier).font(.title3.monospaced()).foregroundStyle(green)
            if let digits = response {
                Text("PC에 입력할 승인번호")
                Text(digits).font(.system(size: 42, weight: .bold, design: .monospaced))
                    .minimumScaleFactor(0.6).lineLimit(1).privacySensitive()
                Text("이 PC의 IWID Input Security에만 입력하세요. 다른 사람과 공유하지 마세요.")
                if request.action == .enroll {
                    Text("PC 연결에 실패하면 이 iPhone의 연결을 지운 뒤 새로 등록하세요.")
                } else if request.action == .unlink {
                    Text("PC에서 해제가 끝나면 이 iPhone의 연결도 지우세요.")
                }
                control("번호 숨기기") { reset() }
            } else {
                Text("PC의 연결 ID와 요청 종류를 대조하세요. 직접 시작한 요청만 승인하세요.")
                control("기기 인증으로 승인") { authenticate(removing: false) }
                Button("취소") { reset() }
            }
            Text("남은 시간  \(remaining)초").font(.subheadline.monospacedDigit())
        } else {
            Text(identifier == nil ? "내 PC 연결하기" : "연결된 PC").font(.largeTitle.bold())
            if let id = identifier {
                Text(id).font(.title3.monospaced()).foregroundStyle(green)
                Text("Windows에서 확인 시작 또는 연결 해제를 누른 뒤 요청 QR을 스캔하세요.")
            } else {
                Text("Windows에서 IWID Input Security를 열고 ‘IWID Auth 연결’을 선택하세요. 등록 QR을 공유하거나 저장하지 마세요.")
            }
            if !warning.isEmpty { Text(warning).foregroundStyle(.red) }
            control(identifier == nil ? "연결 QR 스캔" : "요청 QR 스캔") {
                warning = ""
                scanDeadline = Request.uptime + 90
                scanning = true
            }
            if identifier != nil {
                Button("이 iPhone의 연결 지우기", role: .destructive) { deleting = true }
            }
            Text("기기 잠금이 필요합니다. 인터넷, 계정 가입, 다른 인증 앱이 필요하지 않습니다.")
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private func control(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).bold().padding(.vertical, 10).frame(maxWidth: .infinity)
        }.buttonStyle(.borderedProminent)
    }

    private func tick() {
        if scanning && Request.uptime >= scanDeadline { reset("스캔 시간이 끝났습니다.") }
        if let item = pending {
            remaining = item.remaining()
            if remaining < 1 { reset("요청이 만료되었습니다.") }
        }
    }

    private func reload() {
        do { identifier = try Vault.identifier() }
        catch { warning = "기기 잠금과 키체인 상태를 확인하세요." }
    }

    private func reset(_ message: String = "") {
        generation = UUID()
        busy?.invalidate()
        busy = nil
        scanning = false
        response = nil
        pending = nil
        warning = message
        if phase == .active { reload() }
    }

    private func receive(_ wire: String?) {
        guard scanning, !captured else { return }
        scanning = false
        guard let wire = wire else { reset("후면 카메라 권한과 사용 상태를 확인하세요."); return }
        do {
            let item = try Request(wire)
            let saved = try Vault.identifier()
            guard item.action == .enroll ? saved == nil : saved == item.identifier
            else { throw AuthFailure.mismatch }
            pending = item
            remaining = item.remaining()
        } catch { reset("등록 상태, 연결 ID, QR과 두 기기의 시간을 확인하세요.") }
    }

    private func authenticate(removing: Bool) {
        guard phase == .active, !captured, busy == nil else { return }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            reset("먼저 기기 잠금을 설정하세요.")
            return
        }
        let ticket = generation
        let title = removing ? "이 iPhone의 연결 지우기" : pending?.action.title
        guard let title = title else { return }
        busy = context
        Task { @MainActor in
            defer { context.invalidate() }
            do {
                let approved = try await context.evaluatePolicy(.deviceOwnerAuthentication,
                                                               localizedReason: title)
                guard generation == ticket, approved, !captured, phase != .background else {
                    throw AuthFailure.authentication
                }
                if removing, let id = identifier {
                    try Vault.remove(identifier: id, context: context)
                    reset("이 iPhone에서 연결을 지웠습니다.")
                    return
                }
                guard !removing, let item = pending, item.remaining() > 0 else {
                    throw AuthFailure.expired
                }
                let pair: Pairing
                if item.action == .enroll {
                    var secret = try item.enrollment()
                    defer { secret.resetBytes(in: 0..<secret.count) }
                    try Vault.add(secret, identifier: item.identifier)
                    pair = try Pairing(identifier: item.identifier, secret: secret)
                } else {
                    pair = try Vault.load(identifier: item.identifier, context: context)
                }
                response = try item.answer(using: pair)
                busy = nil
                remaining = item.remaining()
            } catch {
                if generation == ticket { reset("승인하지 못했습니다. 기기 잠금, 요청과 시간을 확인하세요.") }
            }
        }
    }
}
