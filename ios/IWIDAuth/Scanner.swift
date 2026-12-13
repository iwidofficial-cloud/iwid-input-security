// SPDX-License-Identifier: MIT
import AVFoundation
import SwiftUI
import UIKit

struct Camera: UIViewControllerRepresentable {
    let result: (String?) -> Void
    func makeUIViewController(context: Context) -> Scanner {
        let camera = Scanner()
        camera.result = result
        return camera
    }
    func updateUIViewController(_ view: Scanner, context: Context) {}
    static func dismantleUIViewController(_ view: Scanner, coordinator: ()) { view.stop() }
}

final class Scanner: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var result: ((String?) -> Void)?
    private let session = AVCaptureSession()
    private let worker = DispatchQueue(label: "kr.iwid.auth.camera")
    private lazy var layer = AVCaptureVideoPreviewLayer(session: session)

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
            DispatchQueue.main.async {
                guard let self = self, self.result != nil else { return }
                if allowed { self.start() } else { self.finish(nil) }
            }
        }
    }

    private func start() {
        let output = AVCaptureMetadataOutput()
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { finish(nil); return }
        session.addInput(input)
        guard session.canAddOutput(output) else { finish(nil); return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        guard output.availableMetadataObjectTypes.contains(.qr) else { finish(nil); return }
        output.metadataObjectTypes = [.qr]
        worker.async { [session] in session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        layer.frame = view.bounds
        if let rotation = view.window?.windowScene?.interfaceOrientation,
           let orientation = AVCaptureVideoOrientation(rawValue: rotation.rawValue),
           layer.connection?.isVideoOrientationSupported == true {
            layer.connection?.videoOrientation = orientation
        }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        guard metadataObjects.count == 1,
              let qr = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              qr.type == .qr, let value = qr.stringValue else { return }
        finish(value)
    }

    private func finish(_ value: String?) {
        let callback = result
        stop()
        callback?(value)
    }

    func stop() {
        result = nil
        worker.async { [session] in if session.isRunning { session.stopRunning() } }
    }
}
