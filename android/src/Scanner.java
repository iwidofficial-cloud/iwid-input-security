// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import android.graphics.ImageFormat;
import android.hardware.Camera;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.widget.FrameLayout;
import android.view.Gravity;
import java.util.Arrays;
import java.util.List;

// Only the Y plane of one in-memory frame at a time. No image files or network.
@SuppressWarnings("deprecation")
final class Scanner extends FrameLayout implements SurfaceHolder.Callback, AutoCloseable {
    private final Main host;
    private final HandlerThread thread = new HandlerThread("QR");
    private final Handler worker;
    private final SurfaceView surface;
    private Camera camera;
    private int width, height;
    private volatile boolean closed;

    Scanner(Main activity) {
        super(activity);
        host = activity;
        thread.start();
        worker = new Handler(thread.getLooper());
        surface = new SurfaceView(activity);
        surface.setSecure(true);
        surface.getHolder().addCallback(this);
        addView(surface, new LayoutParams(-1, -1, Gravity.CENTER));
    }

    @Override public void surfaceCreated(SurfaceHolder holder) {
        worker.post(() -> {
            if (closed) return;
            try {
                int which = -1;
                Camera.CameraInfo info = new Camera.CameraInfo();
                for (int i = 0; i < Camera.getNumberOfCameras(); i++) {
                    Camera.getCameraInfo(i, info);
                    if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) { which = i; break; }
                }
                if (which < 0) throw new IllegalStateException();
                camera = Camera.open(which);
                int turn = (info.orientation - host.getDisplay().getRotation() * 90 + 360) % 360;
                camera.setDisplayOrientation(turn);
                Camera.Parameters p = camera.getParameters();
                Camera.Size best = null;
                for (Camera.Size s : p.getSupportedPreviewSizes()) {
                    if (best == null || Math.abs(s.width - 1280) < Math.abs(best.width - 1280))
                        best = s;
                }
                width = best.width;
                height = best.height;
                p.setPreviewSize(width, height);
                p.setPreviewFormat(ImageFormat.NV21);
                List<String> focus = p.getSupportedFocusModes();
                if (focus.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE))
                    p.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
                else if (focus.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_VIDEO))
                    p.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_VIDEO);
                camera.setParameters(p);
                post(() -> {
                    if (closed) return;
                    float ratio = turn % 180 == 0 ? (float) width / height : (float) height / width;
                    int w = Math.max(getWidth(), Math.round(getHeight() * ratio));
                    surface.setLayoutParams(new LayoutParams(w, Math.round(w / ratio), Gravity.CENTER));
                });
                camera.setPreviewDisplay(holder);
                camera.startPreview();
                next();
            } catch (Exception e) { failed(); }
        });
    }

    private void next() {
        if (closed) return;
        try {
            camera.setOneShotPreviewCallback((bytes, source) -> {
                if (closed) return;
                if (bytes == null) { failed(); return; }
                try {
                    String wire = Decoder.read(bytes, width, height);
                    host.runOnUiThread(() -> { if (!closed) host.receive(wire); });
                } catch (Exception e) {
                    worker.postDelayed(this::next, 120);
                } finally { Arrays.fill(bytes, (byte) 0); }
            });
        } catch (RuntimeException e) { failed(); }
    }

    private void failed() {
        host.runOnUiThread(() -> { if (!closed) host.home("후면 카메라를 열 수 없습니다. 권한을 확인하세요."); });
    }

    @Override public void surfaceChanged(SurfaceHolder h, int format, int w, int t) {}
    @Override public void surfaceDestroyed(SurfaceHolder h) { close(); }
    @Override public void close() {
        if (closed) return;
        closed = true;
        worker.post(() -> {
            if (camera != null) {
                try { camera.stopPreview(); } catch (RuntimeException ignored) {}
                camera.release();
                camera = null;
            }
            thread.quitSafely();
        });
    }
}
