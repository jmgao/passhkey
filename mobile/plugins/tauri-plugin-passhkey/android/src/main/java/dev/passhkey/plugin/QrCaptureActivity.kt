package dev.passhkey.plugin

import android.os.Bundle
import android.view.MotionEvent
import com.journeyapps.barcodescanner.CaptureActivity

/**
 * Portrait-locked QR scanner activity backed by zxing-android-embedded.
 * Protected with FLAG_SECURE and overlay hiding so QR pairing tokens cannot be captured by screen
 * recording, recent-apps snapshots, or obscured by untrusted overlays.
 */
class QrCaptureActivity : CaptureActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.applyOverlayProtection()
        super.onCreate(savedInstanceState)
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (shouldBlockTouch(ev)) return false
        return super.dispatchTouchEvent(ev)
    }
}
