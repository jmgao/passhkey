package dev.passhkey.plugin

import android.content.Context
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager

internal fun remainingMillis(expiresAtSeconds: Long, nowMs: Long = System.currentTimeMillis()): Long {
    if (expiresAtSeconds <= 0L) return 0L
    if (expiresAtSeconds > Long.MAX_VALUE / 1000L) return Long.MAX_VALUE
    return expiresAtSeconds * 1000L - nowMs
}

internal fun isTouchObscured(event: MotionEvent): Boolean {
    val mask = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
    return (event.flags and mask) != 0
}

internal fun shouldBlockTouch(event: MotionEvent): Boolean =
    event.actionMasked != MotionEvent.ACTION_CANCEL && isTouchObscured(event)

internal fun Window.applyOverlayProtection() {
    addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    setHideOverlayWindows(true)
}

internal fun Window.installObscuredTouchFilter() {
    val current = callback ?: return
    if (current !is ObscuredTouchWindowCallback) {
        callback = ObscuredTouchWindowCallback(current)
    }
}

private class ObscuredTouchWindowCallback(
    private val delegate: Window.Callback,
) : Window.Callback by delegate {
    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (shouldBlockTouch(event)) return false
        return delegate.dispatchTouchEvent(event)
    }
}

/** Simple wrapping row for status chips so a long hostname never pushes sibling chips off-screen. */
internal class ChipFlowLayout(
    context: Context,
    private val horizontalGapPx: Int,
    private val verticalGapPx: Int,
) : ViewGroup(context) {
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val widthMode = MeasureSpec.getMode(widthMeasureSpec)
        val maxWidth = if (widthMode == MeasureSpec.UNSPECIFIED) {
            Int.MAX_VALUE / 2
        } else {
            (MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight).coerceAtLeast(0)
        }
        val childWidthSpec = if (widthMode == MeasureSpec.UNSPECIFIED) {
            MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
        } else {
            MeasureSpec.makeMeasureSpec(maxWidth, MeasureSpec.AT_MOST)
        }
        val childHeightSpec = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)

        var lineWidth = 0
        var lineHeight = 0
        var usedWidth = 0
        var totalHeight = 0
        var hasVisible = false

        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (child.visibility == View.GONE) continue
            hasVisible = true
            child.measure(childWidthSpec, childHeightSpec)
            val cw = child.measuredWidth
            val ch = child.measuredHeight
            val needed = if (lineWidth == 0) cw else lineWidth + horizontalGapPx + cw
            if (lineWidth > 0 && needed > maxWidth) {
                usedWidth = maxOf(usedWidth, lineWidth)
                totalHeight += lineHeight + verticalGapPx
                lineWidth = cw
                lineHeight = ch
            } else {
                lineWidth = needed
                lineHeight = maxOf(lineHeight, ch)
            }
        }
        if (hasVisible) {
            usedWidth = maxOf(usedWidth, lineWidth)
            totalHeight += lineHeight
        }
        setMeasuredDimension(
            resolveSize(usedWidth + paddingLeft + paddingRight, widthMeasureSpec),
            resolveSize(totalHeight + paddingTop + paddingBottom, heightMeasureSpec),
        )
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val availWidth = (r - l - paddingLeft - paddingRight).coerceAtLeast(0)
        val rtl = layoutDirection == View.LAYOUT_DIRECTION_RTL
        val row = ArrayList<View>(childCount)
        var lineWidth = 0
        var lineHeight = 0
        var y = paddingTop

        fun placeRow() {
            if (row.isEmpty()) return
            var cursor = if (rtl) r - l - paddingRight else paddingLeft
            for (child in row) {
                val cw = child.measuredWidth
                val ch = child.measuredHeight
                val top = y + (lineHeight - ch) / 2
                if (rtl) {
                    child.layout(cursor - cw, top, cursor, top + ch)
                    cursor -= cw + horizontalGapPx
                } else {
                    child.layout(cursor, top, cursor + cw, top + ch)
                    cursor += cw + horizontalGapPx
                }
            }
            y += lineHeight + verticalGapPx
            row.clear()
            lineWidth = 0
            lineHeight = 0
        }

        for (i in 0 until childCount) {
            val child = getChildAt(i)
            if (child.visibility == View.GONE) continue
            val cw = child.measuredWidth
            val ch = child.measuredHeight
            val needed = if (row.isEmpty()) cw else lineWidth + horizontalGapPx + cw
            if (row.isNotEmpty() && needed > availWidth) {
                placeRow()
            }
            row.add(child)
            lineWidth = if (row.size == 1) cw else lineWidth + horizontalGapPx + cw
            lineHeight = maxOf(lineHeight, ch)
        }
        placeRow()
    }
}
