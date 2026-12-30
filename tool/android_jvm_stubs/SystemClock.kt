package android.os

object SystemClock {
    @Volatile var offsetMs: Long = 0L

    fun elapsedRealtime(): Long = System.nanoTime() / 1_000_000L + offsetMs
}
