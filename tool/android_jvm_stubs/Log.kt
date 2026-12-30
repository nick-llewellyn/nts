package android.util

object Log {
    @Volatile var onError: ((String, String, Throwable) -> Unit)? = null
    @Volatile var onWarn: ((String, String) -> Unit)? = null

    fun e(tag: String, message: String, cause: Throwable): Int {
        onError?.invoke(tag, message, cause)
        return 0
    }

    fun e(tag: String, message: String): Int = 0

    fun w(tag: String, message: String): Int {
        onWarn?.invoke(tag, message)
        return 0
    }
}
