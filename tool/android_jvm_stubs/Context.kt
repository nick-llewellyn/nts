package android.content

class Context {
    var reads = 0
    val applicationContext: Context
        get() {
            reads++
            return this
        }

    fun getClassLoader(): ClassLoader = Context::class.java.classLoader
}
