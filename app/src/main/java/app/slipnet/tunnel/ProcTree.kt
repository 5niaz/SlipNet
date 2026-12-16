package app.slipnet.tunnel

import java.io.File

/**
 * Child-process tree helpers over /proc (no Android API; an app can read and
 * signal its own uid's processes). Used to make sure grandchildren such as
 * Psiphon (spawned by Aether) die with their parent.
 */
object ProcTree {
    /** PID of a [Process] started by this app (java.lang.UNIXProcess / ProcessImpl "pid" field). */
    fun pidOf(p: Process): Int? {
        var c: Class<*>? = p.javaClass
        while (c != null) {
            try {
                val f = c.getDeclaredField("pid")
                f.isAccessible = true
                return (f.get(p) as? Number)?.toInt()?.takeIf { it > 0 }
            } catch (_: NoSuchFieldException) {
                c = c.superclass
            } catch (_: Exception) {
                return null
            }
        }
        return null
    }

    /** Parent PID from /proc/<pid>/stat, or null. */
    private fun ppidOf(pid: Int): Int? = try {
        val stat = File("/proc/$pid/stat").readText()
        // comm may contain spaces/parens: fields after the last ')' are "state ppid ..."
        stat.substring(stat.lastIndexOf(')') + 2).split(' ').getOrNull(1)?.toIntOrNull()
    } catch (_: Exception) { null }

    private fun allPids(): List<Int> =
        File("/proc").list()?.mapNotNull { it.toIntOrNull() } ?: emptyList()

    /** All descendants of [root] (children first-level then deeper). */
    fun descendants(root: Int): List<Int> {
        val parentOf = allPids().associateWith { ppidOf(it) }
        val out = mutableListOf<Int>()
        var frontier = listOf(root)
        while (frontier.isNotEmpty() && out.size < 256) {
            val next = parentOf.filter { (_, pp) -> pp != null && pp in frontier }.keys.filter { it !in out && it != root }
            out += next
            frontier = next
        }
        return out
    }

    /** Arguments of a process (NUL-separated /proc/<pid>/cmdline), or empty. */
    private fun argsOf(pid: Int): List<String> = try {
        File("/proc/$pid/cmdline").readText().split('\u0000').filter { it.isNotEmpty() }
    } catch (_: Exception) { emptyList() }

    /** PIDs of live processes having an argument equal to [path] or under [path]/. */
    fun pidsWithArgUnder(path: String): List<Int> {
        val me = selfPid()
        return allPids().filter { pid ->
            pid != me && argsOf(pid).any { a -> a == path || a.startsWith("$path/") || a.contains("=$path") }
        }
    }

    fun isAlive(pid: Int): Boolean = File("/proc/$pid").exists()

    /** SIGKILL each pid (own-uid processes only; failures ignored). */
    fun kill(pids: Collection<Int>) {
        if (pids.isEmpty()) return
        try {
            val p = ProcessBuilder(listOf("kill", "-9") + pids.map { it.toString() })
                .redirectErrorStream(true).start()
            try { p.inputStream.readBytes() } catch (_: Exception) {}
            p.waitFor()
        } catch (_: Exception) {}
    }

    /** This process' PID from /proc/self (avoids android.os.Process for plain-JVM tests). */
    private fun selfPid(): Int = try {
        File("/proc/self").canonicalFile.name.toInt()
    } catch (_: Exception) { -1 }
}
