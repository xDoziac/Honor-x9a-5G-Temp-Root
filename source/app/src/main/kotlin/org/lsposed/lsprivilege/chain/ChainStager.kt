package org.lsposed.lsprivilege.chain

import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Stages a [DeviceChain]'s files from the APK into its home directory. Runs inside the
 * Shizuku UserService (shell uid), so the app's private storage is not an option: the
 * files are read straight out of the APK and land in a shell-owned directory.
 *
 * Every file is written next to its target and renamed over it, because a chain leaves
 * its exploit parked for the rest of the boot and a running executable cannot be written
 * in place. A staged copy that already hashes to the APK's entry is left alone.
 */
object ChainStager {
    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { String.format(Locale.ROOT, "%02x", it) }

    /** Reads [input] to the end, hashing it and optionally copying it to [sink]. */
    private fun pump(input: InputStream, sink: OutputStream?): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1 shl 16)
        input.use {
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
                sink?.write(buffer, 0, read)
            }
        }
        return hex(digest.digest())
    }

    private fun sha256(file: File): String = pump(file.inputStream(), null)

    /**
     * Writable by the owner only, whatever made the file. After a chain the kernel is permissive,
     * so the mode is what keeps an app from replacing a file the chain runs as root.
     */
    private fun ownerWritableOnly(file: File): Boolean =
        file.setWritable(false, false) && file.setWritable(true, true)

    /** Stages every chain file, verifying each against the APK, and returns the entry point. */
    fun stage(sourceDir: String, chain: DeviceChain, onLog: (String) -> Unit): File {
        val home = File(chain.homeDir).apply {
            require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
        }
        ZipFile(sourceDir).use { zip ->
            for (name in chain.files) {
                val entry = zip.getEntry("assets/${chain.assetDir}/$name")
                    ?: error("chain asset missing from the APK: $name")
                val target = File(home, name)
                val staging = File(home, "$name.staging")
                val want = FileOutputStream(staging).use { output ->
                    zip.getInputStream(entry).use { input ->
                        val hash = pump(input, output)
                        output.fd.sync()
                        hash
                    }
                }
                if (target.isFile && sha256(target) == want) {
                    staging.delete()
                    // Left in place, but not as an app-writable file an earlier run may have left.
                    check(ownerWritableOnly(target)) { "cannot restrict ${target.absolutePath}" }
                    onLog("<s> staged ${target.absolutePath} already matches the APK")
                    continue
                }
                check(sha256(staging) == want) { "staged $name does not match the APK" }
                check(staging.renameTo(target)) { "cannot replace ${target.absolutePath}" }
                // Binaries and the script run from here; the payload files are only read.
                check(target.setExecutable(!name.contains('.') || name.endsWith(".sh")))
                check(target.setReadable(true, true))
                check(ownerWritableOnly(target)) { "cannot restrict ${target.absolutePath}" }
                onLog("<s> staged ${target.absolutePath} sha256=$want")
            }
        }
        return File(home, chain.script)
    }
}
