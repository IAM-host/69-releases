package com.example.wheelprobe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/** Silent updates for the main application, using the device owner's pregranted su access. */
object AppUpdater {
    private const val TAG = "EUNORA_UPDATE"
    private const val PREFS = "eunora_updater_private"
    private const val VERSION_URL = "https://eunora-worker.eunora.workers.dev/app-version"
    private const val IMMEDIATE_WORK = "eunora_update_check"
    private const val PERIODIC_WORK = "eunora_update_periodic"
    internal const val EXPECTED_VERSION = "expected_version"
    private const val MAX_APK_BYTES = 30L * 1024 * 1024
    private const val MIN_APK_BYTES = 1024L
    private const val MAX_METADATA_BYTES = 16 * 1024
    private const val DOWNLOAD_TIMEOUT_MS = 150_000L
    private const val PENDING_TIMEOUT_MS = 5 * 60_000L
    private val setupExecutor = Executors.newSingleThreadExecutor()
    private val stateLock = Any()
    private val installLock = Any()
    private val sha256Pattern = Regex("[0-9a-fA-F]{64}")
    private val releasePath = Regex("/IAM-host/69-releases/releases/download/[^/]+/[^/]+\\.apk")
    private val downloadHosts = setOf(
        "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
        "github-releases.githubusercontent.com"
    )

    /** Called by the authorized main-app startup. The one-time root grant runs off the UI thread. */
    fun start(context: Context) {
        val app = context.applicationContext
        schedulePeriodic(app)
        setupExecutor.execute {
            try {
                reconcile(app)
                val shouldRequestRoot = synchronized(stateLock) {
                    val prefs = prefs(app)
                    val now = System.currentTimeMillis()
                    val lastProbe = prefs.getLong("root_probe_at", 0)
                    // A restored preference is not a grant on this device. Recheck only on
                    // authorized startup, allowing recovery after the owner changes su policy.
                    if (rootReady(app) || (lastProbe > 0 && now >= lastProbe && now - lastProbe < 60_000)) false
                    else prefs.edit().putBoolean("root_setup_requested", true).putLong("root_probe_at", now).commit()
                }
                if (shouldRequestRoot) {
                    val root = runRoot("id", 35)
                    val granted = root.exitCode == 0 && Regex("(^|\\s)uid=0(?:\\D|$)").containsMatchIn(root.output)
                    if (granted) rootMarker(app).writeText("granted") else rootMarker(app).delete()
                    prefs(app).edit().putBoolean("root_granted", granted).commit()
                    record(app, if (granted) "root_ready" else "root_unavailable")
                }
            } catch (_: Exception) {
                record(app, "root_setup_failed")
            } finally {
                requestUpdate(app)
            }
        }
    }

    /** An FCM hint is only a wakeup signal; the fixed HTTPS manifest remains authoritative. */
    fun requestUpdate(context: Context, expectedVersionCode: Int = 0) {
        val app = context.applicationContext
        val expected = expectedVersionCode.coerceAtLeast(0)
        synchronized(stateLock) {
            val prefs = prefs(app)
            if (expected.toLong() > prefs.getLong("wanted_version", 0)) {
                prefs.edit().putLong("wanted_version", expected.toLong()).commit()
            }
        }
        schedulePeriodic(app)
        val request = OneTimeWorkRequestBuilder<EunoraUpdateWorker>()
            .setConstraints(networkConstraints())
            .setInputData(workDataOf(EXPECTED_VERSION to expected))
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
            .apply {
                // minSdk 32 uses expedited jobs without an update notification.
                // A high-priority FCM hint gets the best available scheduling window.
                if (expected > 0) setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            }
            .build()
        // Append so a newer FCM hint cannot disappear behind an already running check.
        WorkManager.getInstance(app).enqueueUniqueWork(IMMEDIATE_WORK, ExistingWorkPolicy.APPEND_OR_REPLACE, request)
    }

    /** Package replacement and boot both reconcile the installed version through durable work. */
    fun onInstalled(context: Context) = requestUpdate(context)

    fun currentVersionCode(context: Context): Int = installedVersion(context).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    private fun schedulePeriodic(context: Context) {
        val periodic = PeriodicWorkRequestBuilder<EunoraUpdateWorker>(1, TimeUnit.HOURS)
            .setConstraints(networkConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(PERIODIC_WORK, ExistingPeriodicWorkPolicy.KEEP, periodic)
    }

    private fun networkConstraints() = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun rootMarker(context: Context) = File(context.noBackupFilesDir, "eunora-update-root-grant")
    private fun rootReady(context: Context) = prefs(context).getBoolean("root_granted", false) && rootMarker(context).isFile
    private fun updateDir(context: Context) = File(context.noBackupFilesDir, "eunora-updates").apply {
        check(isDirectory || mkdirs()) { "update_directory" }
    }

    internal fun performUpdate(context: Context, expectedVersion: Int, stopped: () -> Boolean): Boolean = synchronized(installLock) {
        try {
            if (reconcile(context)) return@synchronized true
            val current = installedVersion(context)
            val expected = maxOf(expectedVersion.toLong(), prefs(context).getLong("wanted_version", 0))
            val manifest = fetchManifest()
            val version = integer(manifest, "versionCode")
            if (version < 0) throw InvalidUpdate("invalid_version")
            // A new release can reach FCM before the distributed manifest has propagated.
            if (version < expected && current < expected) throw RetryUpdate("manifest_pending")
            if (version <= current) {
                record(context, "up_to_date", current)
                return@synchronized false
            }
            if (!rootReady(context)) {
                record(context, "root_unavailable", version)
                return@synchronized false
            }
            val digest = manifest.optString("sha256", "")
            if (!sha256Pattern.matches(digest)) throw InvalidUpdate("invalid_sha256")
            val url = manifest.optString("apkUrl", "")
            validateUrl(url, initial = true)
            val expectedSize = integer(manifest, "sizeBytes")
            if (expectedSize !in MIN_APK_BYTES..MAX_APK_BYTES) throw InvalidUpdate("invalid_size")
            val apk = File.createTempFile("release-", ".apk", updateDir(context))
            try {
                record(context, "downloading", version)
                download(url, apk, digest.lowercase(Locale.ROOT), expectedSize, stopped)
                verifyPackage(context, apk, version)
                if (stopped()) throw InterruptedIOException("stopped")
                // Periodic and immediate work can overlap; the process lock plus this second
                // version check prevents duplicate installs or a downgrade after another install.
                if (version <= installedVersion(context)) return@synchronized false
                handOffInstall(context, apk, version, digest.lowercase(Locale.ROOT))
            } finally {
                apk.delete()
            }
            true
        } catch (error: InvalidUpdate) {
            record(context, error.reason)
            false
        } catch (error: RetryUpdate) {
            record(context, error.reason)
            true
        } catch (_: IOException) {
            record(context, "network_or_io_failure")
            true
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            record(context, "interrupted")
            true
        } catch (_: Exception) {
            record(context, "check_failed")
            true
        }
    }

    private fun fetchManifest(): JSONObject {
        val connection = connection(VERSION_URL)
        try {
            requireHttpOk(connection.responseCode)
            if (connection.contentLengthLong > MAX_METADATA_BYTES) throw InvalidUpdate("metadata_too_large")
            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                val deadline = SystemClock.elapsedRealtime() + 30_000
                while (true) {
                    if (SystemClock.elapsedRealtime() > deadline) throw IOException("metadata_timeout")
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (output.size() + count > MAX_METADATA_BYTES) throw InvalidUpdate("metadata_too_large")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            val json = try { JSONObject(String(bytes, Charsets.UTF_8)) } catch (_: Exception) {
                throw InvalidUpdate("invalid_metadata")
            }
            if (json.opt("ok") != true) throw RetryUpdate("manifest_unavailable")
            return json
        } finally {
            connection.disconnect()
        }
    }

    private fun integer(json: JSONObject, key: String): Long {
        val value = json.opt(key)?.toString() ?: throw InvalidUpdate("invalid_$key")
        if (!Regex("[0-9]{1,19}").matches(value)) throw InvalidUpdate("invalid_$key")
        return value.toLongOrNull() ?: throw InvalidUpdate("invalid_$key")
    }

    private fun connection(url: String): HttpsURLConnection = (URL(url).openConnection() as HttpsURLConnection).apply {
        connectTimeout = 15_000
        readTimeout = 15_000
        instanceFollowRedirects = false
        requestMethod = "GET"
        setRequestProperty("Accept-Encoding", "identity")
        setRequestProperty("User-Agent", "EUNORA-Updater")
    }

    private fun validateUrl(value: String, initial: Boolean): URI {
        val uri = try { URI(value) } catch (_: Exception) { throw InvalidUpdate("invalid_download_url") }
        val host = uri.host?.lowercase(Locale.ROOT)
        if (uri.scheme != "https" || host !in downloadHosts || uri.port !in listOf(-1, 443) ||
            uri.rawUserInfo != null || uri.rawFragment != null || value.any { it.isWhitespace() || it == '\\' }) {
            throw InvalidUpdate("untrusted_download_url")
        }
        if (initial && host != "github.com") throw InvalidUpdate("untrusted_release_url")
        if (host == "github.com") {
            // Validate both forms: encoded separators and dot segments cannot escape the repository.
            val raw = uri.rawPath ?: ""
            val decoded = uri.path ?: ""
            if (!releasePath.matches(raw) || !releasePath.matches(decoded) || uri.rawQuery != null ||
                decoded.split('/').any { it == "." || it == ".." } || decoded.contains('\\') || decoded.contains('%') ||
                decoded.any { it.code < 32 || it.code == 127 }) {
                throw InvalidUpdate("untrusted_release_url")
            }
        }
        return uri
    }

    private fun download(url: String, apk: File, expectedDigest: String, expectedSize: Long, stopped: () -> Boolean) {
        var current = validateUrl(url, initial = true)
        val visited = mutableSetOf<String>()
        val deadline = SystemClock.elapsedRealtime() + DOWNLOAD_TIMEOUT_MS
        for (redirect in 0..5) {
            if (stopped() || SystemClock.elapsedRealtime() > deadline) throw InterruptedIOException("download_timeout")
            if (!visited.add(current.toASCIIString())) throw InvalidUpdate("redirect_loop")
            val connection = connection(current.toASCIIString())
            try {
                val response = connection.responseCode
                if (response in listOf(301, 302, 303, 307, 308)) {
                    if (redirect == 5) throw InvalidUpdate("too_many_redirects")
                    val location = connection.getHeaderField("Location") ?: throw InvalidUpdate("invalid_redirect")
                    val next = try { current.resolve(location).toString() } catch (_: Exception) {
                        throw InvalidUpdate("invalid_redirect")
                    }
                    current = validateUrl(next, initial = false)
                    continue
                }
                requireHttpOk(response)
                val advertisedSize = connection.contentLengthLong
                if (advertisedSize > MAX_APK_BYTES || (advertisedSize >= 0 && advertisedSize < MIN_APK_BYTES)) {
                    throw InvalidUpdate("invalid_download_size")
                }
                if (advertisedSize >= 0 && advertisedSize != expectedSize) {
                    throw InvalidUpdate("size_mismatch")
                }
                val digest = MessageDigest.getInstance("SHA-256")
                var total = 0L
                connection.inputStream.use { input ->
                    FileOutputStream(apk).use { output ->
                        val buffer = ByteArray(32 * 1024)
                        while (true) {
                            if (stopped() || SystemClock.elapsedRealtime() > deadline) throw InterruptedIOException("download_timeout")
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count
                            if (total > MAX_APK_BYTES) throw InvalidUpdate("download_too_large")
                            digest.update(buffer, 0, count)
                            output.write(buffer, 0, count)
                        }
                        output.fd.sync()
                    }
                }
                if (total < MIN_APK_BYTES || (advertisedSize >= 0 && total != advertisedSize) || total != expectedSize) {
                    throw InvalidUpdate("size_mismatch")
                }
                if (hex(digest.digest()) != expectedDigest) throw InvalidUpdate("digest_mismatch")
                return
            } finally {
                connection.disconnect()
            }
        }
        throw InvalidUpdate("too_many_redirects")
    }

    private fun requireHttpOk(code: Int) {
        if (code == 200) return
        if (code == 408 || code == 429 || code >= 500) throw RetryUpdate("http_temporary_failure")
        throw InvalidUpdate("http_rejected")
    }

    @Suppress("DEPRECATION")
    private fun packageInfo(context: Context): PackageInfo = context.packageManager.getPackageInfo(
        context.packageName, PackageManager.GET_SIGNING_CERTIFICATES
    )

    private fun installedVersion(context: Context): Long = versionCode(packageInfo(context))
    @Suppress("DEPRECATION")
    private fun versionCode(info: PackageInfo): Long = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun verifyPackage(context: Context, apk: File, expectedVersion: Long) {
        val archive = context.packageManager.getPackageArchiveInfo(apk.absolutePath, PackageManager.GET_SIGNING_CERTIFICATES)
            ?: throw InvalidUpdate("invalid_apk")
        if (archive.packageName != context.packageName) throw InvalidUpdate("package_mismatch")
        if (versionCode(archive) != expectedVersion || expectedVersion <= installedVersion(context)) throw InvalidUpdate("version_mismatch")
        val installedSigners = packageInfo(context).signingInfo?.apkContentsSigners
        val archiveSigners = archive.signingInfo?.apkContentsSigners
        if (installedSigners.isNullOrEmpty() || archiveSigners.isNullOrEmpty()) throw InvalidUpdate("missing_signers")
        fun certificates(signers: Array<android.content.pm.Signature>) = signers.map {
            hex(MessageDigest.getInstance("SHA-256").digest(it.toByteArray()))
        }.sorted()
        if (certificates(installedSigners) != certificates(archiveSigners)) throw InvalidUpdate("signature_mismatch")
    }

    private fun handOffInstall(context: Context, apk: File, version: Long, digest: String) {
        val id = UUID.randomUUID().toString()
        val stage = "/data/local/tmp/eunora-update-$id"
        val resultFile = File(updateDir(context), "$id.result")
        // Preserve the app's SELinux label when the root child later writes and renames this inode.
        val resultTemp = File(updateDir(context), "$id.result.tmp").apply {
            check(createNewFile()) { "result_file" }
            setReadable(false, false)
            setReadable(true, true)
            setWritable(false, false)
            setWritable(true, true)
        }
        val script = File(updateDir(context), "$id.sh")
        val uid = context.applicationInfo.uid
        // The root child has no app-process file descriptors. It survives package replacement,
        // records the pm outcome, and removes the private root-owned staging directory.
        script.writeText("""
            #!/system/bin/sh
            umask 077
            stage=${shellQuote(stage)}
            result=${shellQuote(resultFile.absolutePath)}
            outcome=installer_failed
            installer_exit=125
            finish() {
                trap - 0 1 2 15
                printf 'status=%s\nexit=%s\n' "${'$'}outcome" "${'$'}installer_exit" > "${'$'}result.tmp"
                chmod 600 "${'$'}result.tmp"
                chown $uid:$uid "${'$'}result.tmp"
                mv -f "${'$'}result.tmp" "${'$'}result"
                rm -rf "${'$'}stage"
            }
            trap finish 0
            trap 'outcome=interrupted; exit 143' 1 2 15
            /system/bin/toybox timeout -s KILL 180 /system/bin/pm install -r -S ${apk.length()} < "${'$'}stage/update.apk" > "${'$'}stage/pm.log" 2>&1
            installer_exit=${'$'}?
            if [ "${'$'}installer_exit" -eq 0 ] && /system/bin/toybox grep -q '^Success' "${'$'}stage/pm.log"; then
                outcome=pm_success
            else
                outcome=pm_failed
            fi
            exit 0
        """.trimIndent() + "\n")
        script.setReadable(false, false)
        script.setReadable(true, true)
        script.setWritable(false, false)
        script.setWritable(true, true)
        synchronized(stateLock) {
            if (!prefs(context).edit()
                    .putLong("pending_version", version)
                    .putLong("pending_since", System.currentTimeMillis())
                    .putString("pending_result", resultFile.name)
                    .putLong("last_install_target", version)
                    .putString("last_status", "install_preparing")
                    .commit()) {
                script.delete()
                resultTemp.delete()
                throw IOException("pending_state")
            }
        }
        val command = """
            umask 077
            stage=${shellQuote(stage)}
            handed_off=0
            stage_created=0
            trap '[ "${'$'}handed_off" -eq 1 ] || [ "${'$'}stage_created" -eq 0 ] || rm -rf "${'$'}stage"' 0
            trap 'exit 143' 1 2 15
            [ "${'$'}(/system/bin/id -u)" = 0 ] || exit 19
            /system/bin/toybox timeout 1 /system/bin/sh -c 'exit 0' || exit 20
            /system/bin/toybox nohup /system/bin/sh -c 'exit 0' >/dev/null 2>&1 || exit 21
            mkdir "${'$'}stage" || exit 22
            stage_created=1
            chmod 700 "${'$'}stage" || exit 23
            cp ${shellQuote(apk.absolutePath)} "${'$'}stage/update.apk" || exit 24
            chmod 600 "${'$'}stage/update.apk" || exit 25
            actual=${'$'}(/system/bin/toybox sha256sum "${'$'}stage/update.apk") || exit 26
            set -- ${'$'}actual
            [ "${'$'}1" = ${shellQuote(digest)} ] || exit 27
            cp ${shellQuote(script.absolutePath)} "${'$'}stage/install.sh" || exit 28
            chmod 700 "${'$'}stage/install.sh" || exit 29
            /system/bin/toybox nohup /system/bin/sh "${'$'}stage/install.sh" >/dev/null 2>&1 </dev/null &
            handed_off=1
            printf 'EUNORA_HANDOFF\n'
        """.trimIndent()
        try {
            val launch = runRoot(command, 25)
            val handedOff = launch.output.lineSequence().any { it == "EUNORA_HANDOFF" }
            if (launch.exitCode != 0 || !handedOff) {
                if (!handedOff && launch.exitCode in listOf(1, 19)) {
                    prefs(context).edit().putBoolean("root_granted", false).commit()
                    rootMarker(context).delete()
                }
                if (!handedOff && (launch.exitCode == 1 || launch.exitCode in 19..29)) {
                    synchronized(stateLock) {
                        prefs(context).edit().remove("pending_version").remove("pending_since").remove("pending_result").commit()
                    }
                    resultTemp.delete()
                    resultFile.delete()
                    record(context, "install_launch_failed", version)
                    return
                }
                // A timeout can race a successful handoff: leave the pending marker until the
                // real installed version or the child's result resolves the attempt.
                record(context, "install_handoff_uncertain", version)
                return
            }
            record(context, "install_started", version)
        } finally {
            script.delete()
        }
    }

    /** Returns true while a previously handed-off installer may still be running. */
    private fun reconcile(context: Context): Boolean = synchronized(stateLock) {
        val prefs = prefs(context)
        val current = installedVersion(context)
        val wanted = prefs.getLong("wanted_version", 0)
        if (wanted > 0 && current >= wanted) prefs.edit().remove("wanted_version").commit()
        val pending = prefs.getLong("pending_version", 0)
        if (pending <= 0) {
            cleanupOldFiles(context)
            return@synchronized false
        }
        val resultName = prefs.getString("pending_result", null)
        val result = resultName?.takeIf { Regex("[0-9a-f-]{36}\\.result").matches(it) }?.let { File(updateDir(context), it) }
        val since = prefs.getLong("pending_since", 0)
        val elapsed = System.currentTimeMillis() - since
        val status = when {
            current >= pending -> "installed"
            result?.isFile == true && result.length() <= 1024 -> {
                val outcome = try { result.readText() } catch (_: IOException) { "" }
                if (outcome.contains("status=pm_success\n")) "install_not_confirmed" else "install_failed"
            }
            elapsed < 0 || elapsed >= PENDING_TIMEOUT_MS -> "install_timeout"
            else -> return@synchronized true
        }
        prefs.edit().remove("pending_version").remove("pending_since").remove("pending_result").commit()
        result?.delete()
        record(context, status, current)
        cleanupOldFiles(context)
        false
    }

    private fun cleanupOldFiles(context: Context) {
        val oldest = System.currentTimeMillis() - 24 * 60 * 60_000L
        updateDir(context).listFiles()?.filter { it.lastModified() < oldest }?.forEach { it.delete() }
    }

    private data class RootResult(val exitCode: Int, val output: String)

    private fun runRoot(command: String, timeoutSeconds: Long): RootResult {
        val process = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
        process.outputStream.close()
        val output = ByteArrayOutputStream()
        val reader = Thread({
            try {
                process.inputStream.use { input ->
                    val buffer = ByteArray(1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        synchronized(output) {
                            val keep = minOf(count, 4096 - output.size())
                            if (keep > 0) output.write(buffer, 0, keep)
                        }
                    }
                }
            } catch (_: IOException) { /* Process destruction closes its pipe. */ }
        }, "eunora-su-output").apply { isDaemon = true; start() }
        try {
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroy()
                if (!process.waitFor(250, TimeUnit.MILLISECONDS)) process.destroyForcibly()
                return RootResult(-1, "")
            }
            reader.join(500)
            return RootResult(process.exitValue(), synchronized(output) { output.toString("UTF-8") })
        } finally {
            if (process.isAlive) process.destroyForcibly()
            try { process.inputStream.close() } catch (_: IOException) { }
        }
    }

    private fun shellQuote(value: String) = "'" + value.replace("'", "'\\''") + "'"
    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun record(context: Context, status: String, version: Long = 0) {
        val now = System.currentTimeMillis()
        val editor = prefs(context).edit().putString("last_status", status).putLong("last_status_at", now)
            .putLong("last_observed_version", version)
        if (status == "installed" || status.startsWith("install_")) {
            editor.putString("last_install_status", status).putLong("last_install_status_at", now)
                .putLong("last_install_version", version)
        }
        editor.apply()
        Log.i(TAG, "$status version=$version")
    }

    private class InvalidUpdate(val reason: String) : Exception(reason)
    private class RetryUpdate(val reason: String) : Exception(reason)
}

// BEGIN STARTUP_UPDATE_GATE
/** One check per authorized visible start; resume-only callbacks do not request work. */
internal class StartupUpdateGate {
    private var authorized = false
    private var started = false
    private var requested = false

    fun authorize(): Boolean {
        authorized = true
        return requestIfReady()
    }

    fun onStart(): Boolean {
        started = true
        return requestIfReady()
    }

    fun onStop() {
        started = false
        requested = false
    }

    fun revoke() {
        authorized = false
        requested = false
    }

    private fun requestIfReady(): Boolean {
        if (!authorized || !started || requested) return false
        requested = true
        return true
    }
}
// END STARTUP_UPDATE_GATE

/** Public for WorkManager reflection; shared implementation serializes periodic and push checks. */
class EunoraUpdateWorker(context: Context, parameters: WorkerParameters) : Worker(context, parameters) {
    override fun doWork(): Result {
        val retry = AppUpdater.performUpdate(applicationContext, inputData.getInt(AppUpdater.EXPECTED_VERSION, 0)) { isStopped }
        return if (retry && runAttemptCount < 4) Result.retry() else Result.success()
    }
}

/** Manifest receiver for MY_PACKAGE_REPLACED and BOOT_COMPLETED; it never opens an activity. */
class EunoraUpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED || intent.action == Intent.ACTION_BOOT_COMPLETED) {
            AppUpdater.onInstalled(context)
        }
    }
}