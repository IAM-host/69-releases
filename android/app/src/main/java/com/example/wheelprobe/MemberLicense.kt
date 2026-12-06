package com.example.wheelprobe

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.AtomicFile
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object MemberLicense {

    const val PRODUCT = "eunora"
    const val MONTHLY_PRICE = 100_000

    private const val BASE_URL = "https://eunora-worker.eunora.workers.dev"
    private const val PREF = "eunora_license"
    private const val KEY_BOUND = "bound"
    private const val KEY_VERIFIED_SESSION = "verified_session"
    private const val KEY_CODE_SESSION_STARTED = "code_session_started"
    private const val KEY_VERIFIED_EXISTING_DEVICE = "verified_existing_device"
    private const val KEY_NAME = "name"
    private const val KEY_PHONE = "phone"
    private const val KEY_MEMBER_ID = "member_id"
    private const val KEY_INVITE = "invite_code"
    private const val KEY_EXPIRES = "expires_at"
    private const val KEY_PAID_AT = "paid_at"
    private const val KEY_CREATED = "created_at"
    private const val KEY_MILEAGE = "mileage"
    private const val KEY_MILEAGE_AVAILABLE = "mileage_available"
    private const val KEY_ALLOWED = "allowed"
    private const val KEY_STATUS = "status"
    private const val KEY_REDEEM_REQUEST = "mileage_redeem_request"
    private const val KEY_REDEEM_OWNER = "mileage_redeem_owner"
    private const val KEY_REF_ACTIVE = "ref_active"
    private const val KEY_REF_TOTAL = "ref_total"
    private const val KEY_PRODUCT = "product"

    private val linkCodePattern = Regex("[A-HJ-NP-Z2-9]{16}")
    private val secretPattern = Regex("[a-f0-9]{64}")
    private val secureRandom = SecureRandom()
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val cacheLock = Any()
    private val mileageRedemptionInFlight = AtomicBoolean(false)

    private sealed interface Connection {
        data class Code(val secret: String, val codeDigest: String) : Connection
        data class Existing(val deviceId: String, val memberId: String, val phone: String) : Connection
    }

    private fun deviceId(context: Context): String? =
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)

    private fun sessionFile(context: Context) =
        AtomicFile(File(context.noBackupFilesDir, "eunora_session.json"))

    private fun readCredential(context: Context): Connection.Code? = synchronized(cacheLock) {
        val data = try {
            JSONObject(sessionFile(context).readFully().toString(Charsets.UTF_8))
        } catch (_: IOException) {
            return@synchronized null
        } catch (_: org.json.JSONException) {
            return@synchronized null
        }
        val secret = data.optString("secret")
        val codeDigest = data.optString("codeDigest")
        if (secretPattern.matches(secret) && secretPattern.matches(codeDigest)) {
            Connection.Code(secret, codeDigest)
        } else null
    }

    private fun saveCredential(context: Context, credential: Connection.Code) {
        synchronized(cacheLock) {
            val file = sessionFile(context)
            val content = JSONObject().put("secret", credential.secret)
                .put("codeDigest", credential.codeDigest).toString().toByteArray(Charsets.UTF_8)
            val output = file.startWrite()
            try {
                output.write(content)
                file.finishWrite(output)
            } catch (error: IOException) {
                file.failWrite(output)
                throw error
            }
            // AtomicFile reports some rename/sync failures only in its own log.
            if (readCredential(context) != credential) throw IOException("Cannot persist session")
        }
    }

    private fun sha256(value: String): String =
        hex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)))

    private fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        val digits = "0123456789abcdef"
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            append(digits[value shr 4])
            append(digits[value and 0x0f])
        }
    }

    private fun currentConnection(context: Context): Connection? = synchronized(cacheLock) {
        readCredential(context)?.let { return@synchronized it }
        val store = prefs(context)
        val file = sessionFile(context).baseFile
        val hasCodeHistory = store.getBoolean(KEY_CODE_SESSION_STARTED, false) ||
            store.contains(KEY_VERIFIED_SESSION) || file.exists() ||
            File(file.path + ".new").exists() || File(file.path + ".bak").exists()
        val memberId = store.getString(KEY_MEMBER_ID, "").orEmpty()
        val deviceId = deviceId(context).orEmpty().trim()
        if (!supportsExistingMemberBinding(
                hasCodeHistory, store.getBoolean(KEY_BOUND, false), memberId, deviceId
            ) || store.getString(KEY_PRODUCT, PRODUCT) != PRODUCT) {
            return@synchronized null
        }
        Connection.Existing(deviceId, memberId, store.getString(KEY_PHONE, "").orEmpty())
    }

    fun hasSavedConnection(context: Context): Boolean = currentConnection(context) != null

    fun hasExistingConnection(context: Context): Boolean = currentConnection(context) is Connection.Existing

    private fun isVerified(context: Context, connection: Connection): Boolean {
        val store = prefs(context)
        if (!store.getBoolean(KEY_BOUND, false)) return false
        return when (connection) {
            is Connection.Code -> store.getString(KEY_VERIFIED_SESSION, "") == sha256(connection.secret)
            is Connection.Existing -> store.getString(KEY_VERIFIED_EXISTING_DEVICE, "") ==
                sha256(connection.deviceId + "|" + connection.memberId)
        }
    }

    fun isLocallyBound(context: Context): Boolean = synchronized(cacheLock) {
        when (val connection = currentConnection(context)) {
            is Connection.Code -> isVerified(context, connection)
            is Connection.Existing -> isVerified(context, connection) && canReadMemberInfo(context)
            null -> false
        }
    }

    private fun invalidateSession(context: Context, credential: Connection.Code, discard: Boolean) {
        synchronized(cacheLock) {
            if (readCredential(context) != credential) return
            if (discard) sessionFile(context).delete()
            prefs(context).edit().remove(KEY_VERIFIED_SESSION)
                .putBoolean(KEY_CODE_SESSION_STARTED, true)
                .putBoolean(KEY_BOUND, false).putBoolean(KEY_ALLOWED, false).commit()
        }
    }

    private fun invalidateExistingConnection(context: Context, existing: Connection.Existing) {
        synchronized(cacheLock) {
            if (currentConnection(context) != existing) return
            prefs(context).edit().remove(KEY_VERIFIED_EXISTING_DEVICE)
                .putBoolean(KEY_BOUND, false).putBoolean(KEY_ALLOWED, false).commit()
        }
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    private fun saveSuccess(context: Context, connection: Connection, json: JSONObject) {
        synchronized(cacheLock) {
            val store = prefs(context)
            val previousIdentity = redemptionIdentity(context)
            val nextIdentity = json.optString("memberId") + "|" + PRODUCT
            val edit = store.edit()
                .putBoolean(KEY_BOUND, true)
                .putString(KEY_NAME, json.optString("name"))
                .putString(KEY_PHONE, json.optString("phone"))
                .putString(KEY_MEMBER_ID, json.optString("memberId"))
                .putString(KEY_INVITE, json.optString("inviteCode"))
                .putString(KEY_EXPIRES, json.optString("expiresAt"))
                .putString(KEY_PAID_AT, json.optString("paidAt"))
                .putString(KEY_CREATED, json.optString("createdAt"))
                .putString(KEY_PRODUCT, json.optString("product", PRODUCT))
                .putInt(KEY_MILEAGE, json.optInt("mileage", 0))
                .putInt(KEY_MILEAGE_AVAILABLE, json.optInt("mileageAvailable", 0).coerceAtLeast(0))
                .putBoolean(KEY_ALLOWED, json.optBoolean("allowed", false))
                .putString(KEY_STATUS, json.optString("status"))
                .putInt(KEY_REF_ACTIVE, json.optInt("referralActive", 0))
                .putInt(KEY_REF_TOTAL, json.optInt("referralTotal", 0))
            when (connection) {
                is Connection.Code -> edit
                    .putBoolean(KEY_CODE_SESSION_STARTED, true)
                    .putString(KEY_VERIFIED_SESSION, sha256(connection.secret))
                    .remove(KEY_VERIFIED_EXISTING_DEVICE)
                is Connection.Existing -> edit.putString(KEY_VERIFIED_EXISTING_DEVICE,
                    sha256(connection.deviceId + "|" + connection.memberId))
            }
            if (previousIdentity != nextIdentity) {
                edit.remove(KEY_REDEEM_REQUEST).remove(KEY_REDEEM_OWNER)
            }
            edit.apply()
        }
    }

    data class Profile(
        val name: String,
        val phone: String,
        val inviteCode: String,
        val expiresAt: String,
        val paidAt: String,
        val createdAt: String,
        val mileage: Int,
        val referralActive: Int,
        val referralTotal: Int,
        val product: String = PRODUCT,
        val mileageAvailable: Int = 0,
        val allowed: Boolean = false,
        val status: String = ""
    )

    fun localProfile(context: Context): Profile {
        val p = prefs(context)
        return Profile(
            name = p.getString(KEY_NAME, "") ?: "",
            phone = p.getString(KEY_PHONE, "") ?: "",
            inviteCode = p.getString(KEY_INVITE, "") ?: "",
            expiresAt = p.getString(KEY_EXPIRES, "") ?: "",
            paidAt = p.getString(KEY_PAID_AT, "") ?: "",
            createdAt = p.getString(KEY_CREATED, "") ?: "",
            mileage = p.getInt(KEY_MILEAGE, 0),
            referralActive = p.getInt(KEY_REF_ACTIVE, 0),
            referralTotal = p.getInt(KEY_REF_TOTAL, 0),
            product = p.getString(KEY_PRODUCT, PRODUCT) ?: PRODUCT,
            mileageAvailable = p.getInt(KEY_MILEAGE_AVAILABLE, 0).coerceAtLeast(0),
            allowed = p.getBoolean(KEY_ALLOWED, false),
            status = p.getString(KEY_STATUS, "") ?: ""
        )
    }

    fun refreshProfile(context: Context, onDone: (Profile?) -> Unit) {
        check(context) { allowed, _, status ->
            if (!(allowed || status == "expired" || status == "error") || !isLocallyBound(context)) {
                onDone(null)
            } else {
                val cached = localProfile(context)
                onDone(if (status == "expired") cached.copy(allowed = false, status = status) else cached)
            }
        }
    }

    private data class LicenseResult(val allowed: Boolean, val message: String, val status: String)

    fun link(
        context: Context,
        input: String,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) {
        val appContext = context.applicationContext
        val code = input.trim().uppercase(Locale.ROOT).replace("-", "")
        if (!linkCodePattern.matches(code)) {
            onResult(false, "연결 코드를 확인해 주세요.", "unlinked")
            return
        }
        executor.execute {
            val result = try {
                redeemLinkCode(appContext, code)
            } catch (_: IOException) {
                LicenseResult(false, "연결 결과를 확인하지 못했습니다. 다시 시도해 주세요.", "error")
            }
            mainHandler.post { onResult(result.allowed, result.message, result.status) }
        }
    }

    private fun redeemLinkCode(context: Context, code: String): LicenseResult {
        val deviceId = deviceId(context)?.takeIf { it.isNotBlank() }
            ?: return LicenseResult(false, "기기를 확인하지 못했습니다.", "error")
        val codeDigest = sha256(code)
        val credential = readCredential(context)?.takeIf { it.codeDigest == codeDigest }
            ?: Connection.Code(hex(ByteArray(32).also(secureRandom::nextBytes)), codeDigest)
                .also { saveCredential(context, it) }
        if (!prefs(context).getBoolean(KEY_CODE_SESSION_STARTED, false) &&
            !prefs(context).edit().putBoolean(KEY_CODE_SESSION_STARTED, true).commit()) {
            return LicenseResult(false, "연결 정보를 저장하지 못했습니다. 다시 시도해 주세요.", "error")
        }
        val response = postJson("/eunora/link/redeem", JSONObject()
            .put("code", code).put("sessionToken", credential.secret).put("deviceId", deviceId))
        if (response.code in 200..299 && response.body.optBoolean("ok", false)) {
            val profile = response.body.optJSONObject("profile")
            if (profile != null && isValidProfile(profile)) return saveCheckedProfile(context, credential, profile)
        }
        val error = response.body.optString("error")
        val message = when (error) {
            "invalid_code" -> "연결 코드가 잘못되었거나 만료되었습니다."
            "member_ineligible" -> "이용 상태를 확인해 주세요."
            "too_many_attempts" -> "시도 횟수가 많습니다. 잠시 후 다시 시도해 주세요."
            "invalid_request" -> "연결 코드를 확인해 주세요."
            "session_token_conflict" -> "연결 코드를 다시 입력해 주세요."
            else -> "연결 결과를 확인하지 못했습니다. 다시 시도해 주세요."
        }
        if (error in setOf("invalid_code", "member_ineligible", "invalid_request", "session_token_conflict") &&
            !isVerified(context, credential)) {
            invalidateSession(context, credential, discard = true)
        }
        return LicenseResult(false, message, "error")
    }

    fun check(
        context: Context,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) = checkInternal(context, allowOffline = true, onResult)

    fun checkOnline(
        context: Context,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) = checkInternal(context, allowOffline = false, onResult)

    private fun checkInternal(
        context: Context,
        allowOffline: Boolean,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) {
        val appContext = context.applicationContext
        executor.execute {
            val connection = currentConnection(appContext)
            val result = try {
                when (connection) {
                    is Connection.Code -> checkSession(appContext, connection, allowOffline)
                    is Connection.Existing -> checkExistingConnection(appContext, connection, allowOffline)
                    null -> LicenseResult(false, "연결 코드를 입력해 주세요.", "unlinked")
                }
            } catch (_: IOException) {
                unavailableSession(appContext, connection, allowOffline)
            }
            mainHandler.post { onResult(result.allowed, result.message, result.status) }
        }
    }

    private fun checkExistingConnection(
        context: Context,
        existing: Connection.Existing,
        allowOffline: Boolean
    ): LicenseResult {
        val response = postJson("/check-device", existingRequest(existing))
        val profile = response.body
        val accepted = response.code in 200..299 && profile.optBoolean("ok", false)
        if (accepted && isValidProfile(profile) && profile.optString("memberId") == existing.memberId) {
            return saveCheckedProfile(context, existing, profile)
        }
        if (response.isTemporaryFailure()) return unavailableSession(context, existing, allowOffline)
        if (response.isAuthorizationFailure() || profile.opt("bound") == false ||
            (accepted && profile.optString("memberId") != existing.memberId)) {
            invalidateExistingConnection(context, existing)
            return LicenseResult(false, "기기 연결을 확인해 주세요.", "unlinked")
        }
        return LicenseResult(false, "이용 상태를 확인하지 못했습니다. 다시 시도해 주세요.", "error")
    }

    private fun checkSession(
        context: Context,
        credential: Connection.Code,
        allowOffline: Boolean
    ): LicenseResult {
        val response = postJson("/eunora/session", JSONObject(), credential.secret)
        val profile = response.body
        if (response.code in 200..299 && profile.optBoolean("ok", false) && isValidProfile(profile)) {
            return saveCheckedProfile(context, credential, profile)
        }
        if (response.isAuthorizationFailure()) {
            // A pending code may still be usable if its original request never reached the server.
            invalidateSession(context, credential, discard = response.code == 401 && isVerified(context, credential))
            return LicenseResult(false, "기기 연결을 확인해 주세요.", "unlinked")
        }
        if (response.isTemporaryFailure()) {
            return unavailableSession(context, credential, allowOffline)
        }
        return LicenseResult(false, "이용 상태를 확인하지 못했습니다. 다시 시도해 주세요.", "error")
    }

    private fun isValidProfile(profile: JSONObject): Boolean =
        profile.optBoolean("bound", false) &&
            profile.optString("memberId").isNotBlank() &&
            profile.optString("product", PRODUCT) == PRODUCT &&
            profile.opt("allowed") is Boolean && profile.optString("status").isNotBlank() &&
            profile.has("mileageAvailable")

    private fun saveCheckedProfile(
        context: Context,
        connection: Connection,
        profile: JSONObject
    ): LicenseResult {
        saveSuccess(context, connection, profile)
        val status = profile.optString("status")
        return when {
            profile.optBoolean("allowed", false) && status == "paid" ->
                LicenseResult(true, "사용 가능", status)
            status == "expired" ->
                LicenseResult(false, "이용 기간이 만료되었습니다.", status)
            else ->
                LicenseResult(false, "이용 상태를 확인해 주세요.", status)
        }
    }

    private fun unavailableSession(
        context: Context,
        connection: Connection?,
        allowOffline: Boolean
    ): LicenseResult {
        if (allowOffline && connection != null && isVerified(context, connection)) {
            val cached = localProfile(context)
            val expiry = try {
                Instant.parse(cached.expiresAt)
            } catch (_: DateTimeParseException) {
                null
            }
            if (cached.allowed && cached.status == "paid" && expiry != null) {
                if (expiry.isAfter(Instant.now())) return LicenseResult(true, "오프라인 모드", "offline")
                return LicenseResult(false, "이용 기간이 만료되었습니다.", "expired")
            }
            if (cached.status == "expired") {
                return LicenseResult(false, "이용 기간이 만료되었습니다.", "expired")
            }
        }
        return LicenseResult(false, "이용 상태를 확인하지 못했습니다. 다시 시도해 주세요.", "error")
    }

    private fun existingRequest(existing: Connection.Existing, body: JSONObject = JSONObject()) =
        body.put("deviceId", existing.deviceId)
            .put("phone", existing.phone.replace(Regex("\\D"), ""))
            .put("product", PRODUCT)

    private fun postMemberJson(connection: Connection, path: String, body: JSONObject = JSONObject()) =
        when (connection) {
            is Connection.Code -> postJson("/eunora$path", body, connection.secret)
            is Connection.Existing -> postJson(path, existingRequest(connection, body))
        }

    private fun canReadMemberInfo(context: Context): Boolean {
        val store = prefs(context)
        return when (store.getString(KEY_STATUS, "")) {
            "expired" -> true
            "paid" -> store.getBoolean(KEY_ALLOWED, false)
            else -> false
        }
    }

    private fun memberRequest(context: Context, path: String): JSONObject {
        val connection = currentConnection(context) ?: return JSONObject()
        if (connection is Connection.Existing && (!isVerified(context, connection) || !canReadMemberInfo(context))) {
            return JSONObject()
        }
        val response = postMemberJson(connection, path)
        when (connection) {
            is Connection.Code -> if (response.isAuthorizationFailure()) {
                invalidateSession(context, connection, discard = response.code == 401)
            }
            is Connection.Existing -> if (response.isAuthorizationFailure() ||
                response.body.optString("error") == "등록된 기기가 아닙니다") {
                invalidateExistingConnection(context, connection)
            }
        }
        return response.body
    }

    data class ReferralItem(
        val name: String,
        val status: String,
        val region: String,
        val createdAt: String
    )

    data class MileageItem(
        val amount: Int,
        val type: String,
        val memo: String,
        val createdAt: String
    )

    fun fetchReferrals(
        context: Context,
        onResult: (List<ReferralItem>) -> Unit
    ) {
        executor.execute {
            try {
                val res = memberRequest(context, "/my-referrals")
                val list = mutableListOf<ReferralItem>()
                if (res.optBoolean("ok", false)) {
                    val arr = res.optJSONArray("items")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val o = arr.getJSONObject(i)
                            list.add(
                                ReferralItem(
                                    name = o.optString("name"),
                                    status = o.optString("status"),
                                    region = o.optString("region"),
                                    createdAt = o.optString("createdAt")
                                )
                            )
                        }
                    }
                }
                mainHandler.post { onResult(list) }
            } catch (_: Exception) {
                mainHandler.post { onResult(emptyList()) }
            }
        }
    }

    fun fetchMileage(
        context: Context,
        onResult: (balance: Int, items: List<MileageItem>) -> Unit
    ) {
        executor.execute {
            try {
                val res = memberRequest(context, "/my-mileage")
                val list = mutableListOf<MileageItem>()
                var balance = prefs(context).getInt(KEY_MILEAGE, 0)
                if (res.optBoolean("ok", false)) {
                    balance = res.optInt("balance", balance)
                    val arr = res.optJSONArray("items")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val o = arr.getJSONObject(i)
                            list.add(
                                MileageItem(
                                    amount = o.optInt("amount"),
                                    type = o.optString("type"),
                                    memo = o.optString("memo"),
                                    createdAt = o.optString("createdAt")
                                )
                            )
                        }
                    }
                }
                mainHandler.post { onResult(balance, list) }
            } catch (_: Exception) {
                mainHandler.post { onResult(0, emptyList()) }
            }
        }
    }

    fun isMileageRedemptionInFlight(): Boolean = mileageRedemptionInFlight.get()

    private fun redemptionIdentity(context: Context): String {
        val store = prefs(context)
        return (store.getString(KEY_MEMBER_ID, "") ?: "") + "|" + PRODUCT
    }

    fun hasPendingMileageRedemption(context: Context): Boolean = synchronized(cacheLock) {
        val store = prefs(context)
        store.getString(KEY_REDEEM_OWNER, "") == redemptionIdentity(context) &&
            validRequestId(store.getString(KEY_REDEEM_REQUEST, "") ?: "")
    }

    private fun validRequestId(value: String): Boolean = try {
        UUID.fromString(value).toString() == value
    } catch (_: IllegalArgumentException) {
        false
    }

    private data class RedemptionResult(val ok: Boolean, val message: String, val profile: Profile? = null)
    private data class HttpJsonResponse(val code: Int, val body: JSONObject) {
        fun isAuthorizationFailure(): Boolean = code == 401 || code == 403
        fun isTemporaryFailure(): Boolean = code >= 500 || code in setOf(408, 425, 429)
    }

    fun redeemMileage(
        context: Context,
        onResult: (ok: Boolean, message: String, profile: Profile?) -> Unit
    ) {
        val appContext = context.applicationContext
        val owner = synchronized(cacheLock) { redemptionIdentity(appContext) }
        if (!mileageRedemptionInFlight.compareAndSet(false, true)) {
            mainHandler.post { onResult(false, "처리 중입니다. 잠시 후 다시 확인해 주세요.", null) }
            return
        }
        executor.execute {
            val result = try {
                performMileageRedemption(appContext, owner)
            } catch (_: Exception) {
                // A response may have been lost after the server committed. Keep
                // the same persisted request ID until its result is known.
                RedemptionResult(false, "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요.")
            }
            mainHandler.post {
                mileageRedemptionInFlight.set(false)
                onResult(result.ok, result.message, result.profile)
            }
        }
    }

    private fun performMileageRedemption(context: Context, owner: String): RedemptionResult {
        val store = prefs(context)
        val requestId: String
        var connection = currentConnection(context)
            ?: return RedemptionResult(false, "기기 연결을 확인해 주세요.")
        if (connection is Connection.Existing) {
            if (!isVerified(context, connection) || redemptionIdentity(context) != owner) {
                return RedemptionResult(false, "회원 정보를 다시 확인해 주세요.")
            }
            // Resolve the exact existing device again before a payment and refresh its saved phone.
            val checked = checkExistingConnection(context, connection, allowOffline = false)
            if (!checked.allowed && checked.status != "expired") {
                return RedemptionResult(false, checked.message)
            }
            connection = currentConnection(context)
                ?: return RedemptionResult(false, "기기 연결을 확인해 주세요.")
        }
        synchronized(cacheLock) {
            if (redemptionIdentity(context) != owner || !isVerified(context, connection)) {
                return RedemptionResult(false, "회원 정보를 다시 확인해 주세요.")
            }
            val saved = store.getString(KEY_REDEEM_REQUEST, "") ?: ""
            requestId = if (store.getString(KEY_REDEEM_OWNER, "") == owner && validRequestId(saved)) {
                saved
            } else {
                UUID.randomUUID().toString()
            }
            // Persist before any network I/O so process restart cannot generate
            // a second charge for an uncertain first request.
            if (!store.edit().putString(KEY_REDEEM_REQUEST, requestId)
                    .putString(KEY_REDEEM_OWNER, owner).commit()) {
                return RedemptionResult(false, "요청을 저장하지 못했습니다. 다시 시도해 주세요.")
            }
        }
        val response = postMemberJson(connection, "/mileage/redeem", JSONObject().put("requestId", requestId))
        val body = response.body
        if (connection is Connection.Code && response.isAuthorizationFailure()) {
            invalidateSession(context, connection, discard = response.code == 401)
            return RedemptionResult(false, "기기 연결을 확인해 주세요.")
        }
        if (connection is Connection.Existing && (response.code == 401 ||
            body.optString("error") in setOf("device_not_registered", "device_binding_mismatch", "payment_product_mismatch"))) {
            invalidateExistingConnection(context, connection)
            return RedemptionResult(false, "기기 연결을 확인해 주세요.")
        }
        if (response.code in 200..299 && body.optBoolean("ok", false)) {
            val profile = body.optJSONObject("profile")
                ?: return RedemptionResult(false, "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요.")
            val responseOwner = profile.optString("memberId") + "|" +
                profile.optString("product", PRODUCT)
            if (responseOwner != owner || !isValidProfile(profile) ||
                !profile.has("mileage") ||
                profile.optString("expiresAt").isBlank()) {
                return RedemptionResult(false, "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요.")
            }
            val updated = synchronized(cacheLock) {
                // Do not restore the previous account if it was cleared or
                // changed while the network request was in flight.
                if (redemptionIdentity(context) == owner && currentConnection(context) == connection) {
                    saveSuccess(context, connection, profile)
                    clearPendingRedemption(context, owner, requestId)
                    localProfile(context)
                } else null
            }
            return RedemptionResult(true,
                if (body.optBoolean("duplicate", false)) "이미 처리된 마일리지 사용 내역입니다."
                else "이용기간이 1개월 연장되었습니다.", updated)
        }
        val retryable = body.optBoolean("retryable", response.code == 409) ||
            response.isTemporaryFailure() || response.isAuthorizationFailure()
        if (response.code in 400..499 && !retryable && body.has("ok") && !body.optBoolean("ok", true)) {
            clearPendingRedemption(context, owner, requestId)
        }
        val serverMessage = if (body.optString("error") == "insufficient_mileage") {
            "사용 가능한 마일리지가 부족합니다."
        } else body.optString("message").trim()
        return RedemptionResult(false, serverMessage.ifBlank {
            if (retryable) "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요."
            else "마일리지 사용 요청을 처리하지 못했습니다."
        })
    }

    private fun clearPendingRedemption(context: Context, owner: String, requestId: String) {
        synchronized(cacheLock) {
            val store = prefs(context)
            if (store.getString(KEY_REDEEM_OWNER, "") == owner &&
                store.getString(KEY_REDEEM_REQUEST, "") == requestId) {
                store.edit().remove(KEY_REDEEM_REQUEST).remove(KEY_REDEEM_OWNER).commit()
            }
        }
    }

    private fun postJson(path: String, body: JSONObject, secret: String? = null): HttpJsonResponse {
        val conn = (URL("$BASE_URL$path").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            instanceFollowRedirects = false
            connectTimeout = 15000
            readTimeout = 15000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            if (secret != null) setRequestProperty("Authorization", "Bearer $secret")
        }
        try {
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
            val code = conn.responseCode
            val successful = code in 200..299
            val rawBody = try {
                val stream = if (successful) conn.inputStream else conn.errorStream
                stream?.let {
                    BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { reader -> reader.readText() }
                } ?: ""
            } catch (error: IOException) {
                // An unreadable error body cannot hide an authentication rejection.
                if (successful) throw error
                ""
            }
            val payload = try {
                JSONObject(rawBody)
            } catch (_: org.json.JSONException) {
                JSONObject()
            }
            return HttpJsonResponse(code, payload)
        } finally {
            conn.disconnect()
        }
    }
}
