package com.example.wheelprobe

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

object MemberLicense {

    const val PRODUCT = "eunora"
    const val MONTHLY_PRICE = 100_000

    private const val BASE_URL = "https://eunora-worker.eunora.workers.dev"
    private const val PREF = "eunora_license"
    private const val KEY_BOUND = "bound"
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

    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val cacheLock = Any()
    private val mileageRedemptionInFlight = AtomicBoolean(false)

    fun deviceId(context: Context): String {
        return Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ANDROID_ID
        ) ?: "unknown"
    }

    fun isLocallyBound(context: Context): Boolean {
        return prefs(context).getBoolean(KEY_BOUND, false)
    }

    fun savedName(context: Context): String =
        prefs(context).getString(KEY_NAME, "") ?: ""

    fun savedInviteCode(context: Context): String =
        prefs(context).getString(KEY_INVITE, "") ?: ""

    fun savedExpiresAt(context: Context): String =
        prefs(context).getString(KEY_EXPIRES, "") ?: ""

    fun clearLocal(context: Context) {
        synchronized(cacheLock) { prefs(context).edit().clear().apply() }
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    private fun saveSuccess(context: Context, json: JSONObject) {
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

    fun refreshProfile(
        context: Context,
        onDone: (Profile?) -> Unit
    ) {
        check(context) { allowed, _, _ ->
            if (allowed || isLocallyBound(context)) {
                onDone(localProfile(context))
            } else {
                onDone(null)
            }
        }
    }

    fun bind(
        context: Context,
        name: String,
        phone: String,
        onResult: (ok: Boolean, message: String) -> Unit
    ) {
        executor.execute {
            try {
                val body = JSONObject()
                    .put("name", name.trim())
                    .put("phone", phone.replace(Regex("\\D"), ""))
                    .put("deviceId", deviceId(context))
                    .put("product", PRODUCT)
                    .put("app", PRODUCT)
                    .put("price", MONTHLY_PRICE)

                val res = postJson("$BASE_URL/bind-device", body)
                val ok = res.optBoolean("ok", false)
                if (ok) {
                    saveSuccess(context, res)
                    mainHandler.post { onResult(true, "연결되었습니다") }
                } else {
                    val err = res.optString("error", "연결 실패")
                    mainHandler.post { onResult(false, err) }
                }
            } catch (e: Exception) {
                mainHandler.post {
                    onResult(false, "서버 연결 실패: ${e.message}")
                }
            }
        }
    }

    fun check(
        context: Context,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) = checkInternal(context, true, onResult)

    fun checkOnline(
        context: Context,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) = checkInternal(context, false, onResult)

    private fun checkInternal(
        context: Context,
        allowOffline: Boolean,
        onResult: (allowed: Boolean, message: String, status: String) -> Unit
    ) {
        executor.execute {
            try {
                val body = JSONObject()
                    .put("deviceId", deviceId(context))
                    .put("phone", prefs(context).getString(KEY_PHONE, "") ?: "")
                    .put("product", PRODUCT)
                val res = if (allowOffline) {
                    postJson("$BASE_URL/check-device", body)
                } else {
                    val response = postJsonWithStatus("$BASE_URL/check-device", body)
                    if (response.code >= 500 || response.code in setOf(408, 429)) {
                        throw java.io.IOException("일시적인 서버 오류")
                    }
                    response.body
                }
                val ok = res.optBoolean("ok", false)
                val bound = res.optBoolean("bound", false)
                val allowed = res.optBoolean("allowed", false)
                val status = res.optString("status", "")

                if (ok && bound) {
                    saveSuccess(context, res)
                }

                mainHandler.post {
                    when {
                        !ok || !bound ->
                            onResult(false, res.optString("error", "등록되지 않은 기기"), status)
                        allowed ->
                            onResult(true, "사용 가능", status)
                        status == "expired" ->
                            onResult(false, "이용 기간이 만료되었습니다.", status)
                        else ->
                            onResult(false, "이용할 수 없는 상태입니다. ($status)", status)
                    }
                }
            } catch (e: Exception) {
                val localBound = isLocallyBound(context)
                mainHandler.post {
                    if (allowOffline && localBound) {
                        onResult(true, "오프라인 모드", "offline")
                    } else {
                        onResult(false, "서버 연결 실패: ${e.message}", "error")
                    }
                }
            }
        }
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
                val body = JSONObject()
                    .put("deviceId", deviceId(context))
                    .put("phone", prefs(context).getString(KEY_PHONE, "") ?: "")
                    .put("product", PRODUCT)
                val res = postJson("$BASE_URL/my-referrals", body)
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
                val body = JSONObject()
                    .put("deviceId", deviceId(context))
                    .put("phone", prefs(context).getString(KEY_PHONE, "") ?: "")
                    .put("product", PRODUCT)
                val res = postJson("$BASE_URL/my-mileage", body)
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
    private data class HttpJsonResponse(val code: Int, val body: JSONObject)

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
        val phone: String
        synchronized(cacheLock) {
            if (redemptionIdentity(context) != owner || !store.getBoolean(KEY_BOUND, false)) {
                return RedemptionResult(false, "회원 정보를 다시 확인해 주세요.")
            }
            val memberId = store.getString(KEY_MEMBER_ID, "") ?: ""
            phone = (store.getString(KEY_PHONE, "") ?: "").replace(Regex("\\D"), "")
            if (memberId.isBlank() || phone.isBlank() || deviceId(context) == "unknown") {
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
        val response = postJsonWithStatus("$BASE_URL/mileage/redeem",
            JSONObject().put("deviceId", deviceId(context)).put("phone", phone)
                .put("product", PRODUCT).put("requestId", requestId)
        )
        val body = response.body
        if (response.code in 200..299 && body.optBoolean("ok", false)) {
            val profile = body.optJSONObject("profile")
                ?: return RedemptionResult(false, "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요.")
            val responseOwner = profile.optString("memberId") + "|" +
                profile.optString("product", PRODUCT)
            if (responseOwner != owner || profile.optString("product", PRODUCT) != PRODUCT ||
                !profile.has("mileage") || !profile.has("mileageAvailable") ||
                profile.optString("expiresAt").isBlank()) {
                return RedemptionResult(false, "처리 결과를 확인하지 못했습니다. 다시 눌러 확인해 주세요.")
            }
            val updated = synchronized(cacheLock) {
                // Do not restore the previous account if it was cleared or
                // changed while the network request was in flight.
                if (redemptionIdentity(context) == owner) {
                    saveSuccess(context, profile)
                    clearPendingRedemption(context, owner, requestId)
                    localProfile(context)
                } else null
            }
            return RedemptionResult(true,
                if (body.optBoolean("duplicate", false)) "이미 처리된 마일리지 사용 내역입니다."
                else "이용기간이 1개월 연장되었습니다.", updated)
        }
        val retryable = body.optBoolean("retryable", response.code == 409) ||
            response.code >= 500 || response.code in setOf(401, 403, 408, 425, 429)
        if (response.code in 400..499 && !retryable && body.has("ok") && !body.optBoolean("ok", true)) {
            clearPendingRedemption(context, owner, requestId)
        }
        val serverMessage = body.optString("message").trim()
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

    private fun postJsonWithStatus(url: String, body: JSONObject): HttpJsonResponse {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 15000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
        }
        try {
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.let {
                BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { reader -> reader.readText() }
            } ?: ""
            return HttpJsonResponse(code, JSONObject(text))
        } finally {
            conn.disconnect()
        }
    }

    private fun postJson(url: String, body: JSONObject): JSONObject {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 15000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
        return JSONObject(text)
    }
}
