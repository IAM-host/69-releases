package com.example.wheelprobe

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.Region
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.location.Geocoder
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.ViewConfiguration
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.Scroller
import android.widget.Space
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.annotation.SuppressLint
import java.util.Locale

/**
 * 관리자 로그인. 서버 /check-admin 으로 확인.
 */
object AdminPass {
    private const val PREF = "eunora_admin_pass"
    private const val KEY_ON = "unlocked"
    private const val KEY_NAME = "admin_name"
    private const val BASE_URL = "https://eunora-worker.eunora.workers.dev"

    fun normalizePhone(raw: String): String {
        val digits = raw.replace(Regex("\\D"), "")
        return if (digits.startsWith("82") && digits.length >= 12) {
            "0" + digits.substring(2)
        } else {
            digits
        }
    }

    fun isUnlocked(ctx: Context): Boolean {
        return ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getBoolean(KEY_ON, false)
    }

    fun unlock(ctx: Context, name: String = "") {
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_ON, true)
            .putString(KEY_NAME, name.trim())
            .apply()
    }

    fun savedName(ctx: Context): String {
        return ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getString(KEY_NAME, "") ?: ""
    }

    fun checkAdmin(name: String, phone: String, onResult: (Boolean) -> Unit) {
        Thread {
            try {
                val body = org.json.JSONObject()
                    .put("name", name.trim())
                    .put("phone", normalizePhone(phone))
                val conn = (java.net.URL("$BASE_URL/check-admin").openConnection() as java.net.HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 10000
                    readTimeout = 10000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
                java.io.OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = java.io.BufferedReader(java.io.InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
                val res = org.json.JSONObject(text)
                val admin = res.optBoolean("admin", false)
                android.os.Handler(android.os.Looper.getMainLooper()).post { onResult(admin) }
            } catch (_: Exception) {
                android.os.Handler(android.os.Looper.getMainLooper()).post { onResult(false) }
            }
        }.start()
    }
}
class MainActivity : Activity() {

    private val startupUpdateGate = StartupUpdateGate()

    companion object {
        private const val DETECTION_NOTIFICATION_CHANNEL_ID =
            "eunora_detection_status"

        private const val DETECTION_NOTIFICATION_ID =
            1001

        private const val REQUEST_POST_NOTIFICATIONS =
            1002

        const val DETECTING_CHANGED_ACTION = "com.example.wheelprobe.DETECTING_CHANGED"

        // GPS prefs (ModuleMain에서도 같은 키로 읽으면 됨)
        const val PREF_GPS_ENABLED = "gps_enabled"
        const val PREF_GPS_ADDRESS = "gps_address"
        const val PREF_GPS_LAT = "gps_lat"
        const val PREF_GPS_LNG = "gps_lng"
        const val PREF_ALLOW_DAERI = "allow_daeri"
        const val PREF_ALLOW_TAKSONG = "allow_taksong"
        const val PREF_TAKSONG_TODAY = "taksong_today"
        const val PREF_TAKSONG_TOMORROW = "taksong_tomorrow"
        private const val LINE_HISTORY_LIMIT = 5

        private fun historySetSuffix(index: Int): String {
            val kind = if (ConditionProvider.isTaksongIndex(index)) "taksong" else "daeri"
            return "${kind}_${ConditionProvider.localSetNumber(index)}"
        }

        fun includeHistoryKey(index: Int) = "include_word_history_${historySetSuffix(index)}"
        fun excludeHistoryKey(index: Int) = "exclude_word_history_${historySetSuffix(index)}"
    }

    private var editingSetIndex: Int? = null
    private var editingGps: Boolean = false
    private var visibleSetPage: Int = 0
    private var detectionStateReceiver: BroadcastReceiver? = null
    private var lineHistoryPopup: PopupWindow? = null
    private var restrictedInfoStatus: String? = null
    private var memberSessionAllowed = false
    private var adminConnectionOpen = false
    private var returningToForeground = false
    private var foregroundLicenseCheckInFlight = false
    private var myInfoReturnInFlight = false

    private val ivory =
        Color.rgb(
            232,
            221,
            199
        )

    private val titleIvory =
        Color.rgb(
            248,
            240,
            224
        )

    private val faintIvory =
        Color.argb(
            160,
            232,
            221,
            199
        )

    /**
     * 입력 박스 라벨용 — 입력 글자(ivory)보다 한 단계 낮은
     * 불투명 샴페인. 투명 처리 없이 위계만 둔다.
     */
    private val champagneLabel =
        Color.rgb(
            186,
            174,
            148
        )

    private val lineIvory =
        Color.argb(
            190,
            232,
            221,
            199
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        registerBackNavigation()
        registerDetectionReceiver()
        restrictedInfoStatus = savedInstanceState?.getString("restricted_info_status")
        visibleSetPage = savedInstanceState?.getInt("visible_set_page")
            ?.coerceIn(0, 1)
            ?: if (!preferences().getBoolean(PREF_ALLOW_DAERI, true) &&
                preferences().getBoolean(PREF_ALLOW_TAKSONG, true)) 1 else 0
        if (!initializeSetGroupsIfNeeded()) return

        if (AdminPass.isUnlocked(this)) {
            restrictedInfoStatus = null
            showMainScreen()
            enableUpdatesForAuthorizedSession()
            return
        }

        if (!MemberLicense.hasSavedConnection(this)) {
            showConnectionScreen()
            return
        }

        if (restrictedInfoStatus != null) {
            MemberLicense.checkOnline(this, ::showMemberAccess)
        } else {
            MemberLicense.check(this, ::showMemberAccess)
        }
    }

    private fun showMemberAccess(allowed: Boolean, message: String, status: String) {
        if (isFinishing || isDestroyed) return
        when {
            allowed -> {
                memberSessionAllowed = true
                restrictedInfoStatus = null
                showMainScreen()
                enableUpdatesForAuthorizedSession()
            }
            status == "expired" -> showExpiredScreen()
            else -> showConnectionScreen(message)
        }
    }

    override fun onStart() {
        super.onStart()
        val recheckLicense = returningToForeground && memberSessionAllowed && !AdminPass.isUnlocked(this)
        returningToForeground = false
        if (recheckLicense) startupUpdateGate.revoke()
        if (startupUpdateGate.onStart()) checkAppUpdate()
        if (!recheckLicense || foregroundLicenseCheckInFlight) return

        foregroundLicenseCheckInFlight = true
        MemberLicense.check(this) { allowed, message, status ->
            foregroundLicenseCheckInFlight = false
            if (isFinishing || isDestroyed || !memberSessionAllowed) return@check
            if (allowed) enableUpdatesForAuthorizedSession()
            else showMemberAccess(false, message, status)
        }
    }

    override fun onStop() {
        returningToForeground = true
        startupUpdateGate.onStop()
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putInt("visible_set_page", visibleSetPage)
        outState.putString("restricted_info_status", restrictedInfoStatus)
        super.onSaveInstanceState(outState)
    }

    private val backInvokedCallback =
        OnBackInvokedCallback {
            handleBackNavigation()
        }

    private fun registerBackNavigation() {
        if (
            Build.VERSION.SDK_INT >=
            Build.VERSION_CODES.TIRAMISU
        ) {
            onBackInvokedDispatcher
                .registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    backInvokedCallback
                )
        }
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    private fun registerDetectionReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == DETECTING_CHANGED_ACTION) {
                    val detecting = intent.getBooleanExtra("detecting", false)
                    if (!detecting) {
                        // 감지가 중지되었으므로 UI와 SharedPreferences를 갱신한다.
                        preferences().edit()
                            .putBoolean(ConditionProvider.PREF_DETECTING, false)
                            .apply()
                        if (memberSessionAllowed || AdminPass.isUnlocked(this@MainActivity)) {
                            showMainScreen()
                        }
                    }
                }
            }
        }
        val filter = IntentFilter(DETECTING_CHANGED_ACTION)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            registerReceiver(receiver, filter)
        }
        detectionStateReceiver = receiver
    }

    private fun handleBackNavigation() {
        if (adminConnectionOpen) {
            showConnectionScreen()
            return
        }

        if (editingGps) {
            editingGps = false
            showMainScreen()
            return
        }

        if (editingSetIndex != null) {
            editingSetIndex = null
            showMainScreen()
            return
        }

        finish()
    }

    /*
     * Android 12 이하의 물리/소프트 백 키 처리.
     * Android 13 이상은 OnBackInvokedCallback이 처리한다.
     */
    override fun onKeyUp(
        keyCode: Int,
        event: KeyEvent?
    ): Boolean {
        if (
            Build.VERSION.SDK_INT <
            Build.VERSION_CODES.TIRAMISU &&
            keyCode == KeyEvent.KEYCODE_BACK
        ) {
            handleBackNavigation()
            return true
        }

        return super.onKeyUp(
            keyCode,
            event
        )
    }

    override fun onDestroy() {
        startupUpdateGate.revoke()
        startupUpdateGate.onStop()
        if (
            Build.VERSION.SDK_INT >=
            Build.VERSION_CODES.TIRAMISU
        ) {
            onBackInvokedDispatcher
                .unregisterOnBackInvokedCallback(
                    backInvokedCallback
                )
        }

        detectionStateReceiver?.let {
            unregisterReceiver(it)
        }

        super.onDestroy()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(
            requestCode,
            permissions,
            grantResults
        )

        if (
            requestCode ==
            REQUEST_POST_NOTIFICATIONS
        ) {
            val detecting =
                preferences().getBoolean(
                    ConditionProvider.PREF_DETECTING,
                    false
                )

            updateDetectionNotification(
                detecting = detecting,
                requestPermission = false
            )
        }
    }

    private fun updateDetectionNotification(
        detecting: Boolean,
        requestPermission: Boolean
    ) {
        val notificationManager =
            getSystemService(
                NotificationManager::class.java
            )

        if (!detecting) {
            notificationManager.cancel(
                DETECTION_NOTIFICATION_ID
            )
            return
        }

        if (
            Build.VERSION.SDK_INT >=
            Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            if (requestPermission) {
                requestPermissions(
                    arrayOf(
                        Manifest.permission.POST_NOTIFICATIONS
                    ),
                    REQUEST_POST_NOTIFICATIONS
                )
            }

            return
        }

        if (
            Build.VERSION.SDK_INT >=
            Build.VERSION_CODES.O
        ) {
            val channel =
                NotificationChannel(
                    DETECTION_NOTIFICATION_CHANNEL_ID,
                    "EUNORA 감지 상태",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description =
                        "EUNORA 감지 실행 상태를 표시합니다."

                    setShowBadge(false)
                }

            notificationManager.createNotificationChannel(
                channel
            )
        }

        val openAppIntent =
            Intent(
                this,
                MainActivity::class.java
            ).apply {
                flags =
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP
            }

        val pendingIntentFlags =
            PendingIntent.FLAG_UPDATE_CURRENT or
                    if (
                        Build.VERSION.SDK_INT >=
                        Build.VERSION_CODES.M
                    ) {
                        PendingIntent.FLAG_IMMUTABLE
                    } else {
                        0
                    }

        val openAppPendingIntent =
            PendingIntent.getActivity(
                this,
                0,
                openAppIntent,
                pendingIntentFlags
            )

        val notificationBuilder =
            if (
                Build.VERSION.SDK_INT >=
                Build.VERSION_CODES.O
            ) {
                Notification.Builder(
                    this,
                    DETECTION_NOTIFICATION_CHANNEL_ID
                )
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(this)
            }

        val notification =
            notificationBuilder
                .setContentTitle("EUNORA")
                .setContentText("DETECTING...")
                .setSmallIcon(
                    R.drawable.ic_notification_eunora
                )
                .setContentIntent(
                    openAppPendingIntent
                )
                .setOngoing(true)
                .setAutoCancel(false)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(
                    Notification.CATEGORY_SERVICE
                )
                .build()

        notificationManager.notify(
            DETECTION_NOTIFICATION_ID,
            notification
        )
    }



    private fun formatDisplayDate(raw: String): String {
        if (raw.isBlank() || raw == "null") return "-"
        // ISO or timestamp-like → show yyyy-MM-dd HH:mm if possible
        return try {
            val cleaned = raw.replace("T", " ").replace("Z", "")
            if (cleaned.length >= 16) cleaned.substring(0, 16) else cleaned
        } catch (_: Exception) {
            raw
        }
    }

    private fun showMyInfoScreen() {
        val loadingRoot = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
            gravity = Gravity.CENTER
        }
        val loadingText = TextView(this).apply {
            text = "불러오는 중…"
            setTextColor(faintIvory)
            textSize = 14f
        }
        loadingRoot.addView(loadingText)
        setContentView(loadingRoot)

        MemberLicense.refreshProfile(this) { profile ->
            if (isFinishing || isDestroyed || !loadingRoot.isAttachedToWindow) return@refreshProfile
            when {
                profile != null -> renderMyInfo(profile)
                AdminPass.isUnlocked(this) -> renderMyInfo(MemberLicense.localProfile(this))
                else -> showConnectionScreen("기기 연결을 확인해 주세요.")
            }
        }
    }

    private fun canShowMemberInfo(): Boolean {
        if (isFinishing || isDestroyed) return false
        if (MemberLicense.isLocallyBound(this) || AdminPass.isUnlocked(this)) return true
        showConnectionScreen("기기 연결을 확인해 주세요.")
        return false
    }

    private fun renderMyInfo(p: MemberLicense.Profile) {
        if (p.status == "expired" && !AdminPass.isUnlocked(this)) restrictMemberAccess("expired")
        val screenRoot = createBaseScreen(titleText = "내 정보")

        val scrollView = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(28), dp(72), dp(28), dp(28))
        }

        // 상단 오른쪽 정렬 링크 (본문 안 → 터치 정상)
        val topLinks = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setPadding(0, 0, 0, dp(28))
        }
        val refLink = TextView(this).apply {
            text = "추천 목록"
            textSize = 13f
            setTextColor(titleIvory)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            minHeight = dp(44)
            setOnClickListener { showReferralListScreen() }
        }
        val sep = TextView(this).apply {
            text = "|"
            textSize = 13f
            setTextColor(Color.argb(140, 248, 240, 224))
            setPadding(dp(2), dp(12), dp(2), dp(12))
        }
        val mileLink = TextView(this).apply {
            text = "마일리지 내역"
            textSize = 13f
            setTextColor(titleIvory)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            minHeight = dp(44)
            setOnClickListener { showMileageHistoryScreen() }
        }
        topLinks.addView(refLink)
        topLinks.addView(sep)
        topLinks.addView(mileLink)
        content.addView(
            topLinks,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )

        fun addField(label: String, value: String) {
            val labelView = TextView(this).apply {
                text = label
                textSize = 11f
                setTextColor(faintIvory)
                letterSpacing = 0.04f
            }
            val valueView = TextView(this).apply {
                text = value.ifBlank { "-" }
                textSize = 16f
                setTextColor(ivory)
                setPadding(0, dp(4), 0, dp(18))
            }
            content.addView(labelView)
            content.addView(valueView)
        }

        val invite = if (p.inviteCode == "ADMIN") "" else p.inviteCode

        val displayName = p.name.ifBlank { "-" }
        addField("이름", displayName)
        addField("시작일", formatDisplayDate(p.createdAt.ifBlank { p.paidAt }))
        addField("만료일", formatDisplayDate(p.expiresAt))

        val codeLabel = TextView(this).apply {
            text = "초대코드"
            textSize = 11f
            setTextColor(faintIvory)
            letterSpacing = 0.04f
        }
        content.addView(codeLabel)

        val codeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(18))
        }
        val codeValue = TextView(this).apply {
            text = invite.ifBlank { "-" }
            textSize = 16f
            setTextColor(ivory)
            letterSpacing = 0.08f
        }
        codeRow.addView(
            codeValue,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        )
        if (invite.isNotBlank()) {
            val copyBtn = TextView(this).apply {
                text = "복사"
                textSize = 12f
                setTextColor(titleIvory)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                minHeight = dp(44)
                setOnClickListener {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("invite", invite))
                    Toast.makeText(this@MainActivity, "복사되었습니다", Toast.LENGTH_SHORT).show()
                }
            }
            codeRow.addView(copyBtn)
        }
        content.addView(codeRow)

        addField("추천 인원수", "${p.referralActive}명 이용중 · 총 ${p.referralTotal}명")
        content.addView(TextView(this).apply {
            text = "마일리지"
            textSize = 11f
            setTextColor(faintIvory)
            letterSpacing = 0.04f
        })
        val mileageRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(18))
        }
        mileageRow.addView(TextView(this).apply {
            text = "%,d".format(p.mileage)
            textSize = 16f
            setTextColor(ivory)
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val mileageUse = TextView(this).apply {
            text = "마일리지 사용"
            textSize = 12f
            setTextColor(titleIvory)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            minHeight = dp(44)
            isClickable = true
            isFocusable = true
            setOnClickListener { confirmMileageRedemption(this, p) }
        }
        mileageRow.addView(mileageUse)
        content.addView(mileageRow)
        addField("최근 결제일", formatDisplayDate(p.paidAt))

        val backBtn = createActionButton("BACK", 48, true).apply {
            setOnClickListener { returnFromMyInfo() }
        }
        content.addView(
            Space(this),
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(20))
        )
        content.addView(backBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)))

        scrollView.addView(content)
        screenRoot.addView(
            scrollView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(72)
                bottomMargin = dp(24)
            }
        )

        // 화면 오른쪽 맨 하단 버전 표시 (빌드 versionName / versionCode)
        val versionView = TextView(this).apply {
            text = appVersionLabel()
            textSize = 11f
            setTextColor(faintIvory)
            gravity = Gravity.END
            setPadding(dp(12), dp(8), dp(12), dp(8))
        }
        screenRoot.addView(
            versionView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = Gravity.BOTTOM or Gravity.END
                rightMargin = dp(16)
                bottomMargin = dp(16)
            }
        )

        setContentView(screenRoot)
    }

    private fun confirmMileageRedemption(button: TextView, profile: MemberLicense.Profile) {
        if (isFinishing || isDestroyed || !button.isAttachedToWindow) return
        if (MemberLicense.isMileageRedemptionInFlight()) {
            Toast.makeText(this, "처리 중입니다. 잠시 후 다시 확인해 주세요.", Toast.LENGTH_SHORT).show()
            return
        }
        val pending = MemberLicense.hasPendingMileageRedemption(this)
        if (!pending && profile.mileageAvailable < MemberLicense.MONTHLY_PRICE) {
            Toast.makeText(this, "사용 가능한 마일리지가 부족합니다.", Toast.LENGTH_LONG).show()
            return
        }
        button.isEnabled = false
        var submitted = false
        val dialog = AlertDialog.Builder(this)
            .setMessage(if (pending) "이전 마일리지 사용 요청의 처리 결과를 확인할까요?"
                else "10만 마일리지를 사용해 이용기간을 1개월 연장할까요?")
            .setNegativeButton("취소", null)
            .setPositiveButton(if (pending) "확인" else "사용하기") { _, _ ->
                submitted = true
                MemberLicense.redeemMileage(this) { ok, message, updated ->
                    if (isFinishing || isDestroyed || !button.isAttachedToWindow) return@redeemMileage
                    if (!canShowMemberInfo()) return@redeemMileage
                    Toast.makeText(this, message, Toast.LENGTH_LONG).show()
                    if (ok && updated != null) {
                        if (updated.allowed) restrictedInfoStatus = null
                        renderMyInfo(updated)
                    } else {
                        button.isEnabled = true
                    }
                }
            }
            .create()
        dialog.setOnDismissListener {
            if (!submitted && button.isAttachedToWindow) button.isEnabled = true
        }
        dialog.show()
    }

    private fun returnFromMyInfo() {
        if (myInfoReturnInFlight || isFinishing || isDestroyed) return
        if (AdminPass.isUnlocked(this)) {
            restrictedInfoStatus = null
            showMainScreen()
            return
        }
        myInfoReturnInFlight = true
        MemberLicense.checkOnline(this) { allowed, message, status ->
            myInfoReturnInFlight = false
            if (isFinishing || isDestroyed) return@checkOnline
            if (status == "error") {
                Toast.makeText(this, "이용 상태를 확인하지 못했습니다. 다시 시도해 주세요.", Toast.LENGTH_LONG).show()
            } else {
                showMemberAccess(allowed, message, status)
            }
        }
    }

    /** 예: v1.0.1 (2) */
    private fun appVersionLabel(): String {
        return try {
            val pm = packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            val name = info.versionName ?: "?"
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }
            "v$name ($code)"
        } catch (_: Exception) {
            "v?"
        }
    }

    private fun statusLabel(status: String): String {
        return when (status) {
            "paid" -> "이용중"
            "pending" -> "승인 대기"
            "expired" -> "만료"
            "blocked" -> "차단"
            else -> status
        }
    }

    private fun showReferralListScreen() {
        val screenRoot = createBaseScreen(titleText = "추천 목록")
        val loading = TextView(this).apply {
            text = "불러오는 중…"
            setTextColor(faintIvory)
            gravity = Gravity.CENTER
            setPadding(0, dp(120), 0, 0)
        }
        screenRoot.addView(loading)
        setContentView(screenRoot)

        MemberLicense.fetchReferrals(this) { items ->
            if (!screenRoot.isAttachedToWindow || !canShowMemberInfo()) return@fetchReferrals
            val root = createBaseScreen(titleText = "추천 목록")
            val scroll = ScrollView(this).apply {
                isFillViewport = true
                isVerticalScrollBarEnabled = false
            }
            val content = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(28), dp(120), dp(28), dp(28))
            }

            if (items.isEmpty()) {
                content.addView(TextView(this).apply {
                    text = "아직 추천한 회원이 없습니다."
                    textSize = 14f
                    setTextColor(faintIvory)
                    setPadding(0, dp(24), 0, dp(24))
                })
            } else {
                for (item in items) {
                    val row = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(0, dp(12), 0, dp(12))
                    }
                    val top = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                    }
                    top.addView(TextView(this).apply {
                        text = item.name.ifBlank { "-" }
                        textSize = 15f
                        setTextColor(ivory)
                    }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    top.addView(TextView(this).apply {
                        text = statusLabel(item.status)
                        textSize = 12f
                        setTextColor(if (item.status == "paid") titleIvory else faintIvory)
                    })
                    row.addView(top)
                    row.addView(TextView(this).apply {
                        text = listOf(item.region, formatDisplayDate(item.createdAt))
                            .filter { it.isNotBlank() && it != "-" }
                            .joinToString(" · ")
                        textSize = 12f
                        setTextColor(faintIvory)
                        setPadding(0, dp(4), 0, 0)
                    })
                    val line = View(this).apply {
                        setBackgroundColor(Color.argb(60, 232, 221, 199))
                    }
                    content.addView(row)
                    content.addView(line, LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(1)
                    ))
                }
            }

            content.addView(Space(this), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(20)
            ))
            content.addView(
                createActionButton("BACK", 48, true).apply {
                    setOnClickListener { showMyInfoScreen() }
                },
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
            )

            scroll.addView(content)
            root.addView(scroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(88)
                bottomMargin = dp(24)
            })
            setContentView(root)
        }
    }

    private fun showMileageHistoryScreen() {
        val screenRoot = createBaseScreen(titleText = "마일리지 내역")
        val loading = TextView(this).apply {
            text = "불러오는 중…"
            setTextColor(faintIvory)
            gravity = Gravity.CENTER
            setPadding(0, dp(120), 0, 0)
        }
        screenRoot.addView(loading)
        setContentView(screenRoot)

        MemberLicense.fetchMileage(this) { balance, items ->
            if (!screenRoot.isAttachedToWindow || !canShowMemberInfo()) return@fetchMileage
            val root = createBaseScreen(titleText = "마일리지 내역")
            val scroll = ScrollView(this).apply {
                isFillViewport = true
                isVerticalScrollBarEnabled = false
            }
            val content = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(28), dp(120), dp(28), dp(28))
            }

            content.addView(TextView(this).apply {
                text = "잔액"
                textSize = 11f
                setTextColor(faintIvory)
            })
            content.addView(TextView(this).apply {
                text = "%,d".format(balance)
                textSize = 22f
                setTextColor(titleIvory)
                setPadding(0, dp(4), 0, dp(24))
            })

            if (items.isEmpty()) {
                content.addView(TextView(this).apply {
                    text = "아직 마일리지 내역이 없습니다."
                    textSize = 14f
                    setTextColor(faintIvory)
                    setPadding(0, dp(8), 0, dp(24))
                })
            } else {
                for (item in items) {
                    val row = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(0, dp(12), 0, dp(12))
                    }
                    val left = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                    }
                    left.addView(TextView(this).apply {
                        text = item.memo.ifBlank {
                            if (item.type == "earn") "적립" else "출금"
                        }
                        textSize = 14f
                        setTextColor(ivory)
                    })
                    left.addView(TextView(this).apply {
                        text = formatDisplayDate(item.createdAt)
                        textSize = 11f
                        setTextColor(faintIvory)
                        setPadding(0, dp(3), 0, 0)
                    })
                    row.addView(left, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    row.addView(TextView(this).apply {
                        text = (if (item.amount >= 0) "+" else "") + "%,d".format(item.amount)
                        textSize = 15f
                        setTextColor(if (item.amount >= 0) titleIvory else Color.parseColor("#F87171"))
                    })
                    content.addView(row)
                    content.addView(View(this).apply {
                        setBackgroundColor(Color.argb(60, 232, 221, 199))
                    }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)))
                }
            }

            content.addView(Space(this), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(20)
            ))
            content.addView(
                createActionButton("BACK", 48, true).apply {
                    setOnClickListener { showMyInfoScreen() }
                },
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
            )

            scroll.addView(content)
            root.addView(scroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(88)
                bottomMargin = dp(24)
            })
            setContentView(root)
        }
    }


    private fun enableUpdatesForAuthorizedSession() {
        if (isFinishing || isDestroyed) return
        if (startupUpdateGate.authorize()) checkAppUpdate()
    }

    private fun checkAppUpdate() {
        UpdatePush.start(applicationContext)
        AppUpdater.start(applicationContext)
    }

    private fun restrictMemberAccess(status: String) {
        memberSessionAllowed = false
        restrictedInfoStatus = status
        startupUpdateGate.revoke()
        val store = preferences()
        if (store.getBoolean(ConditionProvider.PREF_DETECTING, false)) {
            store.edit().putBoolean(ConditionProvider.PREF_DETECTING, false).apply()
            ConditionBridgeReceiver.sendCurrentConditions(this)
        }
        updateDetectionNotification(detecting = false, requestPermission = false)
    }

    private fun showConnectionScreen(errorMessage: String? = null, administrator: Boolean = false) {
        restrictMemberAccess("unlinked")
        adminConnectionOpen = administrator
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
            setPadding(dp(28), dp(180), dp(28), dp(28))
        }

        root.addView(TextView(this).apply {
            text = if (administrator) "관리자 연결" else "EUNORA"
            textSize = 22f
            setTextColor(titleIvory)
            gravity = Gravity.CENTER
            letterSpacing = 0.26f
            typeface = Typeface.create("sans-serif", Typeface.NORMAL)
        })

        val retryingExistingConnection = !administrator && MemberLicense.hasExistingConnection(this)
        val firstInput = if (retryingExistingConnection) null else addConnectionInput(
            root,
            if (administrator) "이름" else "연결 코드",
            dp(56),
            if (administrator) InputType.TYPE_CLASS_TEXT
            else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        )
        val phoneInput = if (administrator) {
            addConnectionInput(root, "전화번호", dp(18), InputType.TYPE_CLASS_PHONE)
        } else null

        val errorView = TextView(this).apply {
            text = errorMessage ?: if (retryingExistingConnection) {
                "이용 상태를 다시 확인해 주세요."
            } else ""
            textSize = 13f
            setTextColor(Color.parseColor("#F87171"))
            setPadding(0, dp(14), 0, dp(8))
        }

        val action = if (retryingExistingConnection) "다시 확인" else "확인"
        val button = Button(this).apply {
            text = action
            setAllCaps(false)
            setTextColor(ivory)
            stateListAnimator = null
            elevation = 0f
            backgroundTintList = null
            background = roundedBackground(
                fillColor = Color.argb(35, 0, 0, 0),
                strokeColor = ivory,
                radiusDp = 14
            )
            setOnClickListener {
                val input = firstInput?.text?.toString()?.trim().orEmpty()
                val phone = phoneInput?.text?.toString()
                if (phone != null && (input.length < 2 || AdminPass.normalizePhone(phone).length < 10)) {
                    errorView.text = "이름과 전화번호를 확인해 주세요."
                    return@setOnClickListener
                }

                isEnabled = false
                text = "확인 중…"
                fun onComplete(allowed: Boolean, message: String, status: String) {
                    if (isFinishing || isDestroyed || !isAttachedToWindow) return
                    isEnabled = true
                    text = action
                    if (allowed || status == "expired" || (retryingExistingConnection && status == "unlinked")) {
                        showMemberAccess(allowed, message, status)
                    } else {
                        errorView.text = message
                    }
                }

                if (phone != null) {
                    AdminPass.checkAdmin(input, phone) { approved ->
                        if (!isFinishing && !isDestroyed && isAttachedToWindow && approved) {
                            AdminPass.unlock(this@MainActivity, input)
                            adminConnectionOpen = false
                        }
                        onComplete(approved, "관리자 계정을 확인해 주세요.", "admin")
                    }
                } else if (input.isBlank() && MemberLicense.hasSavedConnection(this@MainActivity)) {
                    MemberLicense.checkOnline(this@MainActivity, ::onComplete)
                } else {
                    MemberLicense.link(this@MainActivity, input, ::onComplete)
                }
            }
        }

        root.addView(errorView)
        root.addView(button, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(52)
        ).apply { topMargin = dp(12) })
        root.addView(TextView(this).apply {
            text = if (administrator) "돌아가기" else "관리자 연결"
            textSize = 12f
            setTextColor(faintIvory)
            gravity = Gravity.CENTER
            minHeight = dp(44)
            setOnClickListener { showConnectionScreen(administrator = !administrator) }
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(4) })

        setContentView(ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            addView(root)
        })
    }

    private fun addConnectionInput(
        root: LinearLayout,
        label: String,
        topPadding: Int,
        type: Int
    ): EditText {
        root.addView(TextView(this).apply {
            text = label
            textSize = 12f
            setTextColor(faintIvory)
            setPadding(0, topPadding, 0, 0)
        })
        val input = EditText(this).apply {
            setSingleLine()
            inputType = type
            setTextColor(ivory)
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            background = roundedBackground(
                fillColor = Color.argb(40, 0, 0, 0),
                strokeColor = lineIvory,
                radiusDp = 12
            )
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        root.addView(input, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) })
        return input
    }

    private fun showExpiredScreen() {
        restrictMemberAccess("expired")
        adminConnectionOpen = false
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
            gravity = Gravity.CENTER
            setPadding(dp(28), dp(28), dp(28), dp(28))
        }

        val msg = TextView(this).apply {
            text = "이용 기간이 만료되었습니다."
            textSize = 18f
            setTextColor(titleIvory)
            gravity = Gravity.CENTER
            letterSpacing = 0.04f
        }

        root.addView(msg)
        if (MemberLicense.isLocallyBound(this)) {
            root.addView(TextView(this).apply {
                text = "내 정보"
                textSize = 13f
                setTextColor(titleIvory)
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(12), dp(12), dp(12))
                minHeight = dp(44)
                setOnClickListener {
                    restrictedInfoStatus = "expired"
                    showMyInfoScreen()
                }
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = dp(18) })
        }
        setContentView(root)
    }

    private fun showMainScreen() {
        if (!memberSessionAllowed && !AdminPass.isUnlocked(this)) {
            if (restrictedInfoStatus == "expired") showExpiredScreen()
            else showConnectionScreen()
            return
        }
        editingSetIndex = null
        editingGps = false
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING)

        val preferences = preferences()

        val setConfigs =
            List(ConditionProvider.SET_COUNT) { index ->
                loadSetConfig(index)
            }

        val checkedSets =
            BooleanArray(ConditionProvider.SET_COUNT) { index ->
                preferences.getBoolean(
                    ConditionProvider.prefCheckedKey(index),
                    false
                )
            }

        val gpsConfig = loadGpsConfig()
        val gpsEnabled = preferences.getBoolean(PREF_GPS_ENABLED, false)

        var detecting =
            preferences.getBoolean(
                ConditionProvider.PREF_DETECTING,
                false
            )

        val canStart =
            canStartDetection(
                checkedSets = checkedSets,
                configs = setConfigs
            )

        /*
         * 저장 상태가 꼬여 활성 SET이 하나도 없는데 detecting=true인 경우
         * 무조건 감지를 꺼서 빈 조건 전체 일치를 막는다.
         */
        if (detecting && !canStart) {
            detecting = false

            preferences.edit()
                .putBoolean(
                    ConditionProvider.PREF_DETECTING,
                    false
                )
                .apply()

            ConditionBridgeReceiver.sendCurrentConditions(this)
        }

        updateDetectionNotification(
            detecting = detecting,
            requestPermission = false
        )

        val screenRoot =
            createBaseScreen(
                titleText = "EUNORA"
            )

        val allowDaeri = preferences.getBoolean(PREF_ALLOW_DAERI, true)
        val allowTaksong = preferences.getBoolean(PREF_ALLOW_TAKSONG, true)
        val allowTaksongToday = preferences.getBoolean(PREF_TAKSONG_TODAY, true)
        val allowTaksongTomorrow = preferences.getBoolean(PREF_TAKSONG_TOMORROW, true)

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(4), dp(24), dp(8))
        }
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        headerRow.addView(
            createKindTextRow(
                allowDaeri = allowDaeri,
                allowTaksong = allowTaksong,
                onDaeriClick = { toggleKindPref(PREF_ALLOW_DAERI, PREF_ALLOW_TAKSONG) },
                onTaksongClick = { toggleKindPref(PREF_ALLOW_TAKSONG, PREF_ALLOW_DAERI) }
            ),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        headerRow.addView(Space(this), LinearLayout.LayoutParams(0, dp(1), 1f))
        headerRow.addView(
            TextView(this).apply {
                text = "내 정보"
                textSize = 16f
                letterSpacing = 0f
                includeFontPadding = true
                setTextColor(Color.argb(200, 232, 221, 199))
                typeface = Typeface.create("sans-serif", Typeface.BOLD)
                setPadding(dp(6), dp(8), dp(6), dp(8))
                setOnClickListener { showMyInfoScreen() }
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        content.addView(headerRow)
        if (allowTaksong) {
            content.addView(
                createKindTextRow(
                    allowDaeri = allowTaksongToday,
                    allowTaksong = allowTaksongTomorrow,
                    daeriLabel = "오늘",
                    taksongLabel = "내일",
                    onDaeriClick = { toggleDatePref(PREF_TAKSONG_TODAY) },
                    onTaksongClick = { toggleDatePref(PREF_TAKSONG_TOMORROW) }
                ),
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    topMargin = dp(-6)
                    leftMargin = dp(54)
                }
            )
        }

        // GPS는 두 SET 페이지가 함께 쓰는 전역 설정이다.
        content.addView(
            createGpsRow(
                enabled = gpsEnabled,
                onToggleClick = click@{
                    val newEnabled = !preferences.getBoolean(PREF_GPS_ENABLED, false)
                    if (newEnabled && !loadGpsConfig().hasLocation()) {
                        Toast.makeText(this, "GPS 위치를 먼저 저장하세요.", Toast.LENGTH_SHORT).show()
                        showEditGpsScreen()
                        return@click
                    }
                    preferences.edit().putBoolean(PREF_GPS_ENABLED, newEnabled).commit()
                    makeConditionsPrefsReadable()
                    ConditionBridgeReceiver.sendCurrentConditions(this)
                    showMainScreen()
                },
                onTitleClick = { showEditGpsScreen() }
            ),
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(50))
        )
        if (gpsEnabled && gpsConfig.hasLocation() && gpsConfig.address.isNotBlank()) {
            content.addView(
                createGpsPlaceLabel(gpsConfig.address),
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    topMargin = dp(2)
                    leftMargin = dp(4)
                    rightMargin = dp(4)
                }
            )
        }

        val pager = HorizontalSetPager(this, visibleSetPage) { page ->
            // 페이지 이동은 보기만 바꾸며 감지/업종/SET 저장 상태를 바꾸지 않는다.
            visibleSetPage = page
        }
        for (page in 0..1) {
            val pageContent = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(8), 0, dp(12))
            }
            val firstIndex = page * ConditionProvider.SETS_PER_KIND
            for (index in firstIndex until firstIndex + ConditionProvider.SETS_PER_KIND) {
                pageContent.addView(
                    createSetRow(
                        setNumber = ConditionProvider.localSetNumber(index),
                        checked = checkedSets[index],
                        onCheckClick = {
                            val newChecked = !preferences.getBoolean(
                                ConditionProvider.prefCheckedKey(index), false
                            )
                            preferences.edit()
                                .putBoolean(ConditionProvider.prefCheckedKey(index), newChecked)
                                .apply()
                            val newCheckedSets = BooleanArray(ConditionProvider.SET_COUNT) { slot ->
                                preferences.getBoolean(ConditionProvider.prefCheckedKey(slot), false)
                            }
                            val detectionStillValid = canStartDetection(
                                checkedSets = newCheckedSets,
                                configs = List(ConditionProvider.SET_COUNT) { slot -> loadSetConfig(slot) }
                            )
                            if (preferences.getBoolean(ConditionProvider.PREF_DETECTING, false) &&
                                !detectionStillValid) {
                                preferences.edit()
                                    .putBoolean(ConditionProvider.PREF_DETECTING, false)
                                    .apply()
                            }
                            ConditionBridgeReceiver.sendCurrentConditions(this)
                            showMainScreen()
                        },
                        onTitleClick = { showEditSetScreen(index) }
                    ),
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(50))
                )
                if (checkedSets[index]) {
                    pageContent.addView(
                        createCurrentSettingBox(setConfigs[index]),
                        LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(7) }
                    )
                }
                if (ConditionProvider.localSetNumber(index) != ConditionProvider.SETS_PER_KIND) {
                    pageContent.addView(
                        Space(this),
                        LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(10))
                    )
                }
            }
            pager.addView(pageContent)
        }
        content.addView(
            pager,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        val mainScroll = SetPageScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(content)
        }
        screenRoot.addView(
            mainScroll,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(110)
                bottomMargin = dp(140)
            }
        )

        val onButton =
            Button(this).apply {
                text =
                    if (detecting) {
                        "DETECTING..."
                    } else {
                        "ON"
                    }

                textSize =
                    if (detecting) {
                        22f
                    } else {
                        27f
                    }

                setTextColor(
                    if (detecting || canStart) {
                        ivory
                    } else {
                        Color.argb(
                            100,
                            232,
                            221,
                            199
                        )
                    }
                )

                setAllCaps(false)
                letterSpacing = 0.13f
                gravity = Gravity.CENTER
                stateListAnimator = null
                elevation = 0f
                backgroundTintList = null

                typeface =
                    Typeface.create(
                        "sans-serif-light",
                        Typeface.NORMAL
                    )

                background =
                    roundedBackground(
                        fillColor = Color.argb(
                            35,
                            0,
                            0,
                            0
                        ),
                        strokeColor =
                            if (detecting || canStart) {
                                ivory
                            } else {
                                Color.argb(
                                    95,
                                    232,
                                    221,
                                    199
                                )
                            },
                        radiusDp = 18
                    )

                setOnClickListener {
                    val currentlyDetecting =
                        preferences.getBoolean(
                            ConditionProvider.PREF_DETECTING,
                            false
                        )

                    if (currentlyDetecting) {
                        preferences.edit()
                            .putBoolean(
                                ConditionProvider.PREF_DETECTING,
                                false
                            )
                            .apply()

                        updateDetectionNotification(
                            detecting = false,
                            requestPermission = false
                        )

                        ConditionBridgeReceiver.sendCurrentConditions(
                            this@MainActivity
                        )

                        showMainScreen()
                        return@setOnClickListener
                    }

                    val latestCheckedSets =
                        BooleanArray(
                            ConditionProvider.SET_COUNT
                        ) { index ->
                            preferences.getBoolean(
                                ConditionProvider.prefCheckedKey(index),
                                false
                            )
                        }

                    val latestConfigs =
                        List(
                            ConditionProvider.SET_COUNT
                        ) { index ->
                            loadSetConfig(index)
                        }

                    if (
                        !canStartDetection(
                            checkedSets = latestCheckedSets,
                            configs = latestConfigs
                        )
                    ) {
                        Toast.makeText(
                            this@MainActivity,
                            "설정이 저장된 SET을 하나 이상 체크하세요.",
                            Toast.LENGTH_SHORT
                        ).show()

                        return@setOnClickListener
                    }

                    preferences.edit()
                        .putBoolean(
                            ConditionProvider.PREF_DETECTING,
                            true
                        )
                        .apply()

                    updateDetectionNotification(
                        detecting = true,
                        requestPermission = true
                    )

                    ConditionBridgeReceiver.sendCurrentConditions(
                        this@MainActivity
                    )

                    showMainScreen()
                }
            }

        screenRoot.addView(
            onButton,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(64)
            ).apply {
                gravity = Gravity.BOTTOM
                leftMargin = dp(24)
                rightMargin = dp(24)
                bottomMargin = dp(60)
            }
        )

        setContentView(screenRoot)
    }

    private fun showEditSetScreen(
        setIndex: Int
    ) {
        editingSetIndex = setIndex
        visibleSetPage = if (ConditionProvider.isTaksongIndex(setIndex)) 1 else 0
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN)

        val initialConfig =
            loadSetConfig(setIndex)

        val screenRoot =
            createBaseScreen(
                titleText = "SET ${ConditionProvider.localSetNumber(setIndex)}",
                subtitleText = if (ConditionProvider.isTaksongIndex(setIndex)) "탁 송" else null
            )

        val content =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                clipChildren = false
                clipToPadding = false

                setPadding(
                    dp(24),
                    dp(56),
                    dp(24),
                    dp(8)
                )
            }

        val includeWordInput =
            createOutlinedInput(
                labelText = "단어감지",
                hintText = "",
                savedValue = initialConfig.includeWord,
                inputTypeValue = InputType.TYPE_CLASS_TEXT
            )

        val excludeWordInput =
            createOutlinedInput(
                labelText = "제외 단어",
                hintText = "",
                savedValue = initialConfig.excludeWord,
                inputTypeValue = InputType.TYPE_CLASS_TEXT
            )

        val fareInput =
            createOutlinedInput(
                labelText = "금액",
                hintText = "",
                savedValue = initialConfig.minFare,
                inputTypeValue = InputType.TYPE_CLASS_NUMBER,
                suffixText = "KRW"
            )

        val distanceInput =
            createOutlinedInput(
                labelText = "거리",
                hintText = "",
                savedValue = initialConfig.maxDistance,
                inputTypeValue =
                    InputType.TYPE_CLASS_NUMBER or
                            InputType.TYPE_NUMBER_FLAG_DECIMAL,
                suffixText = "km"
            )

        content.addView(
            wrapInputWithLineHistory(
                field = includeWordInput,
                historyKey = includeHistoryKey(setIndex)
            ),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        addFieldGap(content)

        content.addView(
            wrapInputWithLineHistory(
                field = excludeWordInput,
                historyKey = excludeHistoryKey(setIndex)
            ),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        addFieldGap(content)

        content.addView(
            fareInput.container,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            ).apply {
                topMargin = dp(10)
            }
        )
        addFieldGap(content)

        content.addView(
            distanceInput.container,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            ).apply {
                topMargin = dp(10)
            }
        )

        content.addView(
            Space(this),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(48)
            )
        )

        val saveButton =
            createActionButton(
                text = "SAVE",
                heightDp = 52,
                strong = true
            ).apply {
                setOnClickListener {
                    val includeWord =
                        includeWordInput.input.text
                            .toString()
                            .trim()
                    val excludeWord =
                        excludeWordInput.input.text
                            .toString()
                            .trim()

                    rememberLineHistory(includeHistoryKey(setIndex), includeWord)
                    rememberLineHistory(excludeHistoryKey(setIndex), excludeWord)

                    saveSetConfig(
                        index = setIndex,
                        config = SetConfig(
                            includeWord = includeWord,
                            excludeWord = excludeWord,

                            minFare =
                                fareInput.input.text
                                    .toString()
                                    .trim(),

                            maxDistance =
                                distanceInput.input.text
                                    .toString()
                                    .trim()
                        )
                    )

                    val preferences =
                        preferences()

                    val checkedSets =
                        BooleanArray(
                            ConditionProvider.SET_COUNT
                        ) { index ->
                            preferences.getBoolean(
                                ConditionProvider.prefCheckedKey(index),
                                false
                            )
                        }

                    val configs =
                        List(
                            ConditionProvider.SET_COUNT
                        ) { index ->
                            loadSetConfig(index)
                        }

                    if (
                        preferences.getBoolean(
                            ConditionProvider.PREF_DETECTING,
                            false
                        ) &&
                        !canStartDetection(
                            checkedSets = checkedSets,
                            configs = configs
                        )
                    ) {
                        preferences.edit()
                            .putBoolean(
                                ConditionProvider.PREF_DETECTING,
                                false
                            )
                            .apply()
                    }

                    ConditionBridgeReceiver.sendCurrentConditions(
                        this@MainActivity
                    )

                    editingSetIndex = null
                    showMainScreen()
                }
            }

        content.addView(
            saveButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            )
        )

        content.addView(
            Space(this),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(12)
            )
        )

        val backButton =
            createActionButton(
                text = "BACK",
                heightDp = 52,
                strong = true
            ).apply {
                setOnClickListener {
                    editingSetIndex = null
                    showMainScreen()
                }
            }

        content.addView(
            backButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            )
        )

        val editScroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(content)
        }
        screenRoot.addView(
            editScroll,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(100)
                bottomMargin = dp(80)
            }
        )

        val resetButton =
            createActionButton(
                text = "RESET",
                heightDp = 38,
                strong = false
            ).apply {
                textSize = 12f
                letterSpacing = 0.08f

                setOnClickListener {
                    includeWordInput.input.setText("")
                    excludeWordInput.input.setText("")
                    fareInput.input.setText("")
                    distanceInput.input.setText("")
                }
            }

        screenRoot.addView(
            resetButton,
            FrameLayout.LayoutParams(
                dp(104),
                dp(38)
            ).apply {
                gravity = Gravity.BOTTOM or Gravity.START
                leftMargin = dp(24)
                bottomMargin = dp(28)
            }
        )

        setContentView(screenRoot)
    }


    private fun showEditGpsScreen() {
        editingGps = true
        editingSetIndex = null
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN)

        val initial = loadGpsConfig()

        val screenRoot =
            createBaseScreen(
                titleText = "GPS"
            )

        val content =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                clipChildren = false
                clipToPadding = false

                setPadding(
                    dp(24),
                    dp(12),
                    dp(24),
                    dp(8)
                )
            }

        val addressInput =
            createOutlinedInput(
                labelText = "주소",
                hintText = "",
                savedValue = initial.address,
                inputTypeValue = InputType.TYPE_CLASS_TEXT
            )

        content.addView(
            addressInput.container,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            ).apply {
                topMargin = dp(10)
            }
        )

        content.addView(
            Space(this),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(36)
            )
        )

        val saveButton =
            createActionButton(
                text = "SAVE",
                heightDp = 52,
                strong = true
            ).apply {
                setOnClickListener {
                    val address =
                        addressInput.input.text.toString().trim()

                    // 비운 채 SAVE → GPS 위치/좌표 전부 삭제 + OFF
                    if (address.isBlank()) {
                        saveGpsConfig(GpsConfig())
                        preferences().edit()
                            .putBoolean(PREF_GPS_ENABLED, false)
                            .apply()
                        ConditionBridgeReceiver.sendCurrentConditions(this@MainActivity)
                        Toast.makeText(
                            this@MainActivity,
                            "GPS 위치가 삭제되었습니다.",
                            Toast.LENGTH_SHORT
                        ).show()
                        editingGps = false
                        showMainScreen()
                        return@setOnClickListener
                    }

                    // 저장 중 연타 방지
                    isEnabled = false
                    text = "..."

                    Thread {
                        val resolved =
                            resolveAddressToLatLng(address)

                        runOnUiThread {
                            isEnabled = true
                            text = "SAVE"

                            if (resolved == null) {
                                Toast.makeText(
                                    this@MainActivity,
                                    "주소를 좌표로 변환하지 못했습니다.",
                                    Toast.LENGTH_SHORT
                                ).show()
                                return@runOnUiThread
                            }

                            saveGpsConfig(
                                GpsConfig(
                                    address = resolved.displayName,
                                    lat = resolved.lat.toString(),
                                    lng = resolved.lng.toString()
                                )
                            )
                            ConditionBridgeReceiver.sendCurrentConditions(this@MainActivity)

                            Toast.makeText(
                                this@MainActivity,
                                "저장됨",
                                Toast.LENGTH_SHORT
                            ).show()

                            editingGps = false
                            showMainScreen()
                        }
                    }.start()
                }
            }

        content.addView(
            saveButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            )
        )

        content.addView(
            Space(this),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(12)
            )
        )

        val backButton =
            createActionButton(
                text = "BACK",
                heightDp = 52,
                strong = true
            ).apply {
                setOnClickListener {
                    editingGps = false
                    showMainScreen()
                }
            }

        content.addView(
            backButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            )
        )

        screenRoot.addView(
            content,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply {
                topMargin = dp(108)
                bottomMargin = dp(80)
            }
        )

        val resetButton =
            createActionButton(
                text = "RESET",
                heightDp = 38,
                strong = false
            ).apply {
                textSize = 12f
                letterSpacing = 0.08f

                setOnClickListener {
                    addressInput.input.setText("")
                }
            }

        screenRoot.addView(
            resetButton,
            FrameLayout.LayoutParams(
                dp(104),
                dp(38)
            ).apply {
                gravity = Gravity.BOTTOM or Gravity.START
                leftMargin = dp(24)
                bottomMargin = dp(28)
            }
        )

        setContentView(screenRoot)
    }

    /**
     * 입력 지명 → 좌표 + 표시용 짧은 장소명.
     * 예: "강남역" → 좌표 + "서울특별시 강남구 강남역"
     * 백그라운드 스레드에서 호출할 것.
     */
    private data class ResolvedPlace(
        val lat: Double,
        val lng: Double,
        val displayName: String
    )

    private fun resolveAddressToLatLng(
        address: String
    ): ResolvedPlace? {
        return try {
            if (!Geocoder.isPresent()) {
                return null
            }

            val geocoder = Geocoder(this, Locale.KOREA)
            val inputName = address.trim()
            @Suppress("DEPRECATION")
            val forward = geocoder.getFromLocationName(inputName, 1)
            val hit = forward?.firstOrNull() ?: return null
            val lat = hit.latitude
            val lng = hit.longitude

            // 좌표 → 다시 주소 조회 (시/구 정보가 더 잘 나오는 경우가 많음)
            @Suppress("DEPRECATION")
            val reverse = try {
                geocoder.getFromLocation(lat, lng, 1)?.firstOrNull()
            } catch (_: Throwable) {
                null
            } ?: hit

            fun pick(vararg values: String?): String {
                for (v in values) {
                    val t = v?.trim().orEmpty()
                    if (t.isNotBlank()) return t
                }
                return ""
            }

            val admin = pick(reverse.adminArea, hit.adminArea)                 // 서울특별시
            val district = pick(
                reverse.subLocality,
                reverse.subAdminArea,
                hit.subLocality,
                hit.subAdminArea,
                reverse.locality?.takeIf { it != admin },
                hit.locality?.takeIf { it != admin }
            ) // 강남구

            val regionParts = linkedSetOf<String>()
            if (admin.isNotBlank()) regionParts.add(admin)
            if (district.isNotBlank() && district != admin) regionParts.add(district)

            // "광주광역시 상무지구" + 서구 → "광주광역시 서구 상무지구"
            // "강남역" → "서울특별시 강남구 강남역"
            val displayTokens = linkedSetOf<String>()
            fun addToken(raw: String) {
                val t = raw.trim()
                if (t.isBlank()) return
                if (displayTokens.any { it == t }) return
                displayTokens.add(t)
            }
            regionParts.forEach(::addToken)
            inputName.split(Regex("\\s+")).forEach { part ->
                val t = part.trim()
                if (t.isBlank()) return@forEach
                if (displayTokens.any { it == t || it.contains(t) }) return@forEach
                addToken(t)
            }
            val display = displayTokens.joinToString(" ").ifBlank { inputName }

            ResolvedPlace(lat = lat, lng = lng, displayName = display)
        } catch (_: Throwable) {
            null
        }
    }

    private fun createGpsRow(
        enabled: Boolean,
        onToggleClick: () -> Unit,
        onTitleClick: () -> Unit
    ): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL

            val title =
                TextView(this@MainActivity).apply {
                    text = "GPS"
                    textSize = 15f
                    setTextColor(ivory)
                    letterSpacing = 0.08f
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, 0, dp(12), 0)
                    setOnClickListener { onTitleClick() }
                }

            addView(
                title,
                LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    1f
                )
            )

            val toggle =
                TextView(this@MainActivity).apply {
                    // 표시는 반대로: 스푸핑 중(enabled) → "OFF", 꺼짐 → "ON"
                    text = if (enabled) "OFF" else "ON"
                    textSize = 13f
                    letterSpacing = 0.06f
                    gravity = Gravity.CENTER
                    // 테두리/글자 강조는 실제 스푸핑 상태 기준
                    setTextColor(if (enabled) titleIvory else faintIvory)
                    setPadding(dp(14), dp(8), dp(14), dp(8))
                    background =
                        roundedBackground(
                            fillColor = Color.argb(35, 0, 0, 0),
                            strokeColor = if (enabled) ivory else lineIvory,
                            radiusDp = 10
                        )
                    setOnClickListener { onToggleClick() }
                }

            addView(
                toggle,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }
    }

    /** GPS 줄 바로 아래 — 예: 서울특별시 강남구 강남역 (GPS와 같은 진한 색) */
    private fun createGpsPlaceLabel(placeText: String): TextView {
        return TextView(this).apply {
            text = placeText
            textSize = 15f
            setTextColor(ivory)
            letterSpacing = 0.02f
            setPadding(dp(2), dp(2), dp(2), dp(6))
            maxLines = 2
        }
    }

    private fun createGpsSettingBox(
        config: GpsConfig
    ): LinearLayout {
        val container =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(8), dp(10), dp(8), dp(10))
                background =
                    roundedBackground(
                        fillColor = Color.argb(45, 0, 0, 0),
                        strokeColor = lineIvory,
                        radiusDp = 14
                    )
            }
        addSummaryItem(parent = container, title = "위치", value = config.address)
        return container
    }

    private fun saveGpsConfig(config: GpsConfig) {
        preferences()
            .edit()
            .putString(PREF_GPS_ADDRESS, config.address)
            .putString(PREF_GPS_LAT, config.lat)
            .putString(PREF_GPS_LNG, config.lng)
            .commit()
        // XSharedPreferences / 모듈에서 읽을 수 있게 prefs 파일 권한 완화
        makeConditionsPrefsReadable()
    }

    private fun makeConditionsPrefsReadable() {
        try {
            val prefsFile = java.io.File(
                applicationInfo.dataDir,
                "shared_prefs/${ConditionProvider.PREF_FILE_NAME}.xml"
            )
            if (prefsFile.exists()) {
                prefsFile.setReadable(true, false)
                prefsFile.parentFile?.setExecutable(true, false)
                prefsFile.parentFile?.setReadable(true, false)
            }
        } catch (_: Throwable) {
        }
    }

    private fun loadGpsConfig(): GpsConfig {
        val preferences = preferences()
        return GpsConfig(
            address = preferences.getString(PREF_GPS_ADDRESS, "") ?: "",
            lat = preferences.getString(PREF_GPS_LAT, "") ?: "",
            lng = preferences.getString(PREF_GPS_LNG, "") ?: ""
        )
    }

    private fun createBaseScreen(
        titleText: String,
        subtitleText: String? = null
    ): FrameLayout {
        val screenRoot =
            FrameLayout(this).apply {
                setBackgroundColor(Color.BLACK)
            }

        val backgroundImage =
            ImageView(this).apply {
                setImageResource(
                    R.drawable.eunora_bg
                )

                scaleType =
                    ImageView.ScaleType.CENTER_CROP

                contentDescription = null
            }

        screenRoot.addView(
            backgroundImage,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        val overlay =
            View(this).apply {
                background =
                    GradientDrawable(
                        GradientDrawable.Orientation.TOP_BOTTOM,
                        intArrayOf(
                            Color.argb(15, 0, 0, 0),
                            Color.argb(35, 0, 0, 0),
                            Color.argb(80, 0, 0, 0),
                            Color.argb(175, 0, 0, 0),
                            Color.argb(225, 0, 0, 0)
                        )
                    )
            }

        screenRoot.addView(
            overlay,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        val title =
            TextView(this).apply {
                text = titleText
                textSize = 22f
                setTextColor(
                    if (titleText == "EUNORA") {
                        titleIvory
                    } else {
                        ivory
                    }
                )
                gravity = Gravity.CENTER
                letterSpacing = 0.26f

                typeface =
                    Typeface.create(
                        if (titleText == "EUNORA") {
                            "sans-serif"
                        } else {
                            "sans-serif-light"
                        },
                        Typeface.NORMAL
                    )
            }

        val titleBlock = if (subtitleText == null) {
            title
        } else {
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                addView(
                    title,
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                )
                addView(
                    TextView(this@MainActivity).apply {
                        text = subtitleText
                        textSize = 14f
                        setTextColor(ivory)
                        gravity = Gravity.CENTER
                        typeface = Typeface.create("sans-serif-light", Typeface.NORMAL)
                    },
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                )
            }
        }

        screenRoot.addView(
            titleBlock,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = Gravity.TOP
                topMargin = dp(38)
                leftMargin = dp(20)
                rightMargin = dp(20)
            }
        )

        return screenRoot
    }

    private fun toggleKindPref(targetKey: String, otherKey: String) {
        val preferences = preferences()
        val current = preferences.getBoolean(targetKey, true)
        val other = preferences.getBoolean(otherKey, true)
        if (current && !other) {
            Toast.makeText(this, "대리/탁송 중 하나는 켜져 있어야 합니다.", Toast.LENGTH_SHORT).show()
            return
        }
        val targetPage = if (targetKey == PREF_ALLOW_TAKSONG) 1 else 0
        if (!current) {
            visibleSetPage = targetPage
        } else if (visibleSetPage == targetPage) {
            visibleSetPage = 1 - targetPage
        }
        preferences.edit().putBoolean(targetKey, !current).commit()
        makeConditionsPrefsReadable()
        ConditionBridgeReceiver.sendCurrentConditions(this)
        showMainScreen()
    }

    private fun toggleDatePref(targetKey: String) {
        val preferences = preferences()
        val current = preferences.getBoolean(targetKey, true)
        preferences.edit().putBoolean(targetKey, !current).commit()
        makeConditionsPrefsReadable()
        ConditionBridgeReceiver.sendCurrentConditions(this)
        showMainScreen()
    }

    private fun createKindTextRow(
        allowDaeri: Boolean,
        allowTaksong: Boolean,
        onDaeriClick: () -> Unit,
        onTaksongClick: () -> Unit,
        daeriLabel: String = "대리",
        taksongLabel: String = "탁송"
    ): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            clipChildren = false
            clipToPadding = false
            setPadding(0, dp(4), dp(8), dp(4))

            fun kindText(label: String, on: Boolean, click: () -> Unit): TextView {
                return TextView(this@MainActivity).apply {
                    text = label
                    textSize = 16f
                    letterSpacing = 0f
                    includeFontPadding = true
                    gravity = Gravity.CENTER
                    setTextColor(
                        if (on) ivory
                        else Color.argb(72, 232, 221, 199)
                    )
                    typeface = Typeface.create("sans-serif", if (on) Typeface.BOLD else Typeface.NORMAL)
                    setPadding(dp(6), dp(8), dp(6), dp(8))
                    minHeight = dp(40)
                    setOnClickListener { click() }
                }
            }

            addView(
                kindText(daeriLabel, allowDaeri, onDaeriClick),
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            addView(
                kindText(taksongLabel, allowTaksong, onTaksongClick),
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    leftMargin = dp(18)
                }
            )
        }
    }

    private fun createSetRow(
        setNumber: Int,
        checked: Boolean,
        onCheckClick: () -> Unit,
        onTitleClick: () -> Unit
    ): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL

            val checkBox =
                TextView(this@MainActivity).apply {
                    text =
                        if (checked) {
                            "✓"
                        } else {
                            ""
                        }

                    textSize = 18f
                    setTextColor(ivory)
                    gravity = Gravity.CENTER

                    background =
                        roundedBackground(
                            fillColor = Color.argb(
                                30,
                                0,
                                0,
                                0
                            ),
                            strokeColor =
                                if (checked) {
                                    ivory
                                } else {
                                    lineIvory
                                },
                            radiusDp = 4
                        )

                    setOnClickListener {
                        onCheckClick()
                    }
                }

            addView(
                checkBox,
                LinearLayout.LayoutParams(
                    dp(28),
                    dp(28)
                )
            )

            val setTitle =
                TextView(this@MainActivity).apply {
                    text = "SET $setNumber"
                    textSize = 15f
                    setTextColor(ivory)
                    letterSpacing = 0.08f
                    gravity = Gravity.CENTER
                }

            val titleGroup = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                addView(
                    setTitle,
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                )
            }
            val titleArea = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(18), 0, dp(12), 0)
                addView(
                    titleGroup,
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                )
                setOnClickListener { onTitleClick() }
            }

            addView(
                titleArea,
                LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    1f
                )
            )
        }
    }

    private fun createCurrentSettingBox(
        config: SetConfig
    ): LinearLayout {
        val container =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL

                setPadding(
                    dp(8),
                    dp(10),
                    dp(8),
                    dp(10)
                )

                background =
                    roundedBackground(
                        fillColor = Color.argb(
                            45,
                            0,
                            0,
                            0
                        ),
                        strokeColor = lineIvory,
                        radiusDp = 14
                    )
            }

        addSummaryItem(
            parent = container,
            title = "단어",
            value = config.includeWord
        )

        addSummaryDivider(container)

        addSummaryItem(
            parent = container,
            title = "제외",
            value = config.excludeWord
        )

        addSummaryDivider(container)

        addSummaryItem(
            parent = container,
            title = "금액",
            value = config.minFare
        )

        addSummaryDivider(container)

        addSummaryItem(
            parent = container,
            title = "거리",
            value =
                if (config.maxDistance.isBlank()) {
                    ""
                } else {
                    "${config.maxDistance}km"
                }
        )

        return container
    }

    private fun addSummaryItem(
        parent: LinearLayout,
        title: String,
        value: String
    ) {
        val item =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
            }

        val titleView =
            TextView(this).apply {
                text = title
                textSize = 10.5f
                setTextColor(faintIvory)
                gravity = Gravity.CENTER
            }

        val valueView =
            TextView(this).apply {
                text =
                    value.ifBlank {
                        "-"
                    }

                textSize = 12f
                setTextColor(ivory)
                gravity = Gravity.CENTER
                maxLines = 1
            }

        item.addView(titleView)

        item.addView(
            valueView,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(4)
            }
        )

        parent.addView(
            item,
            LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f
            )
        )
    }

    private fun addSummaryDivider(
        parent: LinearLayout
    ) {
        val divider =
            View(this).apply {
                setBackgroundColor(
                    Color.argb(
                        90,
                        232,
                        221,
                        199
                    )
                )
            }

        parent.addView(
            divider,
            LinearLayout.LayoutParams(
                dp(1),
                dp(34)
            )
        )
    }

    private fun historyPrefs() =
        getSharedPreferences("eunora_line_history", MODE_PRIVATE)

    private fun loadLineHistory(key: String): List<String> {
        val raw = historyPrefs().getString(key, "") ?: ""
        val stored = raw.split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return stored.distinct().take(LINE_HISTORY_LIMIT)
    }

    private fun rememberLineHistory(key: String, value: String) {
        val line = value.trim()
        if (line.isEmpty()) return
        val stored = (historyPrefs().getString(key, "") ?: "")
            .split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != line }
        val next = (listOf(line) + stored).take(LINE_HISTORY_LIMIT)
        historyPrefs().edit()
            .putString(key, next.joinToString("\n"))
            .commit()
    }

    private fun removeLineHistory(key: String, value: String) {
        val target = value.trim()
        if (target.isEmpty()) return
        val next = (historyPrefs().getString(key, "") ?: "")
            .split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != target }
        historyPrefs().edit()
            .putString(key, next.joinToString("\n"))
            .commit()
    }

    private fun dismissLineHistoryPopup() {
        lineHistoryPopup?.dismiss()
        lineHistoryPopup = null
    }

    private fun showLineHistoryPopup(
        anchor: View,
        input: EditText,
        historyKey: String
    ) {
        val items = loadLineHistory(historyKey)
        if (items.isEmpty() || !anchor.isAttachedToWindow) return

        dismissLineHistoryPopup()

        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBackground(
                fillColor = Color.argb(235, 18, 16, 14),
                strokeColor = lineIvory,
                radiusDp = 12
            )
            setPadding(0, dp(4), 0, dp(4))
        }

        items.forEachIndexed { index, line ->
            if (index > 0) {
                panel.addView(
                    View(this).apply {
                        setBackgroundColor(Color.argb(40, 232, 221, 199))
                    },
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        1
                    ).apply {
                        leftMargin = dp(14)
                        rightMargin = dp(14)
                    }
                )
            }

            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }

            row.addView(
                TextView(this).apply {
                    text = line
                    textSize = 13.5f
                    includeFontPadding = false
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    setTextColor(ivory)
                    typeface = Typeface.create("sans-serif-light", Typeface.NORMAL)
                    setPadding(dp(16), dp(13), dp(4), dp(13))
                    setOnClickListener {
                        input.setText(line)
                        input.setSelection(line.length)
                        dismissLineHistoryPopup()
                    }
                },
                LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    1f
                )
            )

            row.addView(
                TextView(this).apply {
                    text = "×"
                    textSize = 18f
                    includeFontPadding = false
                    gravity = Gravity.CENTER
                    setTextColor(faintIvory)
                    setPadding(dp(14), dp(10), dp(16), dp(10))
                    setOnClickListener {
                        removeLineHistory(historyKey, line)
                        if (loadLineHistory(historyKey).isEmpty()) {
                            dismissLineHistoryPopup()
                        } else {
                            showLineHistoryPopup(anchor, input, historyKey)
                        }
                    }
                },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )

            panel.addView(
                row,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }

        val width = if (anchor.width > 0) anchor.width else ViewGroup.LayoutParams.MATCH_PARENT
        lineHistoryPopup = PopupWindow(
            panel,
            width,
            ViewGroup.LayoutParams.WRAP_CONTENT,
            false
        ).apply {
            isOutsideTouchable = true
            isFocusable = false
            elevation = dp(10).toFloat()
            showAsDropDown(anchor, 0, dp(6))
        }
    }

    private fun wrapInputWithLineHistory(
        field: InputBox,
        historyKey: String
    ): LinearLayout {
        val wrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            clipChildren = false
            clipToPadding = false
            setPadding(0, dp(10), 0, 0)
        }

        fun openHistory() {
            field.container.post {
                showLineHistoryPopup(
                    anchor = field.container,
                    input = field.input,
                    historyKey = historyKey
                )
            }
        }

        field.container.setOnClickListener {
            field.input.requestFocus()
            openHistory()
        }
        field.input.setOnClickListener {
            openHistory()
        }
        field.input.setOnFocusChangeListener { _, hasFocus ->
            if (!hasFocus) {
                rememberLineHistory(historyKey, field.input.text.toString())
                dismissLineHistoryPopup()
            }
        }

        wrap.addView(
            field.container,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(52)
            )
        )
        return wrap
    }

    private fun createOutlinedInput(
        labelText: String,
        hintText: String,
        savedValue: String,
        inputTypeValue: Int,
        suffixText: String? = null
    ): InputBox {
        val label =
            TextView(this).apply {
                text = labelText
                textSize = 12.5f
                includeFontPadding = false
                setTextColor(titleIvory)
                translationY = -dp(8).toFloat()
            }

        val cutoutStart =
            dp(12).toFloat()

        val cutoutEnd =
            dp(20).toFloat() +
                    label.paint.measureText(labelText)

        val container =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                clipChildren = false
                clipToPadding = false

                setPadding(
                    dp(16),
                    dp(4),
                    dp(16),
                    dp(2)
                )

                minimumHeight = 0

                background =
                    CutoutRoundedDrawable(
                        fillColor = Color.argb(
                            40,
                            0,
                            0,
                            0
                        ),
                        strokeColor = lineIvory,
                        strokeWidth = dp(1).toFloat(),
                        cornerRadius = dp(14).toFloat(),
                        topInset = dp(7).toFloat(),
                        cutoutStart = cutoutStart,
                        cutoutEnd = cutoutEnd
                    )
            }

        container.addView(label)

        val row =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }

        val input =
            EditText(this).apply {
                hint = hintText
                setText(savedValue)

                inputType = inputTypeValue
                isSingleLine = true
                textSize = 15f
                minHeight = 0
                minimumHeight = 0
                includeFontPadding = false
                setTextColor(ivory)

                setHintTextColor(
                    Color.argb(
                        95,
                        232,
                        221,
                        199
                    )
                )

                setPadding(
                    0,
                    0,
                    0,
                    0
                )

                background = null

                setSelection(
                    text.length
                )
            }

        row.addView(
            input,
            LinearLayout.LayoutParams(
                0,
                dp(32),
                1f
            )
        )

        if (!suffixText.isNullOrBlank()) {
            val suffix =
                TextView(this).apply {
                    text = suffixText
                    textSize = 13f
                    includeFontPadding = false
                    setTextColor(faintIvory)
                    gravity = Gravity.CENTER
                }

            row.addView(
                suffix,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    dp(32)
                )
            )
        }

        container.addView(
            row,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )

        return InputBox(
            container = container,
            input = input
        )
    }

    private fun createActionButton(
        text: String,
        heightDp: Int,
        strong: Boolean
    ): Button {
        return Button(this).apply {
            this.text = text
            textSize =
                if (strong) {
                    18f
                } else {
                    15f
                }

            setTextColor(
                if (strong) {
                    ivory
                } else {
                    faintIvory
                }
            )

            setAllCaps(false)
            letterSpacing = 0.12f
            gravity = Gravity.CENTER
            stateListAnimator = null
            elevation = 0f
            backgroundTintList = null

            background =
                roundedBackground(
                    fillColor =
                        if (strong) {
                            Color.argb(
                                35,
                                0,
                                0,
                                0
                            )
                        } else {
                            Color.TRANSPARENT
                        },
                    strokeColor =
                        if (strong) {
                            ivory
                        } else {
                            Color.argb(
                                105,
                                232,
                                221,
                                199
                            )
                        },
                    radiusDp =
                        if (heightDp >= 50) {
                            16
                        } else {
                            12
                        }
                )
        }
    }

    private fun addFieldGap(
        parent: LinearLayout
    ) {
        parent.addView(
            Space(this),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(20)
            )
        )
    }

    private fun saveSetConfig(
        index: Int,
        config: SetConfig
    ) {
        preferences()
            .edit()
            .putString(
                ConditionProvider.prefIncludeWordKey(index),
                config.includeWord
            )
            .putString(
                ConditionProvider.prefExcludeWordKey(index),
                config.excludeWord
            )
            .putString(
                ConditionProvider.prefMinFareKey(index),
                config.minFare
            )
            .putString(
                ConditionProvider.prefMaxDistanceKey(index),
                config.maxDistance
            )
            .apply()
    }

    private fun loadSetConfig(
        index: Int
    ): SetConfig {
        val preferences =
            preferences()

        return SetConfig(
            includeWord =
                preferences.getString(
                    ConditionProvider.prefIncludeWordKey(index),
                    ""
                ) ?: "",

            excludeWord =
                preferences.getString(
                    ConditionProvider.prefExcludeWordKey(index),
                    ""
                ) ?: "",

            minFare =
                preferences.getString(
                    ConditionProvider.prefMinFareKey(index),
                    ""
                ) ?: "",

            maxDistance =
                preferences.getString(
                    ConditionProvider.prefMaxDistanceKey(index),
                    ""
                ) ?: ""
        )
    }

    private fun canStartDetection(
        checkedSets: BooleanArray,
        configs: List<SetConfig>
    ): Boolean {
        val preferences = preferences()
        val allowDaeri = preferences.getBoolean(PREF_ALLOW_DAERI, true)
        val allowTaksong = preferences.getBoolean(PREF_ALLOW_TAKSONG, true) &&
                (preferences.getBoolean(PREF_TAKSONG_TODAY, true) ||
                        preferences.getBoolean(PREF_TAKSONG_TOMORROW, true))
        val selectedIndexes = checkedSets.indices.filter { index ->
            checkedSets[index] &&
                    if (ConditionProvider.isTaksongIndex(index)) allowTaksong else allowDaeri
        }
        return selectedIndexes.isNotEmpty() && selectedIndexes.all { index ->
            configs[index].hasAnyCondition()
        }
    }

    private fun initializeSetGroupsIfNeeded(): Boolean {
        if (!ConditionProvider.ensureSetGroupsMigrated(preferences())) {
            Toast.makeText(this, "설정을 불러오지 못했습니다. 앱을 다시 실행해 주세요.", Toast.LENGTH_LONG).show()
            finish()
            return false
        }
        migrateLineHistoryGroupsIfNeeded()
        return true
    }

    private fun migrateLineHistoryGroupsIfNeeded() {
        val history = historyPrefs()
        val migrationKey = "set_group_history_version"
        if (history.getInt(migrationKey, 0) >= 2) return
        val editor = history.edit()
        // 기존 SET 3은 탁송 SET 1이었다. 대리 SET 3에는 복사하지 않는다.
        for ((oldIndex, newIndex) in listOf(0 to 0, 1 to 1, 2 to ConditionProvider.SETS_PER_KIND)) {
            for ((oldKey, newKey) in listOf(
                "include_word_history_$oldIndex" to includeHistoryKey(newIndex),
                "exclude_word_history_$oldIndex" to excludeHistoryKey(newIndex)
            )) {
                if (!history.contains(newKey) && history.contains(oldKey)) {
                    editor.putString(newKey, history.getString(oldKey, "") ?: "")
                }
            }
        }
        editor.putInt(migrationKey, 2).commit()
    }

    private fun preferences() =
        getSharedPreferences(
            ConditionProvider.PREF_FILE_NAME,
            MODE_PRIVATE
        )

    /** 부모가 대각선 가로 스와이프를 세로 스크롤로 먼저 가로채지 않게 한다. */
    private class SetPageScrollView(context: Context) : ScrollView(context) {
        private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
        private var downX = 0f
        private var downY = 0f
        private var horizontalGesture = false
        private var verticalGesture = false

        override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downX = event.x
                    downY = event.y
                    horizontalGesture = false
                    verticalGesture = false
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = kotlin.math.abs(event.x - downX)
                    val dy = kotlin.math.abs(event.y - downY)
                    if (!horizontalGesture && !verticalGesture) {
                        if (dx > touchSlop && dx > dy * 1.2f) horizontalGesture = true
                        else if (dy > touchSlop && dy >= dx) verticalGesture = true
                    }
                    if (!verticalGesture) return false
                }
            }
            return super.onInterceptTouchEvent(event)
        }
    }

    /** 두 페이지의 보기만 바꾼다. 부모 ScrollView의 세로 스크롤과 자식 탭은 그대로 둔다. */
    private class HorizontalSetPager(
        context: Context,
        initialPage: Int,
        private val onPageChanged: (Int) -> Unit
    ) : ViewGroup(context) {
        private val scroller = Scroller(context)
        private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
        private val minimumFlingVelocity = ViewConfiguration.get(context).scaledMinimumFlingVelocity
        private val maximumFlingVelocity = ViewConfiguration.get(context).scaledMaximumFlingVelocity
        private var velocityTracker: VelocityTracker? = null
        private var page = initialPage.coerceIn(0, 1)
        private var downX = 0f
        private var downY = 0f
        private var lastX = 0f
        private var dragging = false
        private var verticalGesture = false
        private var laidOut = false

        init {
            // 대리는 왼쪽, 탁송은 오른쪽으로 고정한다.
            layoutDirection = View.LAYOUT_DIRECTION_LTR
            clipChildren = true
            isFocusable = true
        }

        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            val pageWidth = MeasureSpec.getSize(widthMeasureSpec)
            val exactHeight = MeasureSpec.getMode(heightMeasureSpec) == MeasureSpec.EXACTLY
            val childHeightSpec = if (exactHeight) heightMeasureSpec else
                MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
            var contentHeight = 0
            for (index in 0 until childCount) {
                getChildAt(index).measure(
                    MeasureSpec.makeMeasureSpec(pageWidth, MeasureSpec.EXACTLY),
                    childHeightSpec
                )
                contentHeight = maxOf(contentHeight, getChildAt(index).measuredHeight)
            }
            val pageHeight = resolveSize(contentHeight, heightMeasureSpec)
            setMeasuredDimension(pageWidth, pageHeight)
            for (index in 0 until childCount) {
                getChildAt(index).measure(
                    MeasureSpec.makeMeasureSpec(pageWidth, MeasureSpec.EXACTLY),
                    MeasureSpec.makeMeasureSpec(pageHeight, MeasureSpec.EXACTLY)
                )
            }
        }

        override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
            val pageWidth = right - left
            for (index in 0 until childCount) {
                getChildAt(index).layout(index * pageWidth, 0, (index + 1) * pageWidth, bottom - top)
            }
            if (!laidOut || changed) {
                scroller.forceFinished(true)
                scrollTo(page * pageWidth, 0)
                laidOut = true
            }
        }

        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                velocityTracker?.recycle()
                velocityTracker = VelocityTracker.obtain()
            }
            velocityTracker?.addMovement(event)
            val handled = super.dispatchTouchEvent(event)
            if (event.actionMasked == MotionEvent.ACTION_UP || event.actionMasked == MotionEvent.ACTION_CANCEL) {
                velocityTracker?.recycle()
                velocityTracker = null
            }
            return handled
        }

        override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    scroller.forceFinished(true)
                    downX = event.x
                    downY = event.y
                    lastX = event.x
                    dragging = false
                    verticalGesture = false
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = kotlin.math.abs(event.x - downX)
                    val dy = kotlin.math.abs(event.y - downY)
                    if (!dragging && !verticalGesture) {
                        if (dy > touchSlop && dy >= dx) {
                            verticalGesture = true
                        } else if (dx > touchSlop && dx > dy * 1.2f) {
                            dragging = true
                            parent?.requestDisallowInterceptTouchEvent(true)
                        }
                    }
                    if (dragging) return true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (!dragging && width > 0 && scrollX != page * width) settleToPage(page)
                }
            }
            return false
        }

        override fun onTouchEvent(event: MotionEvent): Boolean {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    scroller.forceFinished(true)
                    downX = event.x
                    downY = event.y
                    lastX = event.x
                    dragging = false
                    verticalGesture = false
                    return true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = kotlin.math.abs(event.x - downX)
                    val dy = kotlin.math.abs(event.y - downY)
                    if (!dragging && !verticalGesture) {
                        if (dy > touchSlop && dy >= dx) verticalGesture = true
                        else if (dx > touchSlop && dx > dy * 1.2f) {
                            dragging = true
                            parent?.requestDisallowInterceptTouchEvent(true)
                        }
                    }
                    if (dragging) {
                        val nextX = (scrollX + lastX - event.x).toInt()
                            .coerceIn(0, (childCount - 1).coerceAtLeast(0) * width)
                        scrollTo(nextX, 0)
                    }
                    lastX = event.x
                    return true
                }
                MotionEvent.ACTION_UP -> {
                    if (dragging && width > 0) {
                        velocityTracker?.computeCurrentVelocity(1000, maximumFlingVelocity.toFloat())
                        val velocity = velocityTracker?.xVelocity ?: 0f
                        val moved = kotlin.math.abs(event.x - downX) > touchSlop
                        val destination = if (moved && kotlin.math.abs(velocity) > minimumFlingVelocity) {
                            page + if (velocity < 0f) 1 else -1
                        } else {
                            (scrollX + width / 2) / width
                        }
                        settleToPage(destination)
                    } else {
                        settleToPage(page)
                        performClick()
                    }
                    dragging = false
                    return true
                }
                MotionEvent.ACTION_CANCEL -> {
                    settleToPage(page)
                    dragging = false
                    return true
                }
            }
            return super.onTouchEvent(event)
        }

        override fun performClick(): Boolean {
            super.performClick()
            return true
        }

        private fun settleToPage(destination: Int) {
            val target = destination.coerceIn(0, (childCount - 1).coerceAtLeast(0))
            if (target != page) {
                page = target
                onPageChanged(page)
            }
            scroller.startScroll(scrollX, 0, page * width - scrollX, 0, 240)
            postInvalidateOnAnimation()
        }

        override fun computeScroll() {
            if (scroller.computeScrollOffset()) {
                scrollTo(scroller.currX, 0)
                postInvalidateOnAnimation()
            }
        }
    }

    private class CutoutRoundedDrawable(
        fillColor: Int,
        strokeColor: Int,
        private val strokeWidth: Float,
        private val cornerRadius: Float,
        private val topInset: Float,
        private val cutoutStart: Float,
        private val cutoutEnd: Float
    ) : Drawable() {

        private val fillPaint =
            Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = fillColor
                style = Paint.Style.FILL
            }

        private val strokePaint =
            Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = strokeColor
                style = Paint.Style.STROKE
                strokeWidth = this@CutoutRoundedDrawable.strokeWidth
            }

        private val outlineRect =
            RectF()

        override fun draw(canvas: Canvas) {
            val halfStroke =
                strokeWidth / 2f

            outlineRect.set(
                bounds.left.toFloat() + halfStroke,
                bounds.top.toFloat() + topInset + halfStroke,
                bounds.right.toFloat() - halfStroke,
                bounds.bottom.toFloat() - halfStroke
            )

            if (
                outlineRect.width() <= 0f ||
                outlineRect.height() <= 0f
            ) {
                return
            }

            canvas.drawRoundRect(
                outlineRect,
                cornerRadius,
                cornerRadius,
                fillPaint
            )

            val savedCanvas =
                canvas.save()

            val cutoutLeft =
                bounds.left.toFloat() + cutoutStart

            val cutoutRight =
                bounds.left.toFloat() + cutoutEnd

            val cutoutBottom =
                bounds.top.toFloat() +
                        topInset +
                        strokeWidth * 2f

            if (
                Build.VERSION.SDK_INT >=
                Build.VERSION_CODES.O
            ) {
                canvas.clipOutRect(
                    cutoutLeft,
                    bounds.top.toFloat(),
                    cutoutRight,
                    cutoutBottom
                )
            } else {
                @Suppress("DEPRECATION")
                canvas.clipRect(
                    cutoutLeft,
                    bounds.top.toFloat(),
                    cutoutRight,
                    cutoutBottom,
                    Region.Op.DIFFERENCE
                )
            }

            canvas.drawRoundRect(
                outlineRect,
                cornerRadius,
                cornerRadius,
                strokePaint
            )

            canvas.restoreToCount(savedCanvas)
        }

        override fun setAlpha(alpha: Int) {
            fillPaint.alpha = alpha
            strokePaint.alpha = alpha
            invalidateSelf()
        }

        override fun setColorFilter(
            colorFilter: ColorFilter?
        ) {
            fillPaint.colorFilter = colorFilter
            strokePaint.colorFilter = colorFilter
            invalidateSelf()
        }

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int {
            return PixelFormat.TRANSLUCENT
        }
    }

    private fun roundedBackground(
        fillColor: Int,
        strokeColor: Int,
        radiusDp: Int
    ): GradientDrawable {
        return GradientDrawable().apply {
            shape =
                GradientDrawable.RECTANGLE

            setColor(fillColor)

            cornerRadius =
                dp(radiusDp).toFloat()

            setStroke(
                dp(1),
                strokeColor
            )
        }
    }

    private fun dp(
        value: Int
    ): Int {
        return (
                value *
                        resources.displayMetrics.density
                ).toInt()
    }

    private data class SetConfig(
        val includeWord: String = "",
        val excludeWord: String = "",
        val minFare: String = "",
        val maxDistance: String = ""
    ) {
        fun hasAnyCondition(): Boolean {
            return includeWord.isNotBlank() ||
                    excludeWord.isNotBlank() ||
                    minFare.isNotBlank() ||
                    maxDistance.isNotBlank()
        }
    }

    private data class GpsConfig(
        val address: String = "",
        val lat: String = "",
        val lng: String = ""
    ) {
        fun hasLocation(): Boolean {
            val latVal = lat.toDoubleOrNull()
            val lngVal = lng.toDoubleOrNull()
            return latVal != null && lngVal != null
        }
    }

    private data class InputBox(
        val container: LinearLayout,
        val input: EditText
    )
}