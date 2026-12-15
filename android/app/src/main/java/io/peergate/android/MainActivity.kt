package io.peergate.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class AndroidUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val updateAvailable: Boolean,
    val releaseUrl: String,
    val releaseNotes: String,
    val apkUrl: String,
    val checksumsUrl: String,
)

data class PeerItemUI(
    val name: String,
    val hostname: String,
    val ip: String,
    val subnets: String,
    val online: Boolean,
    val path: String,
    val rttMs: Double,
    val ports: String,
)

data class StatusUI(
    val running: Boolean = false,
    val controlOnline: Boolean = false,
    val joined: Boolean = false,
    val serverURL: String = "",
    val networkName: String = "",
    val networkCIDR: String = "",
    val nodeName: String = "",
    val overlayIP: String = "",
    val mode: String = "auto",
    val primaryPath: String = "offline",
    val avgRttMs: Double = 0.0,
    val lastError: String = "",
    val peers: List<PeerItemUI> = emptyList(),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        PeerGateVpnService.getOrCreateClient(this)
        setContent {
            val dark = isSystemInDarkTheme()
            val scheme = if (dark) {
                darkColorScheme(
                    background = Color(0xFF1A1A1E),
                    surface = Color(0xFF232327),
                    primary = Color(0xFF6366F1),
                )
            } else {
                lightColorScheme(
                    background = Color(0xFFF4F4F6),
                    surface = Color(0xFFFFFFFF),
                    primary = Color(0xFF4F46E5),
                )
            }
            MaterialTheme(colorScheme = scheme) {
                PeerGateScreen()
            }
        }
    }
}

@Composable
fun PeerGateScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf(StatusUI()) }
    var serverUrl by remember { mutableStateOf("") }
    var inviteCode by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf(Build.MODEL ?: "android") }
    var joining by remember { mutableStateOf(false) }
    var updateInfo by remember { mutableStateOf<AndroidUpdateInfo?>(null) }
    var showUpdateDialog by remember { mutableStateOf(false) }
    var checkingUpdate by remember { mutableStateOf(false) }
    var downloadingUpdate by remember { mutableStateOf(false) }
    var updateError by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        val st = withContext(Dispatchers.IO) { readStatus(ctx) }
        val info = withContext(Dispatchers.IO) { checkAndroidUpdate(ctx, st.serverURL) }
        if (info != null) updateInfo = info
    }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            startVpnService(ctx)
        } else {
            Toast.makeText(ctx, "需要授予 VPN 权限才能启动隧道", Toast.LENGTH_SHORT).show()
        }
    }

    val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@rememberLauncherForActivityResult
        try {
            val obj = JSONObject(raw)
            if (obj.has("server")) serverUrl = obj.getString("server")
            if (obj.has("code")) inviteCode = obj.getString("code")
            Toast.makeText(ctx, "已识别邀请码 $inviteCode", Toast.LENGTH_SHORT).show()
        } catch (_: Exception) {
            inviteCode = raw.trim()
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            status = readStatus(ctx)
            delay(1800)
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
    ) { pad ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(vertical = 18.dp),
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("PeerGate", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Text(
                            if (status.joined) "${status.networkName} · ${status.networkCIDR}" else "零信任私有组网（仅路由虚拟网段，不改 DNS）",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconButton(onClick = {
                            showUpdateDialog = true
                            checkingUpdate = true
                            updateError = ""
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    try {
                                        checkAndroidUpdate(ctx, status.serverURL) to ""
                                    } catch (e: Exception) {
                                        null to (e.message ?: "检查更新失败")
                                    }
                                }
                                checkingUpdate = false
                                if (res.first != null) updateInfo = res.first else updateError = res.second
                            }
                        }) {
                            Box {
                                Icon(Icons.Default.SystemUpdate, contentDescription = "检查更新")
                                if (updateInfo?.updateAvailable == true) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .align(Alignment.TopEnd)
                                            .clip(CircleShape)
                                            .background(Color(0xFF189A58))
                                    )
                                }
                            }
                        }
                        IconButton(onClick = {
                            ctx.startService(Intent(ctx, PeerGateVpnService::class.java).apply { action = PeerGateVpnService.ACTION_PROBE })
                            Toast.makeText(ctx, "已触发直连探测", Toast.LENGTH_SHORT).show()
                        }) {
                            Icon(Icons.Default.Refresh, contentDescription = "探测直连")
                        }
                    }
                }
            }

            // Hero status + Connect toggle card
            item {
                Card(
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.clickable {
                                if (status.overlayIP.isNotBlank()) copyToClipboard(ctx, status.overlayIP)
                            }) {
                                Text(
                                    text = status.overlayIP.ifBlank { "未入网" },
                                    fontSize = 24.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "${pathLabel(status.primaryPath)}  ·  ${if (status.controlOnline) "控制面在线" else "离线缓存"}",
                                    fontSize = 12.sp,
                                    color = if (status.running) Color(0xFF189A58) else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Button(
                                onClick = {
                                    if (status.running) {
                                        ctx.startService(Intent(ctx, PeerGateVpnService::class.java).apply { action = PeerGateVpnService.ACTION_STOP })
                                    } else {
                                        val prep = VpnService.prepare(ctx)
                                        if (prep != null) vpnLauncher.launch(prep) else startVpnService(ctx)
                                    }
                                },
                                enabled = status.joined,
                                colors = if (status.running) ButtonDefaults.buttonColors(containerColor = Color(0xFFD64545)) else ButtonDefaults.buttonColors(),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(if (status.running) "断开" else "连接")
                            }
                        }

                        if (status.lastError.isNotBlank()) {
                            Text(status.lastError, color = Color(0xFFD64545), fontSize = 12.sp)
                        }

                        // Mode selector chips
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            val activeMode = if (status.mode == "fallback") "relay" else status.mode
                            listOf("auto" to "自动", "direct" to "仅直连", "relay" to "中继").forEach { (m, label) ->
                                FilterChip(
                                    selected = activeMode == m,
                                    onClick = {
                                        val c = PeerGateVpnService.getOrCreateClient(ctx)
                                        scope.launch(Dispatchers.IO) {
                                            try { c.setMode(m) } catch (_: Exception) {}
                                        }
                                        if (status.running) {
                                            ctx.startService(Intent(ctx, PeerGateVpnService::class.java).apply {
                                                action = PeerGateVpnService.ACTION_SET_MODE
                                                putExtra(PeerGateVpnService.EXTRA_MODE, m)
                                            })
                                        }
                                    },
                                    label = { Text(label, fontSize = 12.sp) },
                                )
                            }
                        }
                    }
                }
            }

            // Permitted peers list
            if (status.peers.isNotEmpty()) {
                item {
                    Text("已授权节点（点击复制 IP）", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
                items(status.peers) { p ->
                    Card(
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        modifier = Modifier.fillMaxWidth().clickable { copyToClipboard(ctx, p.ip) },
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Box(
                                    modifier = Modifier
                                        .size(9.dp)
                                        .clip(CircleShape)
                                        .background(if (p.online) Color(0xFF189A58) else Color(0xFF9CA3AF))
                                )
                                Column {
                                    Text(
                                        if (p.hostname.isNotBlank()) "${p.name} (${p.hostname})" else p.name,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 14.sp,
                                    )
                                    Text(
                                        "${p.ip}  ·  ${pathLabel(p.path)}${if (p.rttMs > 0) " (${String.format("%.0f", p.rttMs)}ms)" else ""}",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 12.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    if (p.ports.isNotBlank()) {
                                        Text("允许端口: ${p.ports}", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    if (p.subnets.isNotBlank()) {
                                        Text("转发子网: ${p.subnets}", fontSize = 11.sp, color = Color(0xFF189A58))
                                    }
                                }
                            }
                            Icon(Icons.Default.ContentCopy, contentDescription = "复制", modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }

            // Join / Re-bind card
            item {
                Card(
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(if (status.joined) "切换 / 重新入网" else "扫码或输入邀请码入网", fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            OutlinedButton(onClick = {
                                val opts = ScanOptions().apply {
                                    setPrompt("扫描 PeerGate 控制台生成的邀请二维码")
                                    setBeepEnabled(false)
                                    setOrientationLocked(false)
                                }
                                qrLauncher.launch(opts)
                            }) {
                                Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("扫码", fontSize = 12.sp)
                            }
                        }

                        OutlinedTextField(
                            value = serverUrl,
                            onValueChange = { serverUrl = it },
                            label = { Text("控制面地址") },
                            placeholder = { Text("https://pg.example.com") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = inviteCode,
                            onValueChange = { inviteCode = it },
                            label = { Text("邀请码 (PG-XXXX-XXXX)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = deviceName,
                            onValueChange = { deviceName = it },
                            label = { Text("设备名") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            enabled = !joining && serverUrl.isNotBlank() && inviteCode.isNotBlank(),
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            onClick = {
                                joining = true
                                scope.launch {
                                    val err = withContext(Dispatchers.IO) {
                                        try {
                                            val c = PeerGateVpnService.getOrCreateClient(ctx)
                                            c.join(serverUrl.trim(), inviteCode.trim(), deviceName.trim())
                                            null
                                        } catch (e: Exception) {
                                            e.message ?: "入网失败"
                                        }
                                    }
                                    joining = false
                                    if (err == null) {
                                        Toast.makeText(ctx, "入网成功，点击上方连接即可启动隧道", Toast.LENGTH_LONG).show()
                                        status = readStatus(ctx)
                                    } else {
                                        Toast.makeText(ctx, err, Toast.LENGTH_LONG).show()
                                    }
                                }
                            },
                        ) {
                            Text(if (joining) "正在注册设备..." else "加入网络")
                        }
                    }
                }
            }
        }
    }

    if (showUpdateDialog) {
        val info = updateInfo
        AlertDialog(
            onDismissRequest = { if (!downloadingUpdate) showUpdateDialog = false },
            title = {
                Text(
                    when {
                        checkingUpdate -> "正在检查更新…"
                        info?.updateAvailable == true -> "发现新版本 v${info.latestVersion}"
                        info != null -> "当前已是最新版本"
                        else -> "检查更新"
                    }
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (info != null) {
                        Text(
                            "当前版本: v${info.currentVersion}  ·  最新: v${info.latestVersion}",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (info.releaseNotes.isNotBlank()) {
                            Text(info.releaseNotes.take(400), fontSize = 12.sp)
                        }
                    }
                    if (updateError.isNotBlank()) {
                        Text(updateError, color = Color(0xFFD64545), fontSize = 12.sp)
                    }
                    if (downloadingUpdate) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Text("正在下载 APK 并校验 SHA-256…", fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                if (info?.updateAvailable == true && info.apkUrl.isNotBlank()) {
                    Button(
                        enabled = !downloadingUpdate,
                        onClick = {
                            downloadingUpdate = true
                            updateError = ""
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    downloadAndVerifyApk(ctx, info)
                                }
                                downloadingUpdate = false
                                res.onSuccess { apkFile ->
                                    showUpdateDialog = false
                                    installApkFile(ctx, apkFile)
                                }.onFailure { err ->
                                    updateError = err.message ?: "下载更新失败"
                                }
                            }
                        },
                    ) {
                        Text(if (downloadingUpdate) "下载中…" else "下载并安装")
                    }
                } else {
                    TextButton(onClick = { showUpdateDialog = false }) { Text("确定") }
                }
            },
            dismissButton = {
                Row {
                    if (info != null && info.releaseUrl.isNotBlank()) {
                        TextButton(
                            enabled = !downloadingUpdate,
                            onClick = {
                                ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(info.releaseUrl)))
                            },
                        ) { Text("发布页") }
                    }
                    if (info?.updateAvailable == true) {
                        TextButton(enabled = !downloadingUpdate, onClick = { showUpdateDialog = false }) {
                            Text("稍后")
                        }
                    }
                }
            },
        )
    }
}

private fun startVpnService(ctx: Context) {
    val intent = Intent(ctx, PeerGateVpnService::class.java).apply { action = PeerGateVpnService.ACTION_START }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        ctx.startForegroundService(intent)
    } else {
        ctx.startService(intent)
    }
}

private fun readStatus(ctx: Context): StatusUI {
    return try {
        val raw = PeerGateVpnService.getOrCreateClient(ctx).statusJSON()
        val o = JSONObject(raw)
        val arr = o.optJSONArray("peers") ?: JSONArray()
        val peers = buildList {
            for (i in 0 until arr.length()) {
                val p = arr.getJSONObject(i)
                val subArr = p.optJSONArray("approved_routes")
                val subs = buildList {
                    if (subArr != null) {
                        for (j in 0 until subArr.length()) add(subArr.optString(j))
                    }
                }.joinToString(", ")
                add(
                    PeerItemUI(
                        name = p.optString("name"),
                        hostname = p.optString("hostname", ""),
                        ip = p.optString("overlay_ip"),
                        subnets = subs,
                        online = p.optBoolean("online"),
                        path = p.optString("path_type", "offline"),
                        rttMs = p.optDouble("rtt_ms", 0.0),
                        ports = p.optString("allowed_ports", ""),
                    )
                )
            }
        }
        StatusUI(
            running = o.optBoolean("running") || PeerGateVpnService.isVpnRunning,
            controlOnline = o.optBoolean("control_online"),
            joined = o.optBoolean("joined"),
            serverURL = o.optString("server_url"),
            networkName = o.optString("network_name"),
            networkCIDR = o.optString("network_cidr"),
            nodeName = o.optString("node_name"),
            overlayIP = o.optString("overlay_ip"),
            mode = o.optString("mode", "auto"),
            primaryPath = o.optString("primary_path", "offline"),
            avgRttMs = o.optDouble("avg_rtt_ms", 0.0),
            lastError = o.optString("last_error").ifBlank { PeerGateVpnService.lastServiceError },
            peers = peers,
        )
    } catch (e: Exception) {
        StatusUI(lastError = e.message ?: "")
    }
}

private fun pathLabel(p: String): String = when (p) {
    "direct" -> "局域网直连"
    "lan-relay", "campus-relay" -> "内网中继"
    "relay-udp", "bj-udp" -> "边缘 UDP"
    "relay-wss", "bj-wss" -> "边缘 WSS"
    "fallback-wss", "hk-wss" -> "备用 WSS"
    else -> "待机"
}

private fun copyToClipboard(ctx: Context, text: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("PeerGate IP", text))
    Toast.makeText(ctx, "已复制 $text", Toast.LENGTH_SHORT).show()
}

private fun appVersionName(ctx: Context): String {
    return try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "0.2.5"
    } catch (_: Exception) {
        "0.2.5"
    }
}

private fun compareSemver(a: String, b: String): Int {
    fun parts(v: String): List<Int> =
        v.trim().removePrefix("v").removePrefix("V").substringBefore("-").split(".").map { it.toIntOrNull() ?: 0 }
    val pa = parts(a)
    val pb = parts(b)
    for (i in 0 until 3) {
        val va = pa.getOrElse(i) { 0 }
        val vb = pb.getOrElse(i) { 0 }
        if (va != vb) return va.compareTo(vb)
    }
    return 0
}

private fun checkAndroidUpdate(ctx: Context, serverURL: String = ""): AndroidUpdateInfo? {
    val cur = appVersionName(ctx).removePrefix("v")
    // 1. Prefer the joined control plane's cached update feed (zero GitHub API rate-limit).
    val srv = serverURL.trim().trimEnd('/')
    if (srv.startsWith("http://") || srv.startsWith("https://")) {
        runCatching {
            val ep = "$srv/api/v1/updates/latest?component=android&os=android&arch=arm64&current=$cur"
            val c = (URL(ep).openConnection() as HttpURLConnection).apply {
                connectTimeout = 6_000
                readTimeout = 8_000
                setRequestProperty("User-Agent", "PeerGate-Android/$cur")
            }
            try {
                if (c.responseCode == 200) {
                    val obj = JSONObject(c.inputStream.bufferedReader().use { it.readText() })
                    val latest = obj.optString("latest_version").removePrefix("v").trim()
                    if (latest.isNotBlank()) {
                        return AndroidUpdateInfo(
                            currentVersion = cur,
                            latestVersion = latest,
                            updateAvailable = compareSemver(cur, latest) < 0,
                            releaseUrl = obj.optString("release_url"),
                            releaseNotes = obj.optString("release_notes").trim(),
                            apkUrl = obj.optString("asset_url"),
                            checksumsUrl = obj.optString("checksums_url"),
                        )
                    }
                }
            } finally {
                c.disconnect()
            }
        }
    }

    // 2. Fallback: GitHub web 302 /releases/latest redirect (never hits api.github.com 60/hr limit).
    val conn = (URL("https://github.com/star5o/PeerGate/releases/latest").openConnection() as HttpURLConnection).apply {
        connectTimeout = 10_000
        readTimeout = 12_000
        instanceFollowRedirects = false
        setRequestProperty("User-Agent", "PeerGate-Android/$cur")
    }
    try {
        val code = conn.responseCode
        val loc = conn.getHeaderField("Location")?.trim().orEmpty()
        if (code !in 300..399 || loc.isBlank()) return null
        val tag = loc.trimEnd('/').substringAfterLast('/').trim()
        if (tag.isBlank() || tag == "latest" || tag == "releases") return null
        val latest = tag.removePrefix("v")
        val baseDL = "https://github.com/star5o/PeerGate/releases/download/$tag"
        return AndroidUpdateInfo(
            currentVersion = cur,
            latestVersion = latest,
            updateAvailable = latest.isNotBlank() && compareSemver(cur, latest) < 0,
            releaseUrl = "https://github.com/star5o/PeerGate/releases/tag/$tag",
            releaseNotes = "PeerGate $tag 现已发布（经 SHA-256 校验安装）。",
            apkUrl = "$baseDL/PeerGate-android-release.apk",
            checksumsUrl = "$baseDL/SHA256SUMS.txt",
        )
    } finally {
        conn.disconnect()
    }
}

private fun downloadAndVerifyApk(ctx: Context, info: AndroidUpdateInfo): Result<File> = runCatching {
    var expectedHash = ""
    if (info.checksumsUrl.isNotBlank()) {
        val c = (URL(info.checksumsUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("User-Agent", "PeerGate-Android-Updater")
        }
        try {
            if (c.responseCode == 200) {
                c.inputStream.bufferedReader().forEachLine { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 2 && cols[1].removePrefix("*") == "PeerGate-android-release.apk") {
                        expectedHash = cols[0].lowercase()
                    }
                }
            }
        } finally {
            c.disconnect()
        }
    }

    val dir = File(ctx.cacheDir, "updates").apply { mkdirs() }
    val outFile = File(dir, "PeerGate-${info.latestVersion}.apk")
    val conn = (URL(info.apkUrl).openConnection() as HttpURLConnection).apply {
        connectTimeout = 15_000
        readTimeout = 120_000
        instanceFollowRedirects = true
        setRequestProperty("User-Agent", "PeerGate-Android-Updater")
    }
    try {
        if (conn.responseCode != 200) error("下载失败 (HTTP ${conn.responseCode})")
        val md = MessageDigest.getInstance("SHA-256")
        conn.inputStream.use { input ->
            FileOutputStream(outFile).use { output ->
                val buf = ByteArray(32 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    output.write(buf, 0, n)
                    md.update(buf, 0, n)
                }
            }
        }
        if (expectedHash.isNotBlank()) {
            val got = md.digest().joinToString("") { "%02x".format(it) }
            if (got != expectedHash) {
                outFile.delete()
                error("APK SHA-256 校验不匹配，已中止安装")
            }
        }
    } finally {
        conn.disconnect()
    }
    outFile
}

private fun installApkFile(ctx: Context, apkFile: File) {
    val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", apkFile)
    val intent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(uri, "application/vnd.android.package-archive")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    ctx.startActivity(intent)
}
