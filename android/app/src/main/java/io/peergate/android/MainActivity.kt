package io.peergate.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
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
                    IconButton(onClick = {
                        ctx.startService(Intent(ctx, PeerGateVpnService::class.java).apply { action = PeerGateVpnService.ACTION_PROBE })
                        Toast.makeText(ctx, "已触发直连探测", Toast.LENGTH_SHORT).show()
                    }) {
                        Icon(Icons.Default.Refresh, contentDescription = "探测直连")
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
                            listOf("auto" to "自动", "direct" to "仅直连", "relay" to "主中继", "fallback" to "备用").forEach { (m, label) ->
                                FilterChip(
                                    selected = status.mode == m,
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
