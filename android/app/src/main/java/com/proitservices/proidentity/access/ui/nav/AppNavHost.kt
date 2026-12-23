package com.proitservices.proidentity.access.ui.nav

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.TouchApp
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.proitservices.proidentity.access.R
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.proitservices.proidentity.access.bridge.defaultDeviceName
import com.proitservices.proidentity.access.model.TunnelInfo
import com.proitservices.proidentity.access.ui.design.EmptyState
import com.proitservices.proidentity.access.ui.model.Connection
import com.proitservices.proidentity.access.ui.model.ConnectionKind
import com.proitservices.proidentity.access.ui.model.buildConnections
import com.proitservices.proidentity.access.ui.model.liveFor
import com.proitservices.proidentity.access.ui.model.primaryConnection
import com.proitservices.proidentity.access.ui.screen.ConnectionDetailScreen
import com.proitservices.proidentity.access.ui.screen.HomeScreen
import com.proitservices.proidentity.access.ui.screen.LicensesScreen
import com.proitservices.proidentity.access.ui.screen.SettingsScreen
import com.proitservices.proidentity.access.ui.sheet.ConnectAuthSheet
import com.proitservices.proidentity.access.ui.sheet.ImportSheet
import com.proitservices.proidentity.access.ui.viewmodel.ManagedViewModel
import com.proitservices.proidentity.access.ui.viewmodel.TunnelViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.proitservices.proidentity.access.bridge.DashboardItem
import com.proitservices.proidentity.access.bridge.isOpenableUrl
import com.proitservices.proidentity.access.ui.screen.DashboardEntry
import com.proitservices.proidentity.access.ui.screen.DashboardScreen
import com.proitservices.proidentity.access.ui.sheet.DashboardVpnDialog
import com.proitservices.proidentity.access.ui.viewmodel.DashboardViewModel
import com.proitservices.proidentity.access.ui.viewmodel.LocalNetworkViewModel
import com.proitservices.proidentity.access.ui.sheet.LocalNetworkCheckingDialog
import com.proitservices.proidentity.access.ui.sheet.LocalNetworkConnectDialog
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle

/** A configuration picked from a file, waiting to be shown in the import sheet. */
data class ImportPrefill(val name: String?, val config: String)

private const val HOME = "home"
private const val DETAIL = "detail/{key}"
private const val SETTINGS = "settings"
private const val LICENSES = "licenses"
private const val DASHBOARD = "dashboard"

@Composable
fun AppNavHost(
    tunnelVm: TunnelViewModel,
    managedVm: ManagedViewModel,
    dashboardVm: DashboardViewModel,
    localVm: LocalNetworkViewModel,
    pendingImport: ImportPrefill?,
    onImportConsumed: () -> Unit,
    onPickFile: () -> Unit,
    /** Runs the action once VPN permission is granted (asks the system if needed). */
    withVpnPermission: (() -> Unit) -> Unit,
    onSignIn: () -> Unit,
) {
    val tunnelState by tunnelVm.uiState.collectAsStateWithLifecycle()
    val managedState by managedVm.uiState.collectAsStateWithLifecycle()
    val dashboardState by dashboardVm.uiState.collectAsStateWithLifecycle()
    val localState by localVm.uiState.collectAsStateWithLifecycle()
    val connections = remember(tunnelState, managedState, localState.localServerIds) {
        buildConnections(managedState, tunnelState, localState.localServerIds)
    }
    val active = connections.firstOrNull { it.isActive }
    val primary = primaryConnection(connections, tunnelVm.lastConnectionKey())

    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val version = remember {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull().orEmpty()
    }

    var showImport by rememberSaveable { mutableStateOf(false) }
    var importLoading by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf<String?>(null) }

    // ── Local network (server docs/local-network-api.md) ─────────────────
    val signedInManaged = managedState.settings.mode == "managed" && managedState.settings.loggedIn
    val lifecycleOwner = LocalLifecycleOwner.current
    // Signed in and in the foreground: check now, every 3 minutes and on network changes.
    LaunchedEffect(signedInManaged, managedState.settings.username, lifecycleOwner) {
        if (!signedInManaged) {
            localVm.clear()
            return@LaunchedEffect
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) { localVm.runWhileForeground() }
    }
    // Never while a tunnel is up or connecting; check again once the last one is down.
    val anyTunnelActive = connections.any { it.isActive }
    LaunchedEffect(anyTunnelActive, signedInManaged) {
        if (signedInManaged) localVm.onTunnelsActive(anyTunnelActive)
    }
    /** A short "Checking the network" while a fresh result is worked out. */
    var checkingNetwork by remember { mutableStateOf(false) }
    var awaitingLocal by remember { mutableStateOf(false) }
    /** Connect pressed on a server whose network the device is on. */
    var localConnectPrompt by remember { mutableStateOf<Connection?>(null) }
    /** Runs [action] with the local servers, checked again first when the result is old (at most ~3 s). */
    fun withLocalServers(action: (Set<String>) -> Unit) {
        if (!signedInManaged) { action(emptySet()); return }
        if (awaitingLocal) return
        awaitingLocal = true
        scope.launch {
            // Only flash the busy state when the check actually takes a moment.
            val busy = if (localVm.needsFreshCheck()) launch { delay(250); checkingNetwork = true } else null
            try {
                val local = localVm.freshLocalServers()
                busy?.cancel()
                checkingNetwork = false
                action(local)
            } finally {
                busy?.cancel()
                checkingNetwork = false
                awaitingLocal = false
            }
        }
    }

    // ── Actions ──────────────────────────────────────────────────────────
    val connect: (Connection) -> Unit = { c ->
        when {
            c.kind == ConnectionKind.Managed && c.serverId != null -> withLocalServers { local ->
                if (c.serverId in local) localConnectPrompt = c
                else withVpnPermission { managedVm.connectServer(c.serverId) }
            }
            c.tunnelId != null -> tunnelVm.connectTunnel(c.tunnelId) // asks for VPN permission itself
        }
    }
    val disconnect: (Connection) -> Unit = { c ->
        if (c.kind == ConnectionKind.Managed && c.serverId != null) managedVm.disconnectServer(c.serverId)
        else c.tunnelId?.let(tunnelVm::disconnectTunnel)
    }
    val delete: (Connection) -> Unit = { c -> c.tunnelId?.let(tunnelVm::startDeleteCountdown) }
    val refresh = { managedVm.refreshServers(); tunnelVm.refresh() }
    // ── Dashboard ────────────────────────────────────────────────────────
    // Home shown, signed in (again), or back in front: ask for the dashboards,
    // so the entry appears only while there is one.
    LaunchedEffect(signedInManaged, managedState.settings.username) { dashboardVm.refresh() }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { dashboardVm.refresh() }

    val blockedLink = stringResource(R.string.dashboard_link_blocked)
    val noApp = stringResource(R.string.dashboard_no_app)
    /** Opens a link tile outside the app: browser, mail or phone app. */
    fun openLink(item: DashboardItem) {
        val url = item.url.trim()
        if (!isOpenableUrl(url)) {
            scope.launch { snackbar.showSnackbar(blockedLink) }
            return
        }
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        if (url.startsWith("http", ignoreCase = true)) intent.addCategory(Intent.CATEGORY_BROWSABLE)
        try {
            context.startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            scope.launch { snackbar.showSnackbar(noApp) }
        } catch (_: SecurityException) {
            scope.launch { snackbar.showSnackbar(noApp) }
        }
    }
    /** A needs-VPN tile waiting for the person to choose a connection. */
    var vpnPrompt by remember { mutableStateOf<DashboardItem?>(null) }
    /** A tile that opens once this server is connected. */
    var pendingOpen by remember { mutableStateOf<Pair<DashboardItem, String>?>(null) }
    val openItem: (DashboardItem) -> Unit = { item ->
        if (item.kind == DashboardItem.KIND_LINK) {
            val connected = item.serverIds.any { managedState.serverStatuses[it]?.connected == true }
            if (!item.needsVpn || connected) openLink(item)
            else withLocalServers { local ->
                // On the network of one of its servers: reachable directly, no VPN needed.
                if (item.serverIds.any { it in local }) openLink(item) else vpnPrompt = item
            }
        }
    }
    pendingOpen?.let { pending ->
        val (item, serverId) = pending
        val status = managedState.serverStatuses[serverId]
        val busy = status?.connecting == true ||
            ((managedState.showTotpModal || managedState.showPushAuth) && managedState.totpTargetServerId == serverId)
        LaunchedEffect(pending, status?.connected == true, busy) {
            when {
                status?.connected == true -> { pendingOpen = null; openLink(item) }
                // Not connecting and no 2FA prompt: it failed or was cancelled. Wait a
                // moment first, since a push approval starts a fresh connect.
                !busy -> { delay(3_000); pendingOpen = null }
            }
        }
    }

    fun tunnelFor(c: Connection): TunnelInfo? = c.tunnelId?.let { id -> tunnelState.tunnels.find { it.id == id } }

    // ── Feedback ─────────────────────────────────────────────────────────
    LaunchedEffect(pendingImport) { if (pendingImport != null) showImport = true }
    LaunchedEffect(tunnelState.error) {
        tunnelState.error?.let { snackbar.showSnackbar(it); tunnelVm.clearError() }
    }
    LaunchedEffect(managedState.error) {
        managedState.error?.let { snackbar.showSnackbar(it); managedVm.clearError() }
    }
    // Back from an outage: reload what the server holds for the list.
    var wasOutage by remember { mutableStateOf(false) }
    LaunchedEffect(managedState.serverOutage != null) {
        if (wasOutage && managedState.serverOutage == null) tunnelVm.refresh()
        wasOutage = managedState.serverOutage != null
    }
    val pendingDelete = tunnelState.deletePendingId
    val pendingName = remember(pendingDelete) { tunnelState.tunnels.find { it.id == pendingDelete }?.name }
    val deletedMessage = if (pendingName != null) stringResource(R.string.snackbar_deleted, pendingName)
                         else stringResource(R.string.snackbar_deleted_configuration)
    val undoLabel = stringResource(R.string.common_undo)
    LaunchedEffect(pendingDelete) {
        // Keyed on the pending id: when the countdown commits, this effect is
        // cancelled and the snackbar dismisses itself.
        if (pendingDelete != null) {
            val result = snackbar.showSnackbar(
                deletedMessage,
                actionLabel = undoLabel,
                duration = SnackbarDuration.Indefinite,
            )
            if (result == SnackbarResult.ActionPerformed) tunnelVm.cancelDelete()
        }
    }

    // ── Screens ──────────────────────────────────────────────────────────
    NavHost(
        navController = nav,
        startDestination = HOME,
        enterTransition = { slideInHorizontally { it / 4 } + fadeIn() },
        exitTransition = { fadeOut() },
        popEnterTransition = { fadeIn() },
        popExitTransition = { slideOutHorizontally { it / 4 } + fadeOut() },
    ) {
        composable(HOME) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val wide = maxWidth >= 600.dp
                if (wide) {
                    var selectedKey by rememberSaveable { mutableStateOf<String?>(null) }
                    val selected = connections.find { it.key == selectedKey } ?: active ?: primary
                    Row(Modifier.fillMaxSize()) {
                        HomeScreen(
                            connections = connections, active = active, primary = primary,
                            live = tunnelState.liveFor(active), settings = managedState.settings,
                            refreshing = managedState.isLoading, snackbar = snackbar,
                            onRefresh = refresh, onOpen = { selectedKey = it.key },
                            onConnect = connect, onDisconnect = disconnect,
                            onImport = { showImport = true }, onSettings = { nav.navigate(SETTINGS) },
                            onSignIn = onSignIn, selectedKey = selected?.key, showPrimaryBar = false,
                            modifier = Modifier.weight(0.46f),
                            serverOutage = managedState.serverOutage, onRetryServer = managedVm::checkServerNow,
                            dashboardEntry = if (dashboardState.available) {
                                { DashboardEntry(dashboardState.dashboards.map { it.name }, dashboardState.stale, onOpen = { nav.navigate(DASHBOARD) }) }
                            } else null,
                        )
                        VerticalDivider()
                        Box(Modifier.weight(0.54f).fillMaxHeight()) {
                            if (selected != null) {
                                ConnectionDetailScreen(
                                    connection = selected, tunnel = tunnelFor(selected),
                                    live = tunnelState.liveFor(selected), onBack = {},
                                    onConnect = connect, onDisconnect = disconnect,
                                    onDelete = { delete(it); selectedKey = null }, embedded = true,
                                )
                            } else {
                                Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
                                    Box(contentAlignment = Alignment.Center) {
                                        EmptyState(
                                            icon = Icons.Outlined.TouchApp,
                                            title = stringResource(R.string.home_select_connection_title),
                                            body = stringResource(R.string.home_select_connection_body),
                                        )
                                    }
                                }
                            }
                        }
                    }
                } else {
                    HomeScreen(
                        connections = connections, active = active, primary = primary,
                        live = tunnelState.liveFor(active), settings = managedState.settings,
                        refreshing = managedState.isLoading, snackbar = snackbar,
                        onRefresh = refresh,
                        onOpen = { nav.navigate("detail/${Uri.encode(it.key)}") },
                        onConnect = connect, onDisconnect = disconnect,
                        onImport = { showImport = true }, onSettings = { nav.navigate(SETTINGS) },
                        onSignIn = onSignIn,
                        serverOutage = managedState.serverOutage, onRetryServer = managedVm::checkServerNow,
                        dashboardEntry = if (dashboardState.available) {
                            { DashboardEntry(dashboardState.dashboards.map { it.name }, dashboardState.stale, onOpen = { nav.navigate(DASHBOARD) }) }
                        } else null,
                    )
                }
            }
        }
        composable(DETAIL) { entry ->
            val key = Uri.decode(entry.arguments?.getString("key").orEmpty())
            val c = connections.find { it.key == key }
            if (c == null) {
                // Deleted, or a managed server vanished after sign-out.
                LaunchedEffect(Unit) { if (nav.currentBackStackEntry?.id == entry.id) nav.popBackStack() }
            } else {
                ConnectionDetailScreen(
                    connection = c, tunnel = tunnelFor(c), live = tunnelState.liveFor(c),
                    onBack = { nav.popBackStack() },
                    onConnect = connect, onDisconnect = disconnect,
                    onDelete = { delete(it); nav.popBackStack() },
                )
            }
        }
        composable(SETTINGS) {
            SettingsScreen(
                settings = managedState.settings,
                deviceName = remember { defaultDeviceName() },
                version = version,
                onBack = { nav.popBackStack() },
                onSignIn = onSignIn,
                onSignOut = managedVm::logout,
                onReset = managedVm::resetApp,
                onLicenses = { nav.navigate(LICENSES) },
            )
        }
        composable(DASHBOARD) { entry ->
            if (!dashboardState.available) {
                // Signed out, or nothing assigned any more.
                LaunchedEffect(Unit) { if (nav.currentBackStackEntry?.id == entry.id) nav.popBackStack() }
            } else {
                DashboardScreen(
                    state = dashboardState,
                    snackbar = snackbar,
                    onBack = { nav.popBackStack() },
                    onRefresh = { dashboardVm.refresh(userInitiated = it) },
                    onSelect = dashboardVm::select,
                    onOpenItem = openItem,
                )
            }
        }
        composable(LICENSES) {
            LicensesScreen(onBack = { nav.popBackStack() })
        }
    }

    // ── Sheets ───────────────────────────────────────────────────────────
    if (managedState.showTotpModal || managedState.showPushAuth) {
        val target = managedState.totpTargetServerId
        ConnectAuthSheet(
            serverName = managedState.serverStatuses[target]?.server?.name ?: stringResource(R.string.connect_auth_your_server),
            pushMode = managedState.showPushAuth,
            pushStatus = managedState.pushStatus,
            pushError = managedState.pushError,
            pushAvailable = managedState.pushAuthEnabled,
            onSubmitCode = managedVm::connectServerWithTotp,
            onRetryPush = managedVm::retryPushConnect,
            onUseCode = managedVm::switchConnectToTotp,
            onDismiss = { managedVm.dismissTotpModal(); managedVm.dismissPushAuth() },
        )
    }
    if (checkingNetwork) LocalNetworkCheckingDialog()
    localConnectPrompt?.let { c ->
        LocalNetworkConnectDialog(
            serverName = c.name,
            onConnectAnyway = {
                localConnectPrompt = null
                c.serverId?.let { id -> withVpnPermission { managedVm.connectServer(id) } }
            },
            onCancel = { localConnectPrompt = null },
        )
    }
    vpnPrompt?.let { item ->
        // Only servers the person can connect to from here.
        val choices = item.serverIds.filter { it in managedState.serverStatuses }.map { id ->
            id to (dashboardState.reply.servers[id] ?: managedState.serverStatuses[id]?.server?.name ?: id)
        }
        DashboardVpnDialog(
            choices = choices,
            onConnect = { serverId ->
                vpnPrompt = null
                withVpnPermission {
                    pendingOpen = item to serverId
                    managedVm.connectServer(serverId)
                }
            },
            onDismiss = { vpnPrompt = null },
        )
    }
    if (showImport && managedState.settings.allowPersonalImport) {
        ImportSheet(
            prefillName = pendingImport?.name,
            prefillConfig = pendingImport?.config,
            loading = importLoading,
            error = importError,
            onPickFile = onPickFile,
            onImport = { name, cfg ->
                importLoading = true
                importError = null
                tunnelVm.importTunnel(name, cfg) { ok, err ->
                    importLoading = false
                    if (ok) {
                        showImport = false
                        onImportConsumed()
                        scope.launch { snackbar.showSnackbar(context.getString(R.string.snackbar_imported, name)) }
                    } else {
                        importError = err ?: context.getString(R.string.import_error_invalid)
                    }
                }
            },
            onDismiss = { showImport = false; importError = null; onImportConsumed() },
        )
    }
}
