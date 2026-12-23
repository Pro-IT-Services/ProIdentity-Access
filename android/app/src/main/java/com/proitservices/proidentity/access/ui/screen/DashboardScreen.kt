package com.proitservices.proidentity.access.ui.screen

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyGridScope
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.DesktopWindows
import androidx.compose.material.icons.outlined.SpaceDashboard
import androidx.compose.material.icons.outlined.VpnLock
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.bridge.Dashboard
import com.proitservices.proidentity.access.bridge.DashboardItem
import com.proitservices.proidentity.access.ui.design.DashboardIcon
import com.proitservices.proidentity.access.ui.design.DashboardImages
import com.proitservices.proidentity.access.ui.design.EmptyState
import com.proitservices.proidentity.access.ui.design.NoticeCard
import com.proitservices.proidentity.access.ui.design.SectionLabel
import com.proitservices.proidentity.access.ui.design.dashboardTileColors
import com.proitservices.proidentity.access.ui.design.vector
import com.proitservices.proidentity.access.ui.theme.Brand
import com.proitservices.proidentity.access.ui.viewmodel.DASHBOARD_REFRESH_MS
import com.proitservices.proidentity.access.ui.viewmodel.DashboardUiState
import kotlinx.coroutines.delay

/**
 * The admin-built dashboard: its own items (tiles, headings, notes), then the
 * sections of the resources and bundles the person reaches.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    state: DashboardUiState,
    snackbar: SnackbarHostState,
    onBack: () -> Unit,
    /** [userInitiated]: pull-to-refresh. */
    onRefresh: (userInitiated: Boolean) -> Unit,
    onSelect: (String) -> Unit,
    onOpenItem: (DashboardItem) -> Unit,
) {
    // Refresh when shown and when back in front, then every few minutes while visible.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val refresh by rememberUpdatedState(onRefresh)
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                refresh(false)
                delay(DASHBOARD_REFRESH_MS)
            }
        }
    }

    val selected = state.selected
    val several = state.dashboards.size > 1
    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(
                            if (!several && selected != null && selected.name.isNotBlank()) selected.name
                            else stringResource(R.string.dashboard_title),
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onBack) {
                            Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.common_back))
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                )
                if (several && selected != null) {
                    val index = state.dashboards.indexOfFirst { it.id == selected.id }.coerceAtLeast(0)
                    PrimaryScrollableTabRow(
                        selectedTabIndex = index,
                        containerColor = MaterialTheme.colorScheme.background,
                        edgePadding = 16.dp,
                    ) {
                        state.dashboards.forEachIndexed { i, d ->
                            Tab(
                                selected = i == index,
                                onClick = { onSelect(d.id) },
                                text = { Text(d.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                modifier = Modifier.heightIn(min = 48.dp),
                            )
                        }
                    }
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        PullToRefreshBox(
            isRefreshing = state.refreshing,
            onRefresh = { onRefresh(true) },
            modifier = Modifier.fillMaxSize().padding(padding),
        ) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val columns = when {
                    maxWidth < 360.dp -> 1 // narrow: a list
                    maxWidth < 600.dp -> 2
                    maxWidth < 840.dp -> 3
                    else -> 4
                }
                LazyVerticalGrid(
                    columns = GridCells.Fixed(columns),
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (state.stale) {
                        fullWidth("stale") {
                            NoticeCard(
                                title = stringResource(R.string.dashboard_stale_title),
                                body = stringResource(R.string.dashboard_stale_body),
                                container = Brand.status.warningContainer,
                                actionLabel = stringResource(R.string.server_retry_now),
                                onAction = { onRefresh(true) },
                            )
                        }
                    }
                    if (selected != null) dashboardContent(selected, state, columns == 1, onOpenItem)
                    fullWidth("bottomSpace") { Spacer(Modifier.height(16.dp)) }
                }
            }
        }
    }
}

private fun LazyGridScope.fullWidth(key: String, content: @Composable () -> Unit) {
    item(key = key, span = { GridItemSpan(maxLineSpan) }) { content() }
}

private fun LazyGridScope.dashboardContent(
    dashboard: Dashboard,
    state: DashboardUiState,
    list: Boolean,
    onOpenItem: (DashboardItem) -> Unit,
) {
    if (dashboard.description.isNotBlank()) {
        fullWidth("desc-${dashboard.id}") {
            Text(
                dashboard.description,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
            )
        }
    }
    if (dashboard.isEmpty) {
        fullWidth("empty-${dashboard.id}") {
            EmptyState(
                icon = Icons.Outlined.SpaceDashboard,
                title = stringResource(R.string.dashboard_empty_title),
                body = stringResource(R.string.dashboard_empty_body),
            )
        }
        return
    }
    itemList("d-${dashboard.id}", dashboard.items, state, list, onOpenItem)
    dashboard.sections.forEach { section ->
        if (section.items.isEmpty()) return@forEach
        val prefix = "s-${section.type}-${section.id}"
        fullWidth("$prefix-label") { SectionLabel(section.name, Modifier.padding(top = 8.dp)) }
        itemList(prefix, section.items, state, list, onOpenItem)
    }
}

private fun LazyGridScope.itemList(
    prefix: String,
    items: List<DashboardItem>,
    state: DashboardUiState,
    list: Boolean,
    onOpenItem: (DashboardItem) -> Unit,
) {
    // Item ids are unique per dashboard; the index keeps keys unique even if not.
    items.forEachIndexed { index, item ->
        val key = "$prefix-$index-${item.id}"
        when (item.kind) {
            DashboardItem.KIND_HEADING -> fullWidth(key) {
                Text(
                    item.title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(start = 4.dp, end = 4.dp, top = 10.dp).semantics { heading() },
                )
            }
            DashboardItem.KIND_TEXT -> fullWidth(key) { NoteBlock(item) }
            else -> item(key = key) {
                DashboardTile(
                    item = item,
                    image = state.reply.images[item.imageId]?.takeIf { item.imageId.isNotEmpty() },
                    vertical = !list,
                    onClick = { onOpenItem(item) },
                )
            }
        }
    }
}

@Composable
private fun NoteBlock(item: DashboardItem) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp).semantics(mergeDescendants = true) {}) {
            if (item.title.isNotBlank()) {
                Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            }
            if (item.description.isNotBlank()) {
                Text(item.description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/**
 * A link or launcher. [vertical]: picture above the text (grid); otherwise
 * picture beside it (list). Launchers only open on a computer, so they are
 * shown greyed with a note and don't react to taps.
 */
@Composable
private fun DashboardTile(item: DashboardItem, image: String?, vertical: Boolean, onClick: () -> Unit) {
    val launch = item.kind == DashboardItem.KIND_LAUNCH
    val launchNote = stringResource(R.string.dashboard_launch_note)
    val vpnNote = stringResource(R.string.dashboard_needs_vpn)
    val description = buildList {
        add(item.title)
        if (item.description.isNotBlank()) add(item.description)
        if (item.needsVpn) add(vpnNote)
        if (launch) add(launchNote)
    }.joinToString(", ")

    val content: @Composable () -> Unit = {
        Box(Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = description }) {
            val inner = Modifier
                .fillMaxWidth()
                .heightIn(min = 72.dp)
                .alpha(if (launch) 0.55f else 1f)
                .padding(14.dp)
            if (vertical) {
                Column(inner) {
                    TilePicture(item, image)
                    Spacer(Modifier.height(10.dp))
                    TileText(item, if (launch) launchNote else null)
                }
            } else {
                Row(inner, verticalAlignment = Alignment.CenterVertically) {
                    TilePicture(item, image)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) { TileText(item, if (launch) launchNote else null) }
                }
            }
            if (item.needsVpn) {
                Icon(
                    Icons.Outlined.VpnLock, contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.align(Alignment.TopEnd).padding(10.dp).size(16.dp),
                )
            }
        }
    }
    val shape = MaterialTheme.shapes.medium
    val color = MaterialTheme.colorScheme.surfaceContainer
    if (launch) {
        Surface(shape = shape, color = color, modifier = Modifier.fillMaxWidth()) { content() }
    } else {
        Surface(onClick = onClick, shape = shape, color = color, modifier = Modifier.fillMaxWidth()) { content() }
    }
}

@Composable
private fun TileText(item: DashboardItem, note: String?) {
    Text(
        item.title,
        style = MaterialTheme.typography.titleSmall,
        maxLines = 2, overflow = TextOverflow.Ellipsis,
    )
    if (item.description.isNotBlank()) {
        Spacer(Modifier.height(2.dp))
        Text(
            item.description,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2, overflow = TextOverflow.Ellipsis,
        )
    }
    if (note != null) {
        Spacer(Modifier.height(4.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Outlined.DesktopWindows, contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(14.dp),
            )
            Spacer(Modifier.width(4.dp))
            Text(note, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** The picture from the reply when there is one, else the icon in the tile's color. */
@Composable
private fun TilePicture(item: DashboardItem, dataUrl: String?) {
    val colors = dashboardTileColors(item.color)
    val bitmap by produceState(dataUrl?.let { DashboardImages.cached(item.imageId, it) }, item.imageId, dataUrl) {
        // The state outlives a changed picture: always take this one's (cached when decoded before).
        value = dataUrl?.let { DashboardImages.cached(item.imageId, it) }
        if (dataUrl != null && value == null) value = DashboardImages.load(item.imageId, dataUrl)
    }
    Box(
        // Uploaded logos sit on a light plate, so dark logos show in the dark theme too.
        Modifier.size(44.dp).clip(MaterialTheme.shapes.small)
            .background(if (bitmap != null) Color.White.copy(alpha = 0.92f) else colors.container)
            .then(if (bitmap != null) Modifier.border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.small) else Modifier),
        contentAlignment = Alignment.Center,
    ) {
        val b = bitmap
        if (b != null) {
            Image(b, contentDescription = null, contentScale = ContentScale.Fit, modifier = Modifier.fillMaxSize().padding(3.dp))
        } else {
            Icon(
                DashboardIcon.forItem(item.icon, item.kind).vector, contentDescription = null,
                tint = colors.content, modifier = Modifier.size(24.dp),
            )
        }
    }
}

/**
 * The home-screen entry that opens the dashboard. Shown only when the person
 * has at least one dashboard.
 */
@Composable
fun DashboardEntry(names: List<String>, stale: Boolean, onOpen: () -> Unit, modifier: Modifier = Modifier) {
    val subtitle = names.filter { it.isNotBlank() }.joinToString(", ").ifEmpty { stringResource(R.string.dashboard_entry_body) }
    Surface(
        onClick = onOpen,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
    ) {
        Row(
            Modifier.heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier.size(40.dp).clip(MaterialTheme.shapes.small).background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Outlined.SpaceDashboard, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.size(22.dp))
            }
            Column(Modifier.weight(1f).padding(start = 14.dp)) {
                Text(stringResource(R.string.dashboard_title), style = MaterialTheme.typography.titleMedium)
                Text(
                    if (stale) stringResource(R.string.dashboard_entry_stale, subtitle) else subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
