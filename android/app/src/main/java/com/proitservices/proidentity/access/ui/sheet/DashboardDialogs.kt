package com.proitservices.proidentity.access.ui.sheet

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.VpnLock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.proitservices.proidentity.access.R

/**
 * A dashboard link that is only reachable over the VPN, while none of its
 * servers is connected. [choices] are (server id, name) the person can connect
 * to: one asks to connect to it, several let them pick, none explains why the
 * link can't be reached.
 */
@Composable
fun DashboardVpnDialog(
    choices: List<Pair<String, String>>,
    onConnect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    when (choices.size) {
        0 -> AlertDialog(
            onDismissRequest = onDismiss,
            icon = { Icon(Icons.Outlined.VpnLock, contentDescription = null) },
            title = { Text(stringResource(R.string.dashboard_no_server_title)) },
            text = { Text(stringResource(R.string.dashboard_no_server_body)) },
            confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.dashboard_ok)) } },
        )
        1 -> {
            val (id, name) = choices.first()
            AlertDialog(
                onDismissRequest = onDismiss,
                icon = { Icon(Icons.Outlined.VpnLock, contentDescription = null) },
                title = { Text(stringResource(R.string.dashboard_connect_title, name)) },
                text = { Text(stringResource(R.string.dashboard_connect_body, name)) },
                confirmButton = { TextButton(onClick = { onConnect(id) }) { Text(stringResource(R.string.dashboard_connect_action)) } },
                dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_cancel)) } },
            )
        }
        else -> AlertDialog(
            onDismissRequest = onDismiss,
            icon = { Icon(Icons.Outlined.VpnLock, contentDescription = null) },
            title = { Text(stringResource(R.string.dashboard_pick_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(stringResource(R.string.dashboard_pick_body))
                    choices.forEach { (id, name) ->
                        ListItem(
                            headlineContent = { Text(name) },
                            leadingContent = { Icon(Icons.Outlined.Dns, contentDescription = null) },
                            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                            modifier = Modifier.heightIn(min = 48.dp).clickable(role = Role.Button) { onConnect(id) },
                        )
                    }
                }
            },
            confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}
