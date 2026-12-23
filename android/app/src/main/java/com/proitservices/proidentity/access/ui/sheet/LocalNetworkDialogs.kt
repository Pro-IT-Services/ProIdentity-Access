package com.proitservices.proidentity.access.ui.sheet

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.proitservices.proidentity.access.R

/**
 * Connect pressed on a server whose own network the device is already on.
 * Cancel is the default (the right-hand button, and back/outside dismiss).
 */
@Composable
fun LocalNetworkConnectDialog(
    serverName: String,
    onConnectAnyway: () -> Unit,
    onCancel: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onCancel,
        icon = { Icon(Icons.Outlined.Lan, contentDescription = null) },
        title = { Text(stringResource(R.string.local_network_title, serverName)) },
        text = { Text(stringResource(R.string.local_network_body, serverName)) },
        confirmButton = { TextButton(onClick = onCancel) { Text(stringResource(R.string.common_cancel)) } },
        dismissButton = { TextButton(onClick = onConnectAnyway) { Text(stringResource(R.string.local_network_connect_anyway)) } },
    )
}

/** The short wait for a fresh local-network check before Connect or a tile goes on. */
@Composable
fun LocalNetworkCheckingDialog() {
    AlertDialog(
        onDismissRequest = {},
        properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false),
        text = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            ) {
                CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
                Spacer(Modifier.width(16.dp))
                Text(stringResource(R.string.local_network_checking))
            }
        },
        confirmButton = {},
    )
}
