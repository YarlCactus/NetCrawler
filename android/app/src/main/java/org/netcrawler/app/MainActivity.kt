package org.netcrawler.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import org.netcrawler.app.ui.NetCrawlerApp
import org.netcrawler.app.ui.NetCrawlerTheme

class MainActivity : ComponentActivity() {
    private val vm: ScanViewModel by viewModels()

    // Android ne révèle le SSID, le BSSID et les réseaux voisins qu'avec la localisation : on la demande avant le 1er scan
    private val askLocation = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        vm.scan()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { NetCrawlerTheme { NetCrawlerApp(vm) } }
        if (savedInstanceState == null && vm.snapshot.value == null) {
            val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
            if (granted) vm.scan()
            else askLocation.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
        }
    }
}
