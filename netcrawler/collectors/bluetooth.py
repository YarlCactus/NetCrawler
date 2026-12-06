"""Collecteurs Bluetooth : LE (bleak) et classique."""
from __future__ import annotations

import json
import re
import shutil
from typing import Any, Dict, List

from ..deps import BleakScanner, HAS_BLEAK, IS_WIN, OS
from ..utils import run_cmd

# --------------------------------------------------------------------------------------
# Collecteurs Bluetooth : LE (bleak) et classique (outils système)
# --------------------------------------------------------------------------------------
BLE_COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0157: "Huami/Xiaomi",
                 0x0059: "Nordic", 0x02E5: "Espressif", 0x0087: "Garmin", 0x038F: "Xiaomi", 0x0171: "Amazon",
                 0x012D: "Sony", 0x00D2: "Bose", 0x0310: "SGL Italia", 0x05A7: "Sonos", 0x0499: "Ruuvi"}


async def collect_ble(timeout: float) -> List[Dict[str, Any]]:
    if not HAS_BLEAK:
        return []
    out: List[Dict[str, Any]] = []
    try:
        found = await BleakScanner.discover(timeout=timeout, return_adv=True)
        for addr, (dev, adv) in found.items():
            comp = [BLE_COMPANIES.get(k, f"0x{k:04X}") for k in (adv.manufacturer_data or {}).keys()]
            out.append({"address": addr, "name": adv.local_name or dev.name or "", "rssi": adv.rssi,
                        "services": list(adv.service_uuids or [])[:8], "manufacturer": comp,
                        "tx_power": adv.tx_power})
    except TypeError:
        devs = await BleakScanner.discover(timeout=timeout)
        out = [{"address": d.address, "name": d.name or "", "rssi": getattr(d, "rssi", None), "services": [],
                "manufacturer": []} for d in devs]
    return out


def collect_bt_classic() -> List[Dict[str, Any]]:
    """Appareils Bluetooth classiques appairés/connectés : bluetoothctl (Linux), system_profiler (macOS),
    PnP PowerShell (Windows). Aucune inquisition radio active : lecture de l'état du système."""
    res: Dict[str, Dict[str, Any]] = {}
    if OS == "linux" and shutil.which("bluetoothctl"):
        for line in run_cmd(["bluetoothctl", "devices"], 6).splitlines():
            m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)", line.strip())
            if not m:
                continue
            addr = m.group(1).upper()
            out = run_cmd(["bluetoothctl", "info", addr], 4)

            def g(k: str) -> str:
                mm = re.search(rf"{k}:\s*(.+)", out)
                return mm.group(1).strip() if mm else ""
            res[addr] = {"address": addr, "name": m.group(2).strip(), "connected": g("Connected") == "yes",
                         "paired": g("Paired") == "yes", "type": g("Icon"), "source": "bluetoothctl"}
    elif OS == "darwin":
        out = run_cmd(["system_profiler", "SPBluetoothDataType", "-json"], 25)
        try:
            for blk in json.loads(out).get("SPBluetoothDataType", []):
                for key, connected in (("device_connected", True), ("device_not_connected", False)):
                    for entry in blk.get(key, []) or []:
                        for name, d in entry.items():
                            addr = str(d.get("device_address", "")).upper().replace("-", ":")
                            if addr:
                                res[addr] = {"address": addr, "name": name, "connected": connected, "paired": True,
                                             "type": d.get("device_minorType", ""), "source": "system_profiler"}
        except Exception:
            pass
    elif IS_WIN:
        ps = ("Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
              "Select-Object FriendlyName,Status,InstanceId | ConvertTo-Json -Compress")
        out = run_cmd(["powershell", "-NoProfile", "-Command", ps], 25)
        try:
            items = json.loads(out) if out.strip() else []
            for it in ([items] if isinstance(items, dict) else items):
                m = re.search(r"DEV_([0-9A-F]{12})", str(it.get("InstanceId", "")), re.I)
                if m:
                    h = m.group(1).upper()
                    addr = ":".join(h[i:i + 2] for i in range(0, 12, 2))
                    res[addr] = {"address": addr, "name": it.get("FriendlyName", ""), "connected": it.get("Status") == "OK",
                                 "paired": True, "type": "", "source": "PnP Windows"}
        except Exception:
            pass
    return list(res.values())
