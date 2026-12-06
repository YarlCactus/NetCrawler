"""Application Android NetCrawler : le scanner tourne dans le téléphone, la carte s'affiche dans une WebView."""
from __future__ import annotations

import toga


class NetCrawlerApp(toga.App):
    def startup(self) -> None:
        from netcrawler.mobile import start_embedded

        self._ask_location()
        url = start_embedded(data_dir=str(self.paths.data))
        self.main_window = toga.MainWindow(title=self.formal_name)
        self.main_window.content = toga.WebView(url=url, style=toga.style.Pack(flex=1))
        self.main_window.show()

    def _ask_location(self) -> None:
        """Android ne révèle le SSID, le BSSID et les réseaux Wi-Fi voisins qu'avec la localisation."""
        try:
            if not self.location.has_permission:
                self.location.request_permission()  # la demande s'affiche ; le scan démarre sans attendre
        except Exception:
            pass


def main() -> NetCrawlerApp:
    return NetCrawlerApp()
