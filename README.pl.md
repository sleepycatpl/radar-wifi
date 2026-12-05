# Radar Wi-Fi

[English](README.md) · **Polski**

Analizator sieci Wi-Fi dla Linuxa w stylu cyberpunk. Pokazuje, które kanały wokół Ciebie są zatłoczone,
który jest najlepszy dla Twojego routera, jak zmienia się sygnał, gdy chodzisz po mieszkaniu, i jak szybkie jest
Twoje łącze. Cały program to jeden plik w Pythonie (PySide6 / Qt 6).

![Zakładka diagnozy](docs/diagnosis.png)

## Funkcje

- **DIAGNOZA** – znajduje Twoją sieć, ocenia każdy kanał (wolny → krytyczny), wyjaśnia problemy prostym językiem
  i podpowiada ustawienia routera (kanał, szerokość, DFS).
- **2.4 / 5 / 6 GHz** – wykres widma (każda sieć jako „górka” na swoich kanałach), obciążenie kanałów i tabela
  sieci z sortowaniem (SSID, BSSID, kanał, szerokość, sygnał, zabezpieczenia, prędkość).
- **WODOSPAD** – historia widma, jeden wiersz na skan: widać sieci, które się pojawiają i znikają.
- **SONAR** – wszystkie sieci na ekranie radaru; im bliżej środka, tym silniejszy sygnał.
- **ŁOWCA** – wskaźnik sygnału na żywo z dźwiękiem licznika Geigera, do szukania najlepszego miejsca
  na router lub laptopa.
- **PING** – ciągły ping do routera i do internetu z oceną (problem z Wi-Fi czy u dostawcy?).
- **PRĘDKOŚĆ** – test pobierania / wysyłania / opóźnienia z wykresem na żywo i historią wyników.
- **HISTORIA** – historia sygnału okolicznych sieci.
- **8 języków:** polski, angielski, hiszpański, francuski, albański, niemiecki, portugalski, włoski.
- **5 motywów:** Cyberpunk, Neon City, Matrix, Synthwave, Amber Noir. Do tego opcjonalny efekt monitora CRT i dźwięki.
- **Tryb demo** (`--demo`) z przykładowymi danymi – działa bez karty Wi-Fi.

## Zrzuty ekranu

| | |
|---|---|
| ![Widmo 2.4 GHz](docs/spectrum-2.4ghz.png) | ![Wodospad](docs/waterfall.png) |
| ![Sonar](docs/sonar.png) | ![Test prędkości](docs/speed.png) |

Wszystkie zrzuty zrobiono w trybie demo (wersja angielska) – widoczne sieci są zmyślone.

## Instalacja

### Arch Linux / CachyOS

Wymagane:

```
sudo pacman -S --needed python pyside6 networkmanager iputils iproute2
```

Opcjonalne (zalecane):

```
sudo pacman -S --needed qt6-multimedia qt6-multimedia-ffmpeg iw speedtest-cli ttf-jetbrains-mono
```

Wszystkie pakiety pochodzą z oficjalnych repozytoriów – nic z AUR nie jest potrzebne.

Pobranie programu:

```
git clone https://github.com/sleepycatpl/radar-wifi.git
cd radar-wifi
```

### Inne dystrybucje

Potrzebne są: Python 3, PySide6 (Qt 6), NetworkManager (`nmcli`), a opcjonalnie `ping`, `ip`, `iw`,
Qt Multimedia i `speedtest-cli`. Zainstaluj je menedżerem pakietów swojej dystrybucji. Jeśli nie ma w niej
pakietu PySide6, użyj pip (najlepiej w środowisku wirtualnym):

```
pip install pyside6
```

### Zależności

| Pakiet (Arch) | Wymagany | Do czego służy |
|---|---|---|
| `python`, `pyside6` | tak | sam program (Qt dla Pythona) |
| `networkmanager` | tak (poza trybem demo) | skanowanie sieci przez `nmcli`; usługa NetworkManager musi działać |
| `iputils` | opcjonalny | zakładka PING |
| `iproute2` | opcjonalny | automatyczne wykrycie adresu routera |
| `qt6-multimedia`, `qt6-multimedia-ffmpeg` | opcjonalne | dźwięki i licznik Geigera |
| `iw` | opcjonalny | nazwa sieci i prędkość łącza w zakładce ŁOWCA |
| `speedtest-cli` | opcjonalny | zapasowy serwer testu prędkości (speedtest.net) |
| `ttf-jetbrains-mono` | opcjonalny | czcionka, w której program wygląda najlepiej |

## Uruchomienie

```
python radar_wifi.py          # prawdziwe skanowanie
python radar_wifi.py --demo   # przykładowe dane, bez karty Wi-Fi
```

Przy starcie program sam sprawdza, czego brakuje, i wypisuje brakujące pakiety razem z gotowym poleceniem
instalacji do skopiowania (pokazuje je też w okienku).

## Prywatność

- Program zapisuje tylko **ustawienia** i **historię testów prędkości** w pliku
  `~/.config/radar-wifi/radar-wifi.conf` (ustawienia to m.in. język, motyw i sieć wybrana ręcznie w DIAGNOZIE).
  Dźwięki są generowane jako pliki tymczasowe i usuwane przy zamknięciu programu.
- Żadne dane o Tobie ani o okolicznych sieciach nie są nigdzie wysyłane. Nie ma telemetrii ani sprawdzania aktualizacji.
- Ruch sieciowy, który tworzy program:
  - **ping** (router i `1.1.1.1`, DNS Cloudflare; adres można zmienić) działa dopiero po otwarciu zakładki PING –
    od tej chwili działa w tle, raz na sekundę, aż do zamknięcia programu;
  - **test prędkości** – tylko wtedy, gdy sam go uruchomisz. Korzysta z serwerów Cloudflare (nieoficjalne użycie
    adresów `speed.cloudflare.com`), a w zapasie ze speedtest.net (`speedtest-cli`).

## Uczciwie

- Program powstał z pomocą AI (Claude).
- Wersja 1.0 była testowana głównie na Arch Linux / CachyOS.
- Tłumaczenia poza polskim i angielskim zostały wygenerowane przez AI. Poprawki od osób znających te języki
  są bardzo mile widziane – zgłoś je w Issues albo w pull requeście.

## Licencja

Radar Wi-Fi © 2026 SleepyCatPL, licencja [GNU General Public License v3.0 lub nowsza](LICENSE)
(GPL-3.0-or-later). Wolno go używać, zmieniać i rozpowszechniać, ale przeróbki muszą pozostać na tej samej licencji.
