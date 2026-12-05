#!/usr/bin/env python3
# Radar Wi-Fi – Copyright (C) 2026 SleepyCatPL
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify it under the terms of
# the GNU General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
# See the GNU General Public License for more details (file LICENSE).
"""
Radar Wi-Fi - analizator okolicznych sieci bezprzewodowych.

Zakładki 2.4 GHz / 5 GHz / 6 GHz: wykres widma (sieci jako "górki" na kanałach),
zajętość kanałów, rekomendowany kanał, tabela sieci. Zakładka Historia: siła
sygnału w czasie.

Wymagania (Arch, oficjalne repo):  sudo pacman -S --needed pyside6 networkmanager
Uruchomienie:                      python radar_wifi.py
Tryb demo (bez karty Wi-Fi):       python radar_wifi.py --demo
"""

import argparse
import atexit
import hashlib
import http.client
import json
import math
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave
from array import array
from collections import deque
from dataclasses import dataclass

# ----------------------------------------------------------------------------
#  Logika (bez Qt)
# ----------------------------------------------------------------------------

# --- języki -------------------------------------------------------------------
LANG = "pl"

EN = {
    "czekam…": "waiting…",
    # logika / raport
    "[ukryta sieć]": "[hidden network]",
    "otwarta": "open",
    "brak": "none",
    "brak zakłóceń": "no interference",
    "zakłócenia ≈ {db} dBm": "interference ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Best channel: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; among non-overlapping 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – DFS channel (radar, possible dropouts); without DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; among PSC channels",
    "WOLNY": "FREE", "LUŹNO": "LIGHT", "UMIARKOWANIE": "MODERATE", "TŁOK": "CROWDED", "KRYTYCZNIE": "CRITICAL",
    "BARDZO DOBRY": "EXCELLENT", "DOBRY": "GOOD", "SŁABY": "WEAK", "BARDZO SŁABY": "VERY WEAK",
    "UWAGA": "WARNING",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.": "No scan results – check that Wi-Fi is turned on.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "You are not connected via Wi-Fi (or your network wasn't recognized). Pick your network in <b>MY NETWORK</b> to get router recommendations.",
    "kanał {ch} · {bw} MHz": "channel {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): channel {cur} is busy ({r}, interference {db}). Switch to <b>{new}</b> – {r2} there ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB interference",
    "czysty kanał": "clean channel",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): channel {cur} is a good choice ({r}, interference {db}).",
    "bez zmian": "no change",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: you use {bw} MHz on 2.4 GHz with {n} neighboring networks. Set <b>20 MHz</b> – less interference, a more stable connection.",
    "mniej kolizji": "fewer collisions",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: the 160 MHz channel overlaps your neighbors. Consider <b>80 MHz</b> on channels {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: you only use {bw} MHz while block {ch} is {r} – 80 MHz would give noticeably higher speeds.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Non-DFS alternative: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", so staying here is better.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: channels {ch} are DFS (shared with radars). When the router detects radar, the 5 GHz network disappears for ~1 min and changes channel.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "The signal of your network <b>{ssid}</b> is {v} ({pct}%, ≈{dbm} dBm). This limits speed more than the channel does – place the router higher / closer to the center of your home, or add an access point (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "On {band}, {n} neighboring networks are stronger here than <b>{ssid}</b> – measured where this computer is.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> is <b>open</b> – anyone can connect. Enable WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> uses outdated encryption ({sec}). Set WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. If your router supports it, enable WPA2/WPA3 mode.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "You're connected on 2.4 GHz, but your network <b>{ssid}</b> ({band}) has a good signal here – switch to it for higher speed.",
    "STATUS": "STATUS",
    "Nie rozpoznano Twojej sieci.": "Your network was not recognized.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEMS FOUND: {n}",
    "DO POPRAWY: {n}": "TO IMPROVE: {n}",
    "WSZYSTKO W PORZĄDKU": "ALL GOOD",
    "DIAGNOZA": "DIAGNOSIS",
    "ZALECANE USTAWIENIA ROUTERA": "RECOMMENDED ROUTER SETTINGS",
    "PASMO": "BAND", "SIEĆ": "NETWORK", "TERAZ": "NOW", "ZALECANE": "RECOMMENDED", "EFEKT": "EFFECT",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "BEST SPOT IN EACH BAND",
    "{band}: brak sieci w zasięgu": "{band}: no networks in range",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: channel {ch} at {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "NEIGHBORHOOD",
    "Obce sieci: {n} ({counts})": "Other networks: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Open: {o} · hidden: {h}",
    "Najsilniejsi sąsiedzi:": "Strongest neighbors:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Measured where this computer is; the router may “hear” the surroundings a bit differently. Values are averaged over consecutive scans.",
    # interfejs
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "nmcli not found. Install it: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli exited with code {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // RADAR ZONE",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ NO SIGNALS IN THIS BAND ]",
    "// SPEKTRUM {band}": "// SPECTRUM {band}",
    "SYGNAŁ": "SIGNAL",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia": "// CHANNEL LOAD  ·  network count · color = interference",
    "SIEĆ // SSID": "NETWORK // SSID", "SZER.": "WIDTH", "ZABEZP.": "SECURITY", "PRĘDKOŚĆ": "RATE",
    "POŁĄCZONO": "CONNECTED",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NODES IN RANGE: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ YOUR NETWORK <b>{ssid}</b>: channel {ch}, signal {pct}% – other networks on this channel: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ NO NETWORKS IN THIS BAND",
    " (albo karta Wi-Fi go nie obsługuje)": " (or your Wi-Fi card doesn't support it)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// SIGNAL HISTORY  ·  dBm",
    "WSZYSTKIE": "ALL", "OKNO": "WINDOW",
    "UMIARK.": "MODER.", "KRYT.": "CRIT.", "TWOJA SIEĆ": "YOUR NETWORK",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// CHANNEL MAP · overlapping network count",
    " · ◆ TWOJA": " · ◆ YOURS", " · ★ ZALECANY": " · ★ RECOMMENDED",
    "{r} · zakłócenia {db}": "{r} · interference {db}",
    "nachodzi: {n} · na tym kanale: {names}": "overlapping: {n} · on this channel: {names}",
    "OCENA": "RATING", "ZAKŁÓCENIA": "INTERFERENCE", "NACHODZI": "OVERLAP",
    "SIECI NA KANALE": "NETWORKS ON CHANNEL", "UWAGI": "NOTES",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · the network you're connected to",
    "POKAŻ PUSTE KANAŁY": "SHOW EMPTY CHANNELS", "MOJA SIEĆ": "MY NETWORK",
    " (poza zasięgiem)": " (out of range)", "◆ TWOJA": "◆ YOURS", "★ ZALECANY": "★ RECOMMENDED",
    "▣ DIAGNOZA": "▣ DIAGNOSIS", "HISTORIA": "HISTORY", "▶ SKANUJ": "▶ SCAN", "PAUZA": "PAUSE",
    "AKTYWNY SKAN": "ACTIVE SCAN",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Forces a fresh scan on every refresh.\nTurn off to only read the results NetworkManager collects on its own.",
    "INICJALIZACJA SKANERA…": "INITIALIZING SCANNER…", "CYKL": "CYCLE",
    "SKANOWANIE ETERU…": "SCANNING THE AIRWAVES…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LINK OK · {t} · {n} NODES",
    "🌐 JĘZYKI": "🌐 LANGUAGES",
    # nowe funkcje
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATENCY · last 5 min · ✕ = loss",
    "// OSTATNIE 2 MINUTY": "// LAST 2 MINUTES",
    "// WODOSPAD {band} · najnowsze u góry": "// WATERFALL {band} · newest on top",
    "// ŁOWCA SYGNAŁU": "// SIGNAL HUNTER",
    "> WITAJ, NETRUNNERZE.": "> WAKE UP, NETRUNNER.",
    "BRAK": "MISSING",
    "BRAK POŁĄCZENIA": "NO CONNECTION",
    "Brak programu ping (pakiet iputils)": "ping not found (iputils package)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Walk around with the laptop or move the router and watch the gauge. The faster the counter crackles, the better the signal. The yellow mark is your record.",
    "DESZYFROWANIE ETERU": "DECRYPTING THE AIRWAVES",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia": "Sound unavailable – install: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "INTERFACE",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "CALIBRATING RADAR ARRAY",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Each row is one scan. Bright stripes = busy channels; broken lines = networks that come and go. Dark columns are free space.",
    "MIN / MAX 60 s": "MIN / MAX 60 s",
    "REKORD": "RECORD",
    "ROUTER": "ROUTER",
    "ROUTER (Wi-Fi)": "ROUTER (Wi-Fi)",
    "SKACZE": "JUMPY",
    "STABILNOŚĆ": "STABILITY",
    "STABILNY": "STABLE",
    "STRATY": "LOSS",
    "TELEMETRIA": "TELEMETRY",
    "TEST POST": "POST CHECK",
    "TRYB DEMO": "DEMO MODE",
    "WAHA SIĘ": "WAVERING",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ WAITING FOR FIRST SCANS… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ click or press any key to skip ]",
    "adres routera": "router address",
    "czekam na odpowiedzi…": "waiting for replies…",
    "nie wykryto bramy – wpisz adres routera": "no gateway detected – enter the router address",
    "nmcli (wolniej)": "nmcli (slower)",
    "ostatnie 60 s": "last 60 s",
    "ping zakończył działanie – ponawiam": "ping stopped – retrying",
    "{s} s temu": "{s} s ago",
    "{v} dBm ({t} s temu)": "{v} dBm ({t} s ago)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "LOADING SPECTRUM DRIVERS",
    "ŁĄCZE RX / TX": "LINK RX / TX",
    "ŚREDNIA 10 s": "AVERAGE 10 s",
    "ŚREDNIO": "AVG",
    "ŹRÓDŁO": "SOURCE",
    "≋ WODOSPAD": "≋ WATERFALL",
    "▶ ANIMACJA STARTOWA": "▶ BOOT ANIMATION",
    "◎ ŁOWCA": "◎ HUNTER",
    "☢ LICZNIK GEIGERA": "☢ GEIGER COUNTER",
    "⚙ OPCJE": "⚙ OPTIONS",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ WI-FI PROBLEM – the link to the router is unstable (loss {loss}%, ping {avg} ms). Range or interference is to blame, not your provider.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEM BEYOND THE ROUTER – Wi-Fi is fine, but the internet has loss or delays. That's on your provider or line.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET IS STABLE (no data from the router).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.": "✔ CONNECTION STABLE – Wi-Fi and internet are working properly.",
    "⟲ RESET REKORDU": "⟲ RESET RECORD",
    "⧗ ZBIERAM DANE…": "⧗ COLLECTING DATA…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 SOUNDS (qt6-multimedia missing)",
    "🔊 DŹWIĘKI": "🔊 SOUNDS",
    # motywy, prędkość, sonar, CRT, zależności
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach": "// TEST HISTORY – compare results before and after changes",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// LIVE THROUGHPUT",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · center = you · closer = stronger signal",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, fallback: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie": "VERY FAST – several 4K streams and gaming at once",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami": "LIGHTNING FAST – everything at once, big downloads included",
    "DIAGNOSTYKA SYSTEMU": "SYSTEM DIAGNOSTICS",
    "DOBRZE – 4K, wideorozmowy, granie online": "GOOD – 4K, video calls, online gaming",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.": "Data goes to memory only – nothing is saved to disk.",
    "Diagnostyka systemu": "System diagnostics",
    "KONTAKTY": "CONTACTS",
    "LEKKI (maks. ~50 MB)": "LIGHT (max ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Package names may differ on this distribution. Install PySide6 (sound included) with pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi": "the GUI library – without it the program won't start at all",
    "wszystkie zależności na miejscu.": "all dependencies in place.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.": "Without the REQUIRED items the program won't work properly.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "No graphical session (DISPLAY / WAYLAND_DISPLAY). Start the program from your desktop.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Press START to measure your internet speed.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana": "NetworkManager can't see a Wi-Fi card – check that it isn't blocked",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków": "Don't show at startup when only optional extras are missing",
    "OPCJONALNE": "OPTIONAL",
    "PEŁNY (8 s w każdą stronę)": "FULL (8 s each way)",
    "POBIERANIE": "DOWNLOAD",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.": "After installing sound or the font, restart the program.",
    "SERWER": "SERVER",
    "Skopiuj i wklej w terminalu:": "Copy and paste into a terminal:",
    "TRYB": "MODE",
    "Test przerwany.": "Test cancelled.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "SLOW – browsing and music; low-quality video",
    "WYMAGANE": "REQUIRED",
    "WYSYŁANIE": "UPLOAD",
    "Wi-Fi jest wyłączone w systemie": "Wi-Fi is turned off in the system",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Dot size = channel width. The angle is not a direction – each network just has a fixed spot.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Everything is in place – nothing to install.",
    "ZAMKNIJ": "CLOSE",
    "automatyczne wykrycie adresu routera": "automatic router address detection",
    "czcionka, w której program wygląda najlepiej": "the font the program looks best in",
    "dźwięki i licznik Geigera": "sounds and the Geiger counter",
    "karta Wi-Fi": "Wi-Fi card",
    "musi działać w tle": "must be running in the background",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "network name and link speed in the signal hunter",
    "radio Wi-Fi": "Wi-Fi radio",
    "skanowanie sieci – bez tego program nic nie zobaczy": "network scanning – without it the program sees nothing",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)": "speedtest-cli is not installed (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "NetworkManager service",
    "zakładka PING": "the PING tab",
    "zapasowy serwer testu prędkości (speedtest.net)": "fallback speed test server (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} MB of data used",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "AVERAGE – HD and video calls, 4K may stutter",
    "■ STOP": "■ STOP",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MEASURING UPLOAD…",
    "▲ WYSYŁANIE": "▲ UPLOAD",
    "▶ START TESTU": "▶ START TEST",
    "▼ MIERZĘ POBIERANIE…": "▼ MEASURING DOWNLOAD…",
    "▼ POBIERANIE": "▼ DOWNLOAD",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH ON ALERTS",
    "⚡ PRĘDKOŚĆ": "⚡ SPEED",
    "✔ SKOPIOWANO": "✔ COPIED",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ CHECK AGAIN",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MEASURING LATENCY…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ speedtest.net TEST (up to ~40 s)…",
    "🎨 MOTYW": "🎨 THEME",
    "📋 KOPIUJ POLECENIA": "📋 COPY COMMANDS",
    "📺 EFEKT CRT": "📺 CRT EFFECT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 CLEAR HISTORY",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 CHECK DEPENDENCIES",
    "CZAS": "TIME", "SYGNAŁ Wi-Fi": "Wi-Fi SIGNAL", "DANE": "DATA",
    # klucze tłumaczone dynamicznie (tagi diagnozy, nagłówki tabel), w EN bez zmian
    "PROBLEM": "PROBLEM", "INFO": "INFO", "OK": "OK",
    "BSSID": "BSSID", "CH": "CH", "FREQ": "FREQ", "dBm": "dBm", "PING": "PING",
}

ES = {
    "czekam…": "esperando…",
    # logika / raport
    "[ukryta sieć]": "[red oculta]",
    "otwarta": "abierta",
    "brak": "ninguna",
    "brak zakłóceń": "sin interferencias",
    "zakłócenia ≈ {db} dBm": "interferencias ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Mejor canal: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; entre los no solapados 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – canal DFS (radar, posibles cortes); sin DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; entre los canales PSC",
    "WOLNY": "LIBRE", "LUŹNO": "HOLGADO", "UMIARKOWANIE": "MODERADO", "TŁOK": "SATURADO", "KRYTYCZNIE": "CRÍTICO",
    "BARDZO DOBRY": "EXCELENTE", "DOBRY": "BUENO", "SŁABY": "DÉBIL", "BARDZO SŁABY": "MUY DÉBIL",
    "UWAGA": "AVISO",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Sin resultados de escaneo – comprueba que el Wi-Fi esté activado.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "No estás conectado por Wi-Fi (o no se reconoció tu red). Elige tu red en la lista <b>MI RED</b> para recibir recomendaciones para el router.",
    "kanał {ch} · {bw} MHz": "canal {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): el canal {cur} está ocupado ({r}, interferencias {db}). Cambia a <b>{new}</b> – allí {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB de interferencias",
    "czysty kanał": "canal limpio",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): el canal {cur} es una buena elección ({r}, interferencias {db}).",
    "bez zmian": "sin cambios",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: en 2,4 GHz usas {bw} MHz con {n} redes vecinas. Pon <b>20 MHz</b> – menos interferencias, conexión más estable.",
    "mniej kolizji": "menos colisiones",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: el canal de 160 MHz se solapa con los vecinos. Considera <b>80 MHz</b> en los canales {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: solo usas {bw} MHz y el bloque {ch} está {r} – 80 MHz dará velocidades claramente mayores.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternativa sin DFS: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", así que es mejor quedarse aquí.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: los canales {ch} son DFS (compartidos con radares). Cuando el router detecta un radar, la red de 5 GHz desaparece ~1 min y cambia de canal.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "La señal de tu red <b>{ssid}</b> es {v} ({pct}%, ≈{dbm} dBm). Esto limita la velocidad más que el canal – coloca el router más alto / más cerca del centro de la casa o añade un punto de acceso (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "En {band}, {n} redes vecinas llegan aquí más fuertes que <b>{ssid}</b> – la medición vale para el lugar donde está este equipo.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> está <b>abierta</b> – cualquiera puede conectarse. Activa WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> usa un cifrado obsoleto ({sec}). Configura WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. Si el router lo permite, activa el modo WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Estás conectado por 2,4 GHz, pero tu red <b>{ssid}</b> ({band}) tiene aquí buena señal – cámbiate a ella, irá más rápido.",
    "STATUS": "ESTADO",
    "Nie rozpoznano Twojej sieci.": "No se reconoció tu red.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEMAS DETECTADOS: {n}",
    "DO POPRAWY: {n}": "A MEJORAR: {n}",
    "WSZYSTKO W PORZĄDKU": "TODO EN ORDEN",
    "DIAGNOZA": "DIAGNÓSTICO",
    "ZALECANE USTAWIENIA ROUTERA": "AJUSTES RECOMENDADOS DEL ROUTER",
    "PASMO": "BANDA", "SIEĆ": "RED", "TERAZ": "AHORA", "ZALECANE": "RECOMENDADO", "EFEKT": "EFECTO",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "EL MEJOR HUECO EN CADA BANDA",
    "{band}: brak sieci w zasięgu": "{band}: no hay redes al alcance",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: canal {ch} a {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "VECINDARIO",
    "Obce sieci: {n} ({counts})": "Redes ajenas: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Abiertas: {o} · ocultas: {h}",
    "Najsilniejsi sąsiedzi:": "Vecinos más fuertes:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Medición desde el lugar donde está este equipo; el router puede «oír» el entorno algo distinto. Los valores se promedian entre escaneos sucesivos.",
    # interfejs
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "No se encontró nmcli. Instálalo: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli terminó con el código {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // ZONA DE RADARES",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ SIN SEÑALES EN ESTA BANDA ]",
    "// SPEKTRUM {band}": "// ESPECTRO {band}",
    "SYGNAŁ": "SEÑAL",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia": "// CARGA DE CANALES  ·  nº de redes · color = interferencias",
    "SIEĆ // SSID": "RED // SSID", "SZER.": "ANCHO", "ZABEZP.": "SEGURIDAD", "PRĘDKOŚĆ": "VELOCIDAD",
    "POŁĄCZONO": "CONECTADO",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NODOS AL ALCANCE: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ TU RED <b>{ssid}</b>: canal {ch}, señal {pct}% – otras redes en este canal: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ SIN REDES EN ESTA BANDA",
    " (albo karta Wi-Fi go nie obsługuje)": " (o tu tarjeta Wi-Fi no la admite)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// HISTORIAL DE SEÑAL  ·  dBm",
    "WSZYSTKIE": "TODAS", "OKNO": "VENTANA",
    "UMIARK.": "MODER.", "KRYT.": "CRÍT.", "TWOJA SIEĆ": "TU RED",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// MAPA DE CANALES · nº de redes solapadas",
    " · ◆ TWOJA": " · ◆ LA TUYA", " · ★ ZALECANY": " · ★ RECOMENDADO",
    "{r} · zakłócenia {db}": "{r} · interferencias {db}",
    "nachodzi: {n} · na tym kanale: {names}": "solapadas: {n} · en este canal: {names}",
    "OCENA": "VALORACIÓN", "ZAKŁÓCENIA": "INTERFERENCIAS", "NACHODZI": "SOLAPAN",
    "SIECI NA KANALE": "REDES EN EL CANAL", "UWAGI": "NOTAS",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · la red a la que estás conectado",
    "POKAŻ PUSTE KANAŁY": "MOSTRAR CANALES VACÍOS", "MOJA SIEĆ": "MI RED",
    " (poza zasięgiem)": " (fuera de alcance)", "◆ TWOJA": "◆ LA TUYA", "★ ZALECANY": "★ RECOMENDADO",
    "▣ DIAGNOZA": "▣ DIAGNÓSTICO", "HISTORIA": "HISTORIAL", "▶ SKANUJ": "▶ ESCANEAR", "PAUZA": "PAUSA",
    "AKTYWNY SKAN": "ESCANEO ACTIVO",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Fuerza un escaneo nuevo en cada actualización.\nDesactívalo para leer solo los resultados que NetworkManager recoge por su cuenta.",
    "INICJALIZACJA SKANERA…": "INICIANDO ESCÁNER…", "CYKL": "CICLO",
    "SKANOWANIE ETERU…": "ESCANEANDO EL ÉTER…",
    "LINK OK · {t} · {n} WĘZŁÓW": "ENLACE OK · {t} · {n} NODOS",
    "🌐 JĘZYKI": "🌐 IDIOMAS",
    # nowe funkcje
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATENCIA · últimos 5 min · ✕ = pérdida",
    "// OSTATNIE 2 MINUTY": "// ÚLTIMOS 2 MINUTOS",
    "// WODOSPAD {band} · najnowsze u góry": "// CASCADA {band} · lo más reciente arriba",
    "// ŁOWCA SYGNAŁU": "// CAZADOR DE SEÑAL",
    "> WITAJ, NETRUNNERZE.": "> BIENVENIDO, NETRUNNER.",
    "BRAK": "FALTA",
    "BRAK POŁĄCZENIA": "SIN CONEXIÓN",
    "Brak programu ping (pakiet iputils)": "No se encuentra ping (paquete iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Camina con el portátil o mueve el router y observa el indicador. Cuanto más rápido crepita el contador, mejor es la señal. La marca amarilla es el récord.",
    "DESZYFROWANIE ETERU": "DESCIFRANDO EL ÉTER",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia": "Sonido no disponible – instala: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "INTERFAZ",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "CALIBRANDO MATRIZ DE RADAR",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Cada fila es un escaneo. Franjas claras = canales ocupados; líneas cortadas = redes que aparecen y desaparecen. Las columnas oscuras son espacio libre.",
    "MIN / MAX 60 s": "MÍN / MÁX 60 s",
    "REKORD": "RÉCORD",
    "ROUTER": "ROUTER",
    "ROUTER (Wi-Fi)": "ROUTER (Wi-Fi)",
    "SKACZE": "SALTA",
    "STABILNOŚĆ": "ESTABILIDAD",
    "STABILNY": "ESTABLE",
    "STRATY": "PÉRDIDAS",
    "TELEMETRIA": "TELEMETRÍA",
    "TEST POST": "PRUEBA POST",
    "TRYB DEMO": "MODO DEMO",
    "WAHA SIĘ": "OSCILA",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ ESPERANDO LOS PRIMEROS ESCANEOS… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ haz clic o pulsa una tecla para omitir ]",
    "adres routera": "dirección del router",
    "czekam na odpowiedzi…": "esperando respuestas…",
    "nie wykryto bramy – wpisz adres routera": "no se detectó la puerta de enlace – escribe la dirección del router",
    "nmcli (wolniej)": "nmcli (más lento)",
    "ostatnie 60 s": "últimos 60 s",
    "ping zakończył działanie – ponawiam": "ping se detuvo – reintentando",
    "{s} s temu": "hace {s} s",
    "{v} dBm ({t} s temu)": "{v} dBm (hace {t} s)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "CARGANDO CONTROLADORES DE ESPECTRO",
    "ŁĄCZE RX / TX": "ENLACE RX / TX",
    "ŚREDNIA 10 s": "MEDIA 10 s",
    "ŚREDNIO": "MEDIA",
    "ŹRÓDŁO": "FUENTE",
    "≋ WODOSPAD": "≋ CASCADA",
    "▶ ANIMACJA STARTOWA": "▶ ANIMACIÓN DE INICIO",
    "◎ ŁOWCA": "◎ CAZADOR",
    "☢ LICZNIK GEIGERA": "☢ CONTADOR GEIGER",
    "⚙ OPCJE": "⚙ OPCIONES",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ PROBLEMA EN EL WI-FI – la conexión con el router es inestable (pérdidas {loss}%, ping {avg} ms). La culpa es del alcance o de las interferencias, no del proveedor.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEMA MÁS ALLÁ DEL ROUTER – el Wi-Fi funciona bien, pero internet tiene pérdidas o retrasos. Es cosa del proveedor o de la línea.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET ESTABLE (sin datos del router).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.": "✔ CONEXIÓN ESTABLE – el Wi-Fi e internet funcionan correctamente.",
    "⟲ RESET REKORDU": "⟲ REINICIAR RÉCORD",
    "⧗ ZBIERAM DANE…": "⧗ RECOGIENDO DATOS…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 SONIDOS (falta qt6-multimedia)",
    "🔊 DŹWIĘKI": "🔊 SONIDOS",
    # motywy, prędkość, sonar, CRT, zależności
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach": "// HISTORIAL DE MEDICIONES – compara resultados antes y después de los cambios",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// CAUDAL EN VIVO",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · centro = tú · más cerca = señal más fuerte",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, respaldo: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie": "MUY RÁPIDO – varios streams 4K y juegos a la vez",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami": "ULTRARRÁPIDO – todo a la vez, incluidas descargas grandes",
    "DIAGNOSTYKA SYSTEMU": "DIAGNÓSTICO DEL SISTEMA",
    "DOBRZE – 4K, wideorozmowy, granie online": "BIEN – 4K, videollamadas, juegos en línea",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.": "Los datos van solo a la memoria – no se guarda nada en el disco.",
    "Diagnostyka systemu": "Diagnóstico del sistema",
    "KONTAKTY": "CONTACTOS",
    "LEKKI (maks. ~50 MB)": "LIGERO (máx. ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "En esta distribución los nombres de paquetes pueden variar. PySide6 (con sonido incluido) se instala con pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi": "biblioteca gráfica – sin ella el programa no arranca",
    "wszystkie zależności na miejscu.": "todas las dependencias en su sitio.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.": "Sin los elementos OBLIGATORIOS el programa no funcionará bien.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "No hay entorno gráfico (DISPLAY / WAYLAND_DISPLAY). Inicia el programa desde el escritorio.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Pulsa INICIAR PRUEBA para medir la velocidad de internet.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana": "NetworkManager no ve ninguna tarjeta Wi-Fi – comprueba que no esté bloqueada",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków": "No mostrar al inicio si solo faltan extras opcionales",
    "OPCJONALNE": "OPCIONAL",
    "PEŁNY (8 s w każdą stronę)": "COMPLETO (8 s por sentido)",
    "POBIERANIE": "DESCARGA",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.": "Tras instalar el sonido o la fuente, reinicia el programa.",
    "SERWER": "SERVIDOR",
    "Skopiuj i wklej w terminalu:": "Copia y pega en una terminal:",
    "TRYB": "MODO",
    "Test przerwany.": "Prueba interrumpida.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "LENTO – navegación y música; video en baja calidad",
    "WYMAGANE": "OBLIGATORIO",
    "WYSYŁANIE": "SUBIDA",
    "Wi-Fi jest wyłączone w systemie": "El Wi-Fi está desactivado en el sistema",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Tamaño del punto = ancho del canal. El ángulo no indica dirección – cada red tiene un lugar fijo.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Todo en su sitio – no hay que instalar nada.",
    "ZAMKNIJ": "CERRAR",
    "automatyczne wykrycie adresu routera": "detección automática de la dirección del router",
    "czcionka, w której program wygląda najlepiej": "la fuente con la que el programa se ve mejor",
    "dźwięki i licznik Geigera": "sonidos y contador Geiger",
    "karta Wi-Fi": "tarjeta Wi-Fi",
    "musi działać w tle": "debe estar en ejecución en segundo plano",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "nombre de red y velocidad de enlace en el cazador de señal",
    "radio Wi-Fi": "radio Wi-Fi",
    "skanowanie sieci – bez tego program nic nie zobaczy": "escaneo de redes – sin esto el programa no verá nada",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)": "speedtest-cli no está instalado (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "servicio NetworkManager",
    "zakładka PING": "pestaña PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "servidor de respaldo para la prueba de velocidad (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} MB de datos usados",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "REGULAR – HD y videollamadas, 4K puede trabarse",
    "■ STOP": "■ DETENER",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MIDIENDO SUBIDA…",
    "▲ WYSYŁANIE": "▲ SUBIDA",
    "▶ START TESTU": "▶ INICIAR PRUEBA",
    "▼ MIERZĘ POBIERANIE…": "▼ MIDIENDO DESCARGA…",
    "▼ POBIERANIE": "▼ DESCARGA",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH EN ALERTAS",
    "⚡ PRĘDKOŚĆ": "⚡ VELOCIDAD",
    "✔ SKOPIOWANO": "✔ COPIADO",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ VOLVER A COMPROBAR",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MIDIENDO LATENCIA…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ PRUEBA speedtest.net (hasta ~40 s)…",
    "🎨 MOTYW": "🎨 TEMA",
    "📋 KOPIUJ POLECENIA": "📋 COPIAR COMANDOS",
    "📺 EFEKT CRT": "📺 EFECTO CRT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 BORRAR HISTORIAL",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 COMPROBAR DEPENDENCIAS",
    "CZAS": "HORA", "SYGNAŁ Wi-Fi": "SEÑAL Wi-Fi", "DANE": "DATOS",
    "PROBLEM": "PROBLEMA", "INFO": "INFO", "OK": "OK",
    "BSSID": "BSSID", "CH": "CH", "FREQ": "FREC.", "dBm": "dBm", "PING": "PING",
}

FR = {
    "czekam…": "en attente…",
    # logika / raport
    "[ukryta sieć]": "[réseau masqué]",
    "otwarta": "ouvert",
    "brak": "aucune",
    "brak zakłóceń": "aucune interférence",
    "zakłócenia ≈ {db} dBm": "interférences ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Meilleur canal : <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; parmi les canaux sans chevauchement 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – canal DFS (radar, coupures possibles) ; sans DFS : <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; parmi les canaux PSC",
    "WOLNY": "LIBRE", "LUŹNO": "DÉGAGÉ", "UMIARKOWANIE": "MODÉRÉ", "TŁOK": "ENCOMBRÉ", "KRYTYCZNIE": "CRITIQUE",
    "BARDZO DOBRY": "EXCELLENT", "DOBRY": "BON", "SŁABY": "FAIBLE", "BARDZO SŁABY": "TRÈS FAIBLE",
    "UWAGA": "ATTENTION",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Aucun résultat de scan – vérifiez que le Wi-Fi est activé.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "Vous n'êtes pas connecté en Wi-Fi (ou votre réseau n'a pas été reconnu). Choisissez votre réseau dans la liste <b>MON RÉSEAU</b> pour obtenir des conseils pour le routeur.",
    "kanał {ch} · {bw} MHz": "canal {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}) : le canal {cur} est occupé ({r}, interférences {db}). Passez sur <b>{new}</b> – là-bas {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB d'interférences",
    "czysty kanał": "canal propre",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}) : le canal {cur} est un bon choix ({r}, interférences {db}).",
    "bez zmian": "aucun changement",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b> : en 2,4 GHz vous utilisez {bw} MHz avec {n} réseaux voisins. Réglez <b>20 MHz</b> – moins d'interférences, connexion plus stable.",
    "mniej kolizji": "moins de collisions",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b> : le canal de 160 MHz chevauche les voisins. Envisagez <b>80 MHz</b> sur les canaux {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b> : vous n'utilisez que {bw} MHz alors que le bloc {ch} est {r} – 80 MHz donnera des débits nettement supérieurs.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternative sans DFS : {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", donc mieux vaut rester ici.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b> : les canaux {ch} sont DFS (partagés avec des radars). Quand le routeur détecte un radar, le réseau 5 GHz disparaît ~1 min et change de canal.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "Le signal de votre réseau <b>{ssid}</b> est {v} ({pct}%, ≈{dbm} dBm). Cela limite le débit plus que le canal – placez le routeur plus haut / plus près du centre du logement ou ajoutez un point d'accès (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "En {band}, {n} réseaux voisins sont plus forts ici que <b>{ssid}</b> – mesure prise là où se trouve cet ordinateur.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> est <b>ouvert</b> – n'importe qui peut s'y connecter. Activez WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> utilise un chiffrement obsolète ({sec}). Passez en WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b> : {sec}. Si le routeur le permet, activez le mode WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Vous êtes connecté en 2,4 GHz, mais votre réseau <b>{ssid}</b> ({band}) a un bon signal ici – basculez dessus, ce sera plus rapide.",
    "STATUS": "ÉTAT",
    "Nie rozpoznano Twojej sieci.": "Votre réseau n'a pas été reconnu.",
    "WYKRYTO PROBLEMY: {n}": "PROBLÈMES DÉTECTÉS : {n}",
    "DO POPRAWY: {n}": "À AMÉLIORER : {n}",
    "WSZYSTKO W PORZĄDKU": "TOUT EST EN ORDRE",
    "DIAGNOZA": "DIAGNOSTIC",
    "ZALECANE USTAWIENIA ROUTERA": "RÉGLAGES RECOMMANDÉS DU ROUTEUR",
    "PASMO": "BANDE", "SIEĆ": "RÉSEAU", "TERAZ": "ACTUEL", "ZALECANE": "RECOMMANDÉ", "EFEKT": "EFFET",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "LA MEILLEURE PLACE DANS CHAQUE BANDE",
    "{band}: brak sieci w zasięgu": "{band} : aucun réseau à portée",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band} : canal {ch} en {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "VOISINAGE",
    "Obce sieci: {n} ({counts})": "Autres réseaux : {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Ouverts : {o} · masqués : {h}",
    "Najsilniejsi sąsiedzi:": "Voisins les plus forts :",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Mesure prise là où se trouve cet ordinateur ; le routeur peut « entendre » les alentours un peu différemment. Les valeurs sont moyennées sur les scans successifs.",
    # interfejs
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "Programme nmcli introuvable. Installez-le : sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli s'est terminé avec le code {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // ZONE RADAR",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ AUCUN SIGNAL DANS CETTE BANDE ]",
    "// SPEKTRUM {band}": "// SPECTRE {band}",
    "SYGNAŁ": "SIGNAL",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia": "// CHARGE DES CANAUX  ·  nombre de réseaux · couleur = interférences",
    "SIEĆ // SSID": "RÉSEAU // SSID", "SZER.": "LARG.", "ZABEZP.": "SÉCURITÉ", "PRĘDKOŚĆ": "DÉBIT",
    "POŁĄCZONO": "CONNECTÉ",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NŒUDS À PORTÉE : <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ VOTRE RÉSEAU <b>{ssid}</b> : canal {ch}, signal {pct}% – autres réseaux sur ce canal : {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ AUCUN RÉSEAU DANS CETTE BANDE",
    " (albo karta Wi-Fi go nie obsługuje)": " (ou votre carte Wi-Fi ne la gère pas)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// HISTORIQUE DU SIGNAL  ·  dBm",
    "WSZYSTKIE": "TOUTES", "OKNO": "FENÊTRE",
    "UMIARK.": "MODÉR.", "KRYT.": "CRIT.", "TWOJA SIEĆ": "VOTRE RÉSEAU",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// CARTE DES CANAUX · nombre de réseaux qui se chevauchent",
    " · ◆ TWOJA": " · ◆ LE VÔTRE", " · ★ ZALECANY": " · ★ RECOMMANDÉ",
    "{r} · zakłócenia {db}": "{r} · interférences {db}",
    "nachodzi: {n} · na tym kanale: {names}": "chevauchements : {n} · sur ce canal : {names}",
    "OCENA": "ÉVALUATION", "ZAKŁÓCENIA": "INTERFÉRENCES", "NACHODZI": "CHEVAUCHE",
    "SIECI NA KANALE": "RÉSEAUX SUR LE CANAL", "UWAGI": "REMARQUES",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · le réseau auquel vous êtes connecté",
    "POKAŻ PUSTE KANAŁY": "AFFICHER LES CANAUX VIDES", "MOJA SIEĆ": "MON RÉSEAU",
    " (poza zasięgiem)": " (hors de portée)", "◆ TWOJA": "◆ LE VÔTRE", "★ ZALECANY": "★ RECOMMANDÉ",
    "▣ DIAGNOZA": "▣ DIAGNOSTIC", "HISTORIA": "HISTORIQUE", "▶ SKANUJ": "▶ SCANNER", "PAUZA": "PAUSE",
    "AKTYWNY SKAN": "SCAN ACTIF",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Force un nouveau scan à chaque actualisation.\nDésactivez pour lire seulement les résultats que NetworkManager collecte lui-même.",
    "INICJALIZACJA SKANERA…": "INITIALISATION DU SCANNER…", "CYKL": "CYCLE",
    "SKANOWANIE ETERU…": "SCAN DES ONDES…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LIEN OK · {t} · {n} NŒUDS",
    "🌐 JĘZYKI": "🌐 LANGUES",
    # nowe funkcje
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATENCE · 5 dernières min · ✕ = perte",
    "// OSTATNIE 2 MINUTY": "// 2 DERNIÈRES MINUTES",
    "// WODOSPAD {band} · najnowsze u góry": "// CASCADE {band} · le plus récent en haut",
    "// ŁOWCA SYGNAŁU": "// CHASSEUR DE SIGNAL",
    "> WITAJ, NETRUNNERZE.": "> BIENVENUE, NETRUNNER.",
    "BRAK": "ABSENT",
    "BRAK POŁĄCZENIA": "PAS DE CONNEXION",
    "Brak programu ping (pakiet iputils)": "Programme ping introuvable (paquet iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Déplacez-vous avec le portable ou bougez le routeur et observez la jauge. Plus le compteur crépite vite, meilleur est le signal. Le trait jaune est le record.",
    "DESZYFROWANIE ETERU": "DÉCHIFFREMENT DES ONDES",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia": "Son indisponible – installez : sudo pacman -S qt6-multimedia",
    "INTERFEJS": "INTERFACE",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "CALIBRAGE DE LA MATRICE RADAR",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Chaque ligne est un scan. Bandes claires = canaux occupés ; lignes discontinues = réseaux qui apparaissent et disparaissent. Les colonnes sombres sont l'espace libre.",
    "MIN / MAX 60 s": "MIN / MAX 60 s",
    "REKORD": "RECORD",
    "ROUTER": "ROUTEUR",
    "ROUTER (Wi-Fi)": "ROUTEUR (Wi-Fi)",
    "SKACZE": "SAUTE",
    "STABILNOŚĆ": "STABILITÉ",
    "STABILNY": "STABLE",
    "STRATY": "PERTES",
    "TELEMETRIA": "TÉLÉMÉTRIE",
    "TEST POST": "AUTOTEST POST",
    "TRYB DEMO": "MODE DÉMO",
    "WAHA SIĘ": "FLUCTUE",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ EN ATTENTE DES PREMIERS SCANS… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ cliquez ou appuyez sur une touche pour passer ]",
    "adres routera": "adresse du routeur",
    "czekam na odpowiedzi…": "en attente de réponses…",
    "nie wykryto bramy – wpisz adres routera": "aucune passerelle détectée – saisissez l'adresse du routeur",
    "nmcli (wolniej)": "nmcli (plus lent)",
    "ostatnie 60 s": "sur 60 s",
    "ping zakończył działanie – ponawiam": "ping s'est arrêté – nouvel essai",
    "{s} s temu": "il y a {s} s",
    "{v} dBm ({t} s temu)": "{v} dBm (il y a {t} s)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "CHARGEMENT DES PILOTES DE SPECTRE",
    "ŁĄCZE RX / TX": "LIEN RX / TX",
    "ŚREDNIA 10 s": "MOYENNE 10 s",
    "ŚREDNIO": "MOYENNE",
    "ŹRÓDŁO": "SOURCE",
    "≋ WODOSPAD": "≋ CASCADE",
    "▶ ANIMACJA STARTOWA": "▶ ANIMATION DE DÉMARRAGE",
    "◎ ŁOWCA": "◎ CHASSEUR",
    "☢ LICZNIK GEIGERA": "☢ COMPTEUR GEIGER",
    "⚙ OPCJE": "⚙ OPTIONS",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ PROBLÈME WI-FI – la liaison avec le routeur est instable (pertes {loss}%, ping {avg} ms). En cause : la portée ou les interférences, pas le fournisseur.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLÈME APRÈS LE ROUTEUR – le Wi-Fi fonctionne bien, mais internet a des pertes ou des retards. C'est l'affaire du fournisseur ou de la ligne.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET STABLE (aucune donnée du routeur).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.": "✔ CONNEXION STABLE – le Wi-Fi et internet fonctionnent correctement.",
    "⟲ RESET REKORDU": "⟲ EFFACER LE RECORD",
    "⧗ ZBIERAM DANE…": "⧗ COLLECTE DES DONNÉES…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 SONS (qt6-multimedia absent)",
    "🔊 DŹWIĘKI": "🔊 SONS",
    # motywy, prędkość, sonar, CRT, zależności
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach": "// HISTORIQUE DES MESURES – comparez les résultats avant et après les changements",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// DÉBIT EN DIRECT",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · centre = vous · plus près = signal plus fort",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, secours : speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie": "TRÈS RAPIDE – plusieurs flux 4K et jeu en même temps",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami": "ULTRA-RAPIDE – tout en même temps, gros téléchargements compris",
    "DIAGNOSTYKA SYSTEMU": "DIAGNOSTIC SYSTÈME",
    "DOBRZE – 4K, wideorozmowy, granie online": "BIEN – 4K, appels vidéo, jeu en ligne",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.": "Les données restent en mémoire – rien n'est enregistré sur le disque.",
    "Diagnostyka systemu": "Diagnostic système",
    "KONTAKTY": "CONTACTS",
    "LEKKI (maks. ~50 MB)": "LÉGER (max. ~50 Mo)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Sur cette distribution, les noms de paquets peuvent différer. PySide6 (son compris) s'installe avec pip : pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi": "bibliothèque graphique – sans elle le programme ne démarre pas du tout",
    "wszystkie zależności na miejscu.": "toutes les dépendances sont présentes.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.": "Sans les éléments REQUIS, le programme ne fonctionnera pas correctement.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "Aucune session graphique (DISPLAY / WAYLAND_DISPLAY). Lancez le programme depuis le bureau.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Appuyez sur LANCER LE TEST pour mesurer le débit internet.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana": "NetworkManager ne voit aucune carte Wi-Fi – vérifiez qu'elle n'est pas bloquée",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków": "Ne pas afficher au démarrage s'il ne manque que des extras facultatifs",
    "OPCJONALNE": "FACULTATIF",
    "PEŁNY (8 s w każdą stronę)": "COMPLET (8 s par sens)",
    "POBIERANIE": "RÉCEPTION",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.": "Après avoir installé le son ou la police, relancez le programme.",
    "SERWER": "SERVEUR",
    "Skopiuj i wklej w terminalu:": "Copiez et collez dans un terminal :",
    "TRYB": "MODE",
    "Test przerwany.": "Test interrompu.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "LENT – navigation et musique ; vidéo en basse qualité",
    "WYMAGANE": "REQUIS",
    "WYSYŁANIE": "ENVOI",
    "Wi-Fi jest wyłączone w systemie": "Le Wi-Fi est désactivé dans le système",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Taille du point = largeur du canal. L'angle n'indique pas une direction – chaque réseau a simplement une place fixe.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Tout est en place – rien à installer.",
    "ZAMKNIJ": "FERMER",
    "automatyczne wykrycie adresu routera": "détection automatique de l'adresse du routeur",
    "czcionka, w której program wygląda najlepiej": "la police avec laquelle le programme rend le mieux",
    "dźwięki i licznik Geigera": "sons et compteur Geiger",
    "karta Wi-Fi": "carte Wi-Fi",
    "musi działać w tle": "doit tourner en arrière-plan",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "nom du réseau et débit du lien dans le chasseur de signal",
    "radio Wi-Fi": "radio Wi-Fi",
    "skanowanie sieci – bez tego program nic nie zobaczy": "scan des réseaux – sans cela le programme ne voit rien",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)": "speedtest-cli n'est pas installé (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "service NetworkManager",
    "zakładka PING": "onglet PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "serveur de secours du test de débit (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} Mo de données consommés",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "MOYEN – HD et appels vidéo, la 4K peut saccader",
    "■ STOP": "■ ARRÊT",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MESURE DE L'ENVOI…",
    "▲ WYSYŁANIE": "▲ ENVOI",
    "▶ START TESTU": "▶ LANCER LE TEST",
    "▼ MIERZĘ POBIERANIE…": "▼ MESURE DE LA RÉCEPTION…",
    "▼ POBIERANIE": "▼ RÉCEPTION",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH SUR ALERTES",
    "⚡ PRĘDKOŚĆ": "⚡ DÉBIT",
    "✔ SKOPIOWANO": "✔ COPIÉ",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ REVÉRIFIER",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MESURE DE LA LATENCE…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ TEST speedtest.net (jusqu'à ~40 s)…",
    "🎨 MOTYW": "🎨 THÈME",
    "📋 KOPIUJ POLECENIA": "📋 COPIER LES COMMANDES",
    "📺 EFEKT CRT": "📺 EFFET CRT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 EFFACER L'HISTORIQUE",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 VÉRIFIER LES DÉPENDANCES",
    "CZAS": "HEURE", "SYGNAŁ Wi-Fi": "SIGNAL Wi-Fi", "DANE": "DONNÉES",
    "PROBLEM": "PROBLÈME", "INFO": "INFO", "OK": "OK",
    "BSSID": "BSSID", "CH": "CH", "FREQ": "FRÉQ.", "dBm": "dBm", "PING": "PING",
}

SQ = {
    "czekam…": "në pritje…",
    # logika / raport
    "[ukryta sieć]": "[rrjet i fshehur]",
    "otwarta": "i hapur",
    "brak": "asnjë",
    "brak zakłóceń": "pa interferenca",
    "zakłócenia ≈ {db} dBm": "interferenca ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Kanali më i mirë: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; nga kanalet pa mbivendosje 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – kanal DFS (radar, ndërprerje të mundshme); pa DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; nga kanalet PSC",
    "WOLNY": "I LIRË", "LUŹNO": "I LEHTË", "UMIARKOWANIE": "MESATAR", "TŁOK": "I MBUSHUR", "KRYTYCZNIE": "KRITIK",
    "BARDZO DOBRY": "SHUMË I MIRË", "DOBRY": "I MIRË", "SŁABY": "I DOBËT", "BARDZO SŁABY": "SHUMË I DOBËT",
    "UWAGA": "KUJDES",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Asnjë rezultat skanimi – kontrollo që Wi-Fi të jetë i ndezur.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "Nuk je i lidhur me Wi-Fi (ose rrjeti yt nuk u njoh). Zgjidh rrjetin tënd te lista <b>RRJETI IM</b> për të marrë rekomandime për ruterin.",
    "kanał {ch} · {bw} MHz": "kanali {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): kanali {cur} është i zënë ({r}, interferenca {db}). Kalo te <b>{new}</b> – atje {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB interferenca",
    "czysty kanał": "kanal i pastër",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): kanali {cur} është zgjedhje e mirë ({r}, interferenca {db}).",
    "bez zmian": "pa ndryshime",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: në 2,4 GHz përdor {bw} MHz me {n} rrjete fqinje. Vendos <b>20 MHz</b> – më pak interferenca, lidhje më e qëndrueshme.",
    "mniej kolizji": "më pak përplasje",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: kanali 160 MHz mbivendoset me fqinjët. Provo <b>80 MHz</b> në kanalet {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: ke vetëm {bw} MHz, ndërsa blloku {ch} është {r} – 80 MHz do të japë shpejtësi dukshëm më të larta.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternativë pa DFS: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", ndaj është më mirë të mbetesh këtu.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: kanalet {ch} janë DFS (të ndara me radarët). Kur ruteri zbulon radar, rrjeti 5 GHz zhduket për ~1 min dhe ndërron kanal.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "Sinjali i rrjetit tënd <b>{ssid}</b> është {v} ({pct}%, ≈{dbm} dBm). Kjo e kufizon shpejtësinë më shumë se kanali – vendose ruterin më lart / më afër qendrës së banesës ose shto një pikë aksesi (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "Në {band}, {n} rrjete fqinje janë më të forta këtu se <b>{ssid}</b> – matja vlen për vendin ku ndodhet ky kompjuter.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> është <b>i hapur</b> – kushdo mund të lidhet. Aktivizo WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> përdor enkriptim të vjetëruar ({sec}). Vendos WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. Nëse ruteri e lejon, aktivizo modalitetin WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Je i lidhur në 2,4 GHz, por rrjeti yt <b>{ssid}</b> ({band}) ka sinjal të mirë këtu – kalo te ai, do të jetë më shpejt.",
    "STATUS": "GJENDJA",
    "Nie rozpoznano Twojej sieci.": "Rrjeti yt nuk u njoh.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEME TË ZBULUARA: {n}",
    "DO POPRAWY: {n}": "PËR T'U PËRMIRËSUAR: {n}",
    "WSZYSTKO W PORZĄDKU": "GJITHÇKA NË RREGULL",
    "DIAGNOZA": "DIAGNOZA",
    "ZALECANE USTAWIENIA ROUTERA": "CILËSIMET E REKOMANDUARA TË RUTERIT",
    "PASMO": "BREZI", "SIEĆ": "RRJETI", "TERAZ": "TANI", "ZALECANE": "REKOMANDIMI", "EFEKT": "EFEKTI",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "VENDI MË I MIRË NË ÇDO BREZ",
    "{band}: brak sieci w zasięgu": "{band}: asnjë rrjet në rreze",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: kanali {ch} me {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "FQINJËSIA",
    "Obce sieci: {n} ({counts})": "Rrjete të huaja: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Të hapura: {o} · të fshehura: {h}",
    "Najsilniejsi sąsiedzi:": "Fqinjët më të fortë:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Matje nga vendi ku ndodhet ky kompjuter; ruteri mund ta „dëgjojë” rrethinën pak ndryshe. Vlerat mesatarizohen nga skanimet e njëpasnjëshme.",
    # interfejs
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "Programi nmcli nuk u gjet. Instaloje: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli përfundoi me kodin {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // ZONË RADARËSH",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ ASNJË SINJAL NË KËTË BREZ ]",
    "// SPEKTRUM {band}": "// SPEKTRI {band}",
    "SYGNAŁ": "SINJALI",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia": "// NGARKESA E KANALEVE  ·  numri i rrjeteve · ngjyra = interferenca",
    "SIEĆ // SSID": "RRJETI // SSID", "SZER.": "GJER.", "ZABEZP.": "SIGURIA", "PRĘDKOŚĆ": "SHPEJTËSIA",
    "POŁĄCZONO": "I LIDHUR",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NYJE NË RREZE: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ RRJETI YT <b>{ssid}</b>: kanali {ch}, sinjali {pct}% – rrjete të tjera në këtë kanal: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ ASNJË RRJET NË KËTË BREZ",
    " (albo karta Wi-Fi go nie obsługuje)": " (ose karta Wi-Fi nuk e mbështet)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// HISTORIKU I SINJALIT  ·  dBm",
    "WSZYSTKIE": "TË GJITHA", "OKNO": "DRITARJA",
    "UMIARK.": "MESAT.", "KRYT.": "KRIT.", "TWOJA SIEĆ": "RRJETI YT",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// HARTA E KANALEVE · numri i rrjeteve të mbivendosura",
    " · ◆ TWOJA": " · ◆ YTI", " · ★ ZALECANY": " · ★ I REKOMANDUAR",
    "{r} · zakłócenia {db}": "{r} · interferenca {db}",
    "nachodzi: {n} · na tym kanale: {names}": "mbivendosen: {n} · në këtë kanal: {names}",
    "OCENA": "VLERËSIMI", "ZAKŁÓCENIA": "INTERFERENCA", "NACHODZI": "MBIVENDOSJE",
    "SIECI NA KANALE": "RRJETE NË KANAL", "UWAGI": "SHËNIME",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · rrjeti me të cilin je i lidhur",
    "POKAŻ PUSTE KANAŁY": "SHFAQ KANALET BOSH", "MOJA SIEĆ": "RRJETI IM",
    " (poza zasięgiem)": " (jashtë rrezes)", "◆ TWOJA": "◆ YTI", "★ ZALECANY": "★ I REKOMANDUAR",
    "▣ DIAGNOZA": "▣ DIAGNOZA", "HISTORIA": "HISTORIKU", "▶ SKANUJ": "▶ SKANO", "PAUZA": "PAUZË",
    "AKTYWNY SKAN": "SKANIM AKTIV",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Detyron një skanim të ri në çdo rifreskim.\nÇaktivizoje për të lexuar vetëm rezultatet që NetworkManager mbledh vetë.",
    "INICJALIZACJA SKANERA…": "NISJA E SKANERIT…", "CYKL": "CIKLI",
    "SKANOWANIE ETERU…": "SKANIMI I ETERIT…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LIDHJA OK · {t} · {n} NYJE",
    "🌐 JĘZYKI": "🌐 GJUHËT",
    # nowe funkcje
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// VONESA · 5 min të fundit · ✕ = humbje",
    "// OSTATNIE 2 MINUTY": "// 2 MINUTAT E FUNDIT",
    "// WODOSPAD {band} · najnowsze u góry": "// UJËVARA {band} · më të rejat sipër",
    "// ŁOWCA SYGNAŁU": "// GJAHTARI I SINJALIT",
    "> WITAJ, NETRUNNERZE.": "> MIRË SE VJEN, NETRUNNER.",
    "BRAK": "MUNGON",
    "BRAK POŁĄCZENIA": "PA LIDHJE",
    "Brak programu ping (pakiet iputils)": "Programi ping mungon (paketa iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Ec me laptopin ose lëviz ruterin dhe ndiq treguesin. Sa më dendur kërcet numëruesi, aq më i mirë sinjali. Viza e verdhë është rekordi.",
    "DESZYFROWANIE ETERU": "DESHIFRIMI I ETERIT",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia": "Zëri nuk është i disponueshëm – instalo: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "NDËRFAQJA",
    "INTERNET": "INTERNETI",
    "KALIBRACJA MATRYCY RADARU": "KALIBRIMI I MATRICËS SË RADARIT",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Çdo rresht është një skanim. Vijat e ndritshme = kanale të zëna; vijat e ndërprera = rrjete që shfaqen e zhduken. Kolonat e errëta janë hapësirë e lirë.",
    "MIN / MAX 60 s": "MIN / MAKS 60 s",
    "REKORD": "REKORDI",
    "ROUTER": "RUTERI",
    "ROUTER (Wi-Fi)": "RUTERI (Wi-Fi)",
    "SKACZE": "KËRCEN",
    "STABILNOŚĆ": "QËNDRUESHMËRIA",
    "STABILNY": "I QËNDRUESHËM",
    "STRATY": "HUMBJE",
    "TELEMETRIA": "TELEMETRIA",
    "TEST POST": "TESTI POST",
    "TRYB DEMO": "MODALITETI DEMO",
    "WAHA SIĘ": "LËKUNDET",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ NË PRITJE TË SKANIMEVE TË PARA… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ kliko ose shtyp një tast për ta kapërcyer ]",
    "adres routera": "adresa e ruterit",
    "czekam na odpowiedzi…": "në pritje të përgjigjeve…",
    "nie wykryto bramy – wpisz adres routera": "nuk u zbulua porta e rrjetit – shkruaj adresën e ruterit",
    "nmcli (wolniej)": "nmcli (më ngadalë)",
    "ostatnie 60 s": "60 s të fundit",
    "ping zakończył działanie – ponawiam": "ping ndaloi – po riprovoj",
    "{s} s temu": "{s} s më parë",
    "{v} dBm ({t} s temu)": "{v} dBm ({t} s më parë)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "NGARKIMI I DRAJVERËVE TË SPEKTRIT",
    "ŁĄCZE RX / TX": "LIDHJA RX / TX",
    "ŚREDNIA 10 s": "MESATARJA 10 s",
    "ŚREDNIO": "MESATARJA",
    "ŹRÓDŁO": "BURIMI",
    "≋ WODOSPAD": "≋ UJËVARA",
    "▶ ANIMACJA STARTOWA": "▶ ANIMACIONI I NISJES",
    "◎ ŁOWCA": "◎ GJAHTARI",
    "☢ LICZNIK GEIGERA": "☢ NUMËRUESI GEIGER",
    "⚙ OPCJE": "⚙ OPSIONET",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ PROBLEM NË WI-FI – lidhja me ruterin është e paqëndrueshme (humbje {loss}%, ping {avg} ms). Fajin e ka rrezja ose interferenca, jo ofruesi.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEM PAS RUTERIT – Wi-Fi punon mirë, por interneti ka humbje ose vonesa. Është çështje e ofruesit ose e linjës.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNETI ËSHTË I QËNDRUESHËM (pa të dhëna nga ruteri).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.": "✔ LIDHJE E QËNDRUESHME – Wi-Fi dhe interneti punojnë si duhet.",
    "⟲ RESET REKORDU": "⟲ RIVENDOS REKORDIN",
    "⧗ ZBIERAM DANE…": "⧗ PO MBLEDH TË DHËNA…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 TINGUJT (mungon qt6-multimedia)",
    "🔊 DŹWIĘKI": "🔊 TINGUJT",
    # motywy, prędkość, sonar, CRT, zależności
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach": "// HISTORIKU I MATJEVE – krahaso rezultatet para dhe pas ndryshimeve",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// SHPEJTËSIA NË KOHË REALE",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · qendra = ti · më afër = sinjal më i fortë",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, rezervë: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie": "SHUMË SHPEJT – disa transmetime 4K dhe lojëra njëkohësisht",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami": "RRUFE – gjithçka njëherësh, përfshirë shkarkimet e mëdha",
    "DIAGNOSTYKA SYSTEMU": "DIAGNOSTIKIMI I SISTEMIT",
    "DOBRZE – 4K, wideorozmowy, granie online": "MIRË – 4K, video-thirrje, lojëra online",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.": "Të dhënat shkojnë vetëm në memorie – asgjë nuk ruhet në disk.",
    "Diagnostyka systemu": "Diagnostikimi i sistemit",
    "KONTAKTY": "KONTAKTE",
    "LEKKI (maks. ~50 MB)": "I LEHTË (maks. ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Në këtë shpërndarje emrat e paketave mund të ndryshojnë. PySide6 (bashkë me zërin) instalohet me pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi": "biblioteka grafike – pa të programi nuk niset fare",
    "wszystkie zależności na miejscu.": "të gjitha varësitë janë në vend.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.": "Pa elementet E DOMOSDOSHME programi nuk do të punojë si duhet.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "Nuk ka mjedis grafik (DISPLAY / WAYLAND_DISPLAY). Nise programin nga desktopi.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Shtyp NIS për të matur shpejtësinë e internetit.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana": "NetworkManager nuk sheh kartë Wi-Fi – kontrollo që të mos jetë e bllokuar",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków": "Mos e shfaq në nisje kur mungojnë vetëm shtesat opsionale",
    "OPCJONALNE": "OPSIONALE",
    "PEŁNY (8 s w każdą stronę)": "I PLOTË (8 s për drejtim)",
    "POBIERANIE": "SHKARKIMI",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.": "Pas instalimit të zërit ose të shkronjave, rinise programin.",
    "SERWER": "SERVERI",
    "Skopiuj i wklej w terminalu:": "Kopjo dhe ngjit në terminal:",
    "TRYB": "MODI",
    "Test przerwany.": "Testi u ndërpre.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "NGADALË – shfletim dhe muzikë; video me cilësi të ulët",
    "WYMAGANE": "E DOMOSDOSHME",
    "WYSYŁANIE": "NGARKIMI",
    "Wi-Fi jest wyłączone w systemie": "Wi-Fi është i çaktivizuar në sistem",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Madhësia e pikës = gjerësia e kanalit. Këndi nuk tregon drejtim – çdo rrjet thjesht ka një vend të caktuar.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Gjithçka në vend – s'ka nevojë të instalohet asgjë.",
    "ZAMKNIJ": "MBYLL",
    "automatyczne wykrycie adresu routera": "zbulimi automatik i adresës së ruterit",
    "czcionka, w której program wygląda najlepiej": "shkronjat me të cilat programi duket më mirë",
    "dźwięki i licznik Geigera": "tingujt dhe numëruesi Geiger",
    "karta Wi-Fi": "karta Wi-Fi",
    "musi działać w tle": "duhet të punojë në sfond",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "emri i rrjetit dhe shpejtësia e lidhjes te gjahtari i sinjalit",
    "radio Wi-Fi": "radioja Wi-Fi",
    "skanowanie sieci – bez tego program nic nie zobaczy": "skanimi i rrjeteve – pa këtë programi nuk sheh asgjë",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)": "speedtest-cli nuk është i instaluar (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "shërbimi NetworkManager",
    "zakładka PING": "skeda PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "server rezervë për testin e shpejtësisë (speedtest.net)",
    "zużyto {mb} MB danych": "u përdorën {mb} MB të dhëna",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "MESATARE – HD dhe video-thirrje, 4K mund të ngecë",
    "■ STOP": "■ NDALO",
    "▲ MIERZĘ WYSYŁANIE…": "▲ PO MAT NGARKIMIN…",
    "▲ WYSYŁANIE": "▲ NGARKIMI",
    "▶ START TESTU": "▶ NIS TESTIN",
    "▼ MIERZĘ POBIERANIE…": "▼ PO MAT SHKARKIMIN…",
    "▼ POBIERANIE": "▼ SHKARKIMI",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH NË ALARME",
    "⚡ PRĘDKOŚĆ": "⚡ SHPEJTËSIA",
    "✔ SKOPIOWANO": "✔ U KOPJUA",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ KONTROLLO PËRSËRI",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ PO MAT VONESËN…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ TESTI speedtest.net (deri ~40 s)…",
    "🎨 MOTYW": "🎨 TEMA",
    "📋 KOPIUJ POLECENIA": "📋 KOPJO KOMANDAT",
    "📺 EFEKT CRT": "📺 EFEKTI CRT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 FSHI HISTORIKUN",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 KONTROLLO VARËSITË",
    "CZAS": "KOHA", "SYGNAŁ Wi-Fi": "SINJALI Wi-Fi", "DANE": "TË DHËNA",
    "PROBLEM": "PROBLEM", "INFO": "INFO", "OK": "OK",
    "BSSID": "BSSID", "CH": "CH", "FREQ": "FREK.", "dBm": "dBm", "PING": "PING",
}


DE = {  # niemiecki (Hochdeutsch); WIELKIMI LITERAMI zamiast ß piszemy SS
    "czekam…": "warte…",
    "[ukryta sieć]": "[verstecktes Netz]",
    "otwarta": "offen",
    "brak": "keine",
    "brak zakłóceń": "keine Störungen",
    "zakłócenia ≈ {db} dBm": "Störungen ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Bester Kanal: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; unter den überlappungsfreien 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – DFS-Kanal (Radar, mögliche Ausfälle); ohne DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; unter den PSC-Kanälen",
    "WOLNY": "FREI",
    "LUŹNO": "GERING",
    "UMIARKOWANIE": "MÄSSIG",
    "TŁOK": "VOLL",
    "KRYTYCZNIE": "KRITISCH",
    "BARDZO DOBRY": "SEHR GUT",
    "DOBRY": "GUT",
    "SŁABY": "SCHWACH",
    "BARDZO SŁABY": "SEHR SCHWACH",
    "UWAGA": "ACHTUNG",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Keine Scan-Ergebnisse – prüfen Sie, ob Wi-Fi eingeschaltet ist.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "Sie sind nicht über Wi-Fi verbunden (oder Ihr Netz wurde nicht erkannt). Wählen Sie Ihr Netz unter <b>MEIN NETZ</b>, um Empfehlungen für den Router zu erhalten.",
    "kanał {ch} · {bw} MHz": "Kanal {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): Kanal {cur} ist belegt ({r}, Störungen {db}). Wechseln Sie auf <b>{new}</b> – dort {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB Störungen",
    "czysty kanał": "sauberer Kanal",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): Kanal {cur} ist eine gute Wahl ({r}, Störungen {db}).",
    "bez zmian": "keine Änderung",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: Im 2,4-GHz-Band nutzen Sie {bw} MHz bei {n} benachbarten Netzen. Stellen Sie <b>20 MHz</b> ein – weniger Störungen, stabilere Verbindung.",
    "mniej kolizji": "weniger Kollisionen",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: Der 160-MHz-Kanal überlappt mit den Nachbarn. Erwägen Sie <b>80 MHz</b> auf den Kanälen {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: Sie nutzen nur {bw} MHz, obwohl der Block {ch} {r} ist – 80 MHz bringen deutlich höhere Geschwindigkeiten.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternative ohne DFS: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", also lieber hier bleiben.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: Die Kanäle {ch} sind DFS (mit Radaren geteilt). Erkennt der Router ein Radar, verschwindet das 5-GHz-Netz für ~1 min und wechselt den Kanal.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "Das Signal Ihres Netzes <b>{ssid}</b> ist {v} ({pct}%, ≈{dbm} dBm). Das bremst stärker als der Kanal – stellen Sie den Router höher / näher zur Wohnungsmitte oder ergänzen Sie einen Zugangspunkt (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "Auf {band} sind hier {n} benachbarte Netze stärker als <b>{ssid}</b> – gemessen dort, wo dieser Computer steht.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> ist <b>offen</b> – jeder kann sich verbinden. Aktivieren Sie WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> nutzt eine veraltete Verschlüsselung ({sec}). Stellen Sie WPA2/WPA3 ein.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. Wenn der Router es erlaubt, aktivieren Sie den Modus WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Sie sind über 2,4 GHz verbunden, aber Ihr Netz <b>{ssid}</b> ({band}) hat hier ein gutes Signal – wechseln Sie dorthin, das ist schneller.",
    "STATUS": "STATUS",
    "Nie rozpoznano Twojej sieci.": "Ihr Netz wurde nicht erkannt.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEME GEFUNDEN: {n}",
    "DO POPRAWY: {n}": "ZU VERBESSERN: {n}",
    "WSZYSTKO W PORZĄDKU": "ALLES IN ORDNUNG",
    "DIAGNOZA": "DIAGNOSE",
    "ZALECANE USTAWIENIA ROUTERA": "EMPFOHLENE ROUTER-EINSTELLUNGEN",
    "PASMO": "BAND",
    "SIEĆ": "NETZ",
    "TERAZ": "JETZT",
    "ZALECANE": "EMPFOHLEN",
    "EFEKT": "WIRKUNG",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "BESTER PLATZ IN JEDEM BAND",
    "{band}: brak sieci w zasięgu": "{band}: keine Netze in Reichweite",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: Kanal {ch} bei {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "NACHBARSCHAFT",
    "Obce sieci: {n} ({counts})": "Fremde Netze: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Offen: {o} · versteckt: {h}",
    "Najsilniejsi sąsiedzi:": "Stärkste Nachbarn:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Gemessen dort, wo dieser Computer steht; der Router „hört“ die Umgebung womöglich etwas anders. Die Werte werden über mehrere Scans gemittelt.",
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "nmcli nicht gefunden. Installieren: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli wurde mit Code {code} beendet",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // RADARZONE",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ KEINE SIGNALE IN DIESEM BAND ]",
    "// SPEKTRUM {band}": "// SPEKTRUM {band}",
    "SYGNAŁ": "SIGNAL",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia":
        "// KANALAUSLASTUNG  ·  Anzahl Netze · Farbe = Störungen",
    "SIEĆ // SSID": "NETZ // SSID",
    "SZER.": "BREITE",
    "ZABEZP.": "SICHERHEIT",
    "PRĘDKOŚĆ": "RATE",
    "POŁĄCZONO": "VERBUNDEN",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ KNOTEN IN REICHWEITE: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ IHR NETZ <b>{ssid}</b>: Kanal {ch}, Signal {pct}% – andere Netze auf diesem Kanal: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ KEINE NETZE IN DIESEM BAND",
    " (albo karta Wi-Fi go nie obsługuje)": " (oder Ihre Wi-Fi-Karte unterstützt es nicht)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// SIGNALVERLAUF  ·  dBm",
    "WSZYSTKIE": "ALLE",
    "OKNO": "FENSTER",
    "UMIARK.": "MÄSSIG",
    "KRYT.": "KRIT.",
    "TWOJA SIEĆ": "IHR NETZ",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// KANALKARTE · Anzahl überlappender Netze",
    " · ◆ TWOJA": " · ◆ IHRES",
    " · ★ ZALECANY": " · ★ EMPFOHLEN",
    "{r} · zakłócenia {db}": "{r} · Störungen {db}",
    "nachodzi: {n} · na tym kanale: {names}": "überlappend: {n} · auf diesem Kanal: {names}",
    "OCENA": "BEWERTUNG",
    "ZAKŁÓCENIA": "STÖRUNGEN",
    "NACHODZI": "ÜBERLAPPUNG",
    "SIECI NA KANALE": "NETZE AUF KANAL",
    "UWAGI": "HINWEISE",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · das Netz, mit dem Sie verbunden sind",
    "POKAŻ PUSTE KANAŁY": "LEERE KANÄLE ZEIGEN",
    "MOJA SIEĆ": "MEIN NETZ",
    " (poza zasięgiem)": " (außer Reichweite)",
    "◆ TWOJA": "◆ IHRES",
    "★ ZALECANY": "★ EMPFOHLEN",
    "▣ DIAGNOZA": "▣ DIAGNOSE",
    "HISTORIA": "VERLAUF",
    "▶ SKANUJ": "▶ SCANNEN",
    "PAUZA": "PAUSE",
    "AKTYWNY SKAN": "AKTIVER SCAN",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Erzwingt bei jeder Aktualisierung einen neuen Scan.\nAusschalten, um nur die Ergebnisse zu lesen, die NetworkManager selbst sammelt.",
    "INICJALIZACJA SKANERA…": "SCANNER WIRD INITIALISIERT…",
    "CYKL": "ZYKLUS",
    "SKANOWANIE ETERU…": "ÄTHER WIRD GESCANNT…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LINK OK · {t} · {n} KNOTEN",
    "🌐 JĘZYKI": "🌐 SPRACHEN",
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATENZ · letzte 5 min · ✕ = Verlust",
    "// OSTATNIE 2 MINUTY": "// LETZTE 2 MINUTEN",
    "// WODOSPAD {band} · najnowsze u góry": "// WASSERFALL {band} · neueste oben",
    "// ŁOWCA SYGNAŁU": "// SIGNALJÄGER",
    "> WITAJ, NETRUNNERZE.": "> WACH AUF, NETRUNNER.",
    "BRAK": "FEHLT",
    "BRAK POŁĄCZENIA": "KEINE VERBINDUNG",
    "Brak programu ping (pakiet iputils)": "ping nicht gefunden (Paket iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Gehen Sie mit dem Laptop umher oder verschieben Sie den Router und beobachten Sie die Anzeige. Je schneller der Zähler knistert, desto besser das Signal. Die gelbe Markierung ist der Rekord.",
    "DESZYFROWANIE ETERU": "ÄTHER WIRD ENTSCHLÜSSELT",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia":
        "Ton nicht verfügbar – installieren: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "SCHNITTSTELLE",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "RADARMATRIX WIRD KALIBRIERT",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Jede Zeile ist ein Scan. Helle Streifen = belegte Kanäle; unterbrochene Linien = Netze, die kommen und gehen. Dunkle Spalten sind freier Platz.",
    "MIN / MAX 60 s": "MIN / MAX 60 s",
    "REKORD": "REKORD",
    "ROUTER": "ROUTER",
    "ROUTER (Wi-Fi)": "ROUTER (Wi-Fi)",
    "SKACZE": "SPRUNGHAFT",
    "STABILNOŚĆ": "STABILITÄT",
    "STABILNY": "STABIL",
    "STRATY": "VERLUST",
    "TELEMETRIA": "TELEMETRIE",
    "TEST POST": "POST-TEST",
    "TRYB DEMO": "DEMO-MODUS",
    "WAHA SIĘ": "SCHWANKEND",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ WARTE AUF ERSTE SCANS… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ klicken oder Taste drücken zum Überspringen ]",
    "adres routera": "Router-Adresse",
    "czekam na odpowiedzi…": "warte auf Antworten…",
    "nie wykryto bramy – wpisz adres routera": "kein Gateway erkannt – Router-Adresse eingeben",
    "nmcli (wolniej)": "nmcli (langsamer)",
    "ostatnie 60 s": "letzte 60 s",
    "ping zakończył działanie – ponawiam": "ping beendet – neuer Versuch",
    "{s} s temu": "vor {s} s",
    "{v} dBm ({t} s temu)": "{v} dBm (vor {t} s)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "SPEKTRUMTREIBER WERDEN GELADEN",
    "ŁĄCZE RX / TX": "VERBINDUNG RX / TX",
    "ŚREDNIA 10 s": "MITTEL 10 s",
    "ŚREDNIO": "MITTEL",
    "ŹRÓDŁO": "QUELLE",
    "≋ WODOSPAD": "≋ WASSERFALL",
    "▶ ANIMACJA STARTOWA": "▶ STARTANIMATION",
    "◎ ŁOWCA": "◎ JÄGER",
    "☢ LICZNIK GEIGERA": "☢ GEIGERZÄHLER",
    "⚙ OPCJE": "⚙ OPTIONEN",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ WI-FI-PROBLEM – die Verbindung zum Router ist instabil (Verlust {loss}%, ping {avg} ms). Schuld sind Reichweite oder Störungen, nicht der Anbieter.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEM HINTER DEM ROUTER – Wi-Fi funktioniert, aber das Internet hat Verluste oder Verzögerungen. Das liegt am Anbieter oder an der Leitung.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET IST STABIL (keine Daten vom Router).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.":
        "✔ VERBINDUNG STABIL – Wi-Fi und Internet funktionieren einwandfrei.",
    "⟲ RESET REKORDU": "⟲ REKORD ZURÜCKSETZEN",
    "⧗ ZBIERAM DANE…": "⧗ SAMMLE DATEN…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 TÖNE (qt6-multimedia fehlt)",
    "🔊 DŹWIĘKI": "🔊 TÖNE",
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach":
        "// MESSVERLAUF – Ergebnisse vor und nach Änderungen vergleichen",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// DURCHSATZ LIVE",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · Mitte = Sie · näher = stärkeres Signal",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, Reserve: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie":
        "SEHR SCHNELL – mehrere 4K-Streams und Gaming gleichzeitig",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami":
        "BLITZSCHNELL – alles gleichzeitig, auch große Downloads",
    "DIAGNOSTYKA SYSTEMU": "SYSTEMDIAGNOSE",
    "DOBRZE – 4K, wideorozmowy, granie online": "GUT – 4K, Videoanrufe, Online-Gaming",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.":
        "Daten bleiben nur im Speicher – nichts wird auf der Festplatte gespeichert.",
    "Diagnostyka systemu": "Systemdiagnose",
    "KONTAKTY": "KONTAKTE",
    "LEKKI (maks. ~50 MB)": "LEICHT (max. ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Paketnamen können auf dieser Distribution abweichen. PySide6 (inkl. Ton) installieren Sie per pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi":
        "die GUI-Bibliothek – ohne sie startet das Programm gar nicht",
    "wszystkie zależności na miejscu.": "alle Abhängigkeiten vorhanden.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.":
        "Ohne die ERFORDERLICHEN Elemente funktioniert das Programm nicht richtig.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "Keine grafische Sitzung (DISPLAY / WAYLAND_DISPLAY). Starten Sie das Programm vom Desktop aus.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Drücken Sie TEST STARTEN, um die Internetgeschwindigkeit zu messen.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana":
        "NetworkManager sieht keine Wi-Fi-Karte – prüfen Sie, ob sie blockiert ist",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków":
        "Beim Start nicht anzeigen, wenn nur optionale Extras fehlen",
    "OPCJONALNE": "OPTIONAL",
    "PEŁNY (8 s w każdą stronę)": "VOLL (8 s je Richtung)",
    "POBIERANIE": "DOWNLOAD",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.":
        "Starten Sie das Programm nach der Installation von Ton oder Schrift neu.",
    "SERWER": "SERVER",
    "Skopiuj i wklej w terminalu:": "Kopieren und im Terminal einfügen:",
    "TRYB": "MODUS",
    "Test przerwany.": "Test abgebrochen.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "LANGSAM – Surfen und Musik; Video in niedriger Qualität",
    "WYMAGANE": "ERFORDERLICH",
    "WYSYŁANIE": "UPLOAD",
    "Wi-Fi jest wyłączone w systemie": "Wi-Fi ist im System ausgeschaltet",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Punktgröße = Kanalbreite. Der Winkel ist keine Richtung – jedes Netz hat einfach einen festen Platz.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Alles vorhanden – nichts zu installieren.",
    "ZAMKNIJ": "SCHLIESSEN",
    "automatyczne wykrycie adresu routera": "automatische Erkennung der Router-Adresse",
    "czcionka, w której program wygląda najlepiej": "die Schrift, in der das Programm am besten aussieht",
    "dźwięki i licznik Geigera": "Töne und Geigerzähler",
    "karta Wi-Fi": "Wi-Fi-Karte",
    "musi działać w tle": "muss im Hintergrund laufen",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "Netzname und Verbindungsgeschwindigkeit im Signaljäger",
    "radio Wi-Fi": "Wi-Fi-Funk",
    "skanowanie sieci – bez tego program nic nie zobaczy": "Netzwerkscan – ohne ihn sieht das Programm nichts",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)":
        "speedtest-cli ist nicht installiert (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "Dienst NetworkManager",
    "zakładka PING": "der Reiter PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "Ersatzserver für den Geschwindigkeitstest (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} MB Daten verbraucht",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "MITTEL – HD und Videoanrufe, 4K kann ruckeln",
    "■ STOP": "■ STOP",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MESSE UPLOAD…",
    "▲ WYSYŁANIE": "▲ UPLOAD",
    "▶ START TESTU": "▶ TEST STARTEN",
    "▼ MIERZĘ POBIERANIE…": "▼ MESSE DOWNLOAD…",
    "▼ POBIERANIE": "▼ DOWNLOAD",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH BEI ALARMEN",
    "⚡ PRĘDKOŚĆ": "⚡ GESCHWINDIGKEIT",
    "✔ SKOPIOWANO": "✔ KOPIERT",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ ERNEUT PRÜFEN",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MESSE LATENZ…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ TEST speedtest.net (bis ~40 s)…",
    "🎨 MOTYW": "🎨 DESIGN",
    "📋 KOPIUJ POLECENIA": "📋 BEFEHLE KOPIEREN",
    "📺 EFEKT CRT": "📺 CRT-EFFEKT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 VERLAUF LÖSCHEN",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 ABHÄNGIGKEITEN PRÜFEN",
    "CZAS": "ZEIT",
    "SYGNAŁ Wi-Fi": "Wi-Fi-SIGNAL",
    "DANE": "DATEN",
    "PROBLEM": "PROBLEM",
    "INFO": "INFO",
    "OK": "OK",
    "BSSID": "BSSID",
    "CH": "KAN",
    "FREQ": "FREQ",
    "dBm": "dBm",
    "PING": "PING",
}

PT = {  # portugalski (pt-BR, bez słów niezrozumiałych w Portugalii)
    "czekam…": "aguardando…",
    "[ukryta sieć]": "[rede oculta]",
    "otwarta": "aberta",
    "brak": "nenhuma",
    "brak zakłóceń": "sem interferência",
    "zakłócenia ≈ {db} dBm": "interferência ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Melhor canal: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; entre os canais sem sobreposição 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – canal DFS (radar, possíveis quedas); sem DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; entre os canais PSC",
    "WOLNY": "LIVRE",
    "LUŹNO": "CALMO",
    "UMIARKOWANIE": "MODERADO",
    "TŁOK": "CONGESTIONADO",
    "KRYTYCZNIE": "CRÍTICO",
    "BARDZO DOBRY": "EXCELENTE",
    "DOBRY": "BOM",
    "SŁABY": "FRACO",
    "BARDZO SŁABY": "MUITO FRACO",
    "UWAGA": "ATENÇÃO",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Nenhum resultado da busca – verifique se o Wi-Fi está ligado.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "Você não está conectado por Wi-Fi (ou sua rede não foi reconhecida). Escolha sua rede na lista <b>MINHA REDE</b> para receber recomendações para o roteador.",
    "kanał {ch} · {bw} MHz": "canal {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): o canal {cur} está ocupado ({r}, interferência {db}). Mude para <b>{new}</b> – lá está {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB de interferência",
    "czysty kanał": "canal limpo",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): o canal {cur} é uma boa escolha ({r}, interferência {db}).",
    "bez zmian": "sem mudança",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: em 2,4 GHz você usa {bw} MHz com {n} redes vizinhas. Configure <b>20 MHz</b> – menos interferência, conexão mais estável.",
    "mniej kolizji": "menos colisões",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: o canal de 160 MHz se sobrepõe aos vizinhos. Considere <b>80 MHz</b> nos canais {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: você usa só {bw} MHz, e o bloco {ch} está {r} – 80 MHz dará velocidades bem maiores.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternativa sem DFS: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", então é melhor ficar aqui.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: os canais {ch} são DFS (compartilhados com radares). Quando o roteador detecta um radar, a rede de 5 GHz desaparece por ~1 min e muda de canal.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "O sinal da sua rede <b>{ssid}</b> está {v} ({pct}%, ≈{dbm} dBm). Isso limita a velocidade mais que o canal – coloque o roteador mais alto / mais perto do centro da casa ou adicione um ponto de acesso (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "Em {band}, {n} redes vizinhas estão mais fortes aqui que <b>{ssid}</b> – medição feita onde está este computador.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> está <b>aberta</b> – qualquer um pode se conectar. Ative WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> usa criptografia ultrapassada ({sec}). Configure WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. Se o roteador permitir, ative o modo WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Você está conectado em 2,4 GHz, mas sua rede <b>{ssid}</b> ({band}) tem bom sinal aqui – mude para ela, será mais rápido.",
    "STATUS": "ESTADO",
    "Nie rozpoznano Twojej sieci.": "Sua rede não foi reconhecida.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEMAS ENCONTRADOS: {n}",
    "DO POPRAWY: {n}": "A MELHORAR: {n}",
    "WSZYSTKO W PORZĄDKU": "TUDO EM ORDEM",
    "DIAGNOZA": "DIAGNÓSTICO",
    "ZALECANE USTAWIENIA ROUTERA": "CONFIGURAÇÕES RECOMENDADAS DO ROTEADOR",
    "PASMO": "BANDA",
    "SIEĆ": "REDE",
    "TERAZ": "AGORA",
    "ZALECANE": "RECOMENDADO",
    "EFEKT": "EFEITO",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "MELHOR LUGAR EM CADA BANDA",
    "{band}: brak sieci w zasięgu": "{band}: nenhuma rede ao alcance",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: canal {ch} com {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "VIZINHANÇA",
    "Obce sieci: {n} ({counts})": "Outras redes: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Abertas: {o} · ocultas: {h}",
    "Najsilniejsi sąsiedzi:": "Vizinhos mais fortes:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Medido onde está este computador; o roteador pode “ouvir” o entorno de forma um pouco diferente. Os valores são a média de várias buscas seguidas.",
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "nmcli não encontrado. Instale: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli terminou com o código {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // ZONA DE RADAR",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ SEM SINAIS NESTA BANDA ]",
    "// SPEKTRUM {band}": "// ESPECTRO {band}",
    "SYGNAŁ": "SINAL",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia":
        "// CARGA DOS CANAIS  ·  número de redes · cor = interferência",
    "SIEĆ // SSID": "REDE // SSID",
    "SZER.": "LARGURA",
    "ZABEZP.": "SEGURANÇA",
    "PRĘDKOŚĆ": "TAXA",
    "POŁĄCZONO": "CONECTADO",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NÓS AO ALCANCE: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ SUA REDE <b>{ssid}</b>: canal {ch}, sinal {pct}% – outras redes neste canal: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ NENHUMA REDE NESTA BANDA",
    " (albo karta Wi-Fi go nie obsługuje)": " (ou sua placa Wi-Fi não a suporta)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// HISTÓRICO DO SINAL  ·  dBm",
    "WSZYSTKIE": "TODAS",
    "OKNO": "JANELA",
    "UMIARK.": "MODER.",
    "KRYT.": "CRÍT.",
    "TWOJA SIEĆ": "SUA REDE",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// MAPA DE CANAIS · número de redes sobrepostas",
    " · ◆ TWOJA": " · ◆ SUA",
    " · ★ ZALECANY": " · ★ RECOMENDADO",
    "{r} · zakłócenia {db}": "{r} · interferência {db}",
    "nachodzi: {n} · na tym kanale: {names}": "sobrepostas: {n} · neste canal: {names}",
    "OCENA": "AVALIAÇÃO",
    "ZAKŁÓCENIA": "INTERFERÊNCIA",
    "NACHODZI": "SOBREPOSIÇÃO",
    "SIECI NA KANALE": "REDES NO CANAL",
    "UWAGI": "OBSERVAÇÕES",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · a rede à qual você está conectado",
    "POKAŻ PUSTE KANAŁY": "MOSTRAR CANAIS VAZIOS",
    "MOJA SIEĆ": "MINHA REDE",
    " (poza zasięgiem)": " (fora de alcance)",
    "◆ TWOJA": "◆ SUA",
    "★ ZALECANY": "★ RECOMENDADO",
    "▣ DIAGNOZA": "▣ DIAGNÓSTICO",
    "HISTORIA": "HISTÓRICO",
    "▶ SKANUJ": "▶ BUSCAR",
    "PAUZA": "PAUSA",
    "AKTYWNY SKAN": "BUSCA ATIVA",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Força uma nova busca a cada atualização.\nDesative para apenas ler os resultados que o NetworkManager reúne sozinho.",
    "INICJALIZACJA SKANERA…": "INICIALIZANDO O SCANNER…",
    "CYKL": "CICLO",
    "SKANOWANIE ETERU…": "VARRENDO O ÉTER…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LINK OK · {t} · {n} NÓS",
    "🌐 JĘZYKI": "🌐 IDIOMAS",
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATÊNCIA · últimos 5 min · ✕ = perda",
    "// OSTATNIE 2 MINUTY": "// ÚLTIMOS 2 MINUTOS",
    "// WODOSPAD {band} · najnowsze u góry": "// CASCATA {band} · mais recentes no topo",
    "// ŁOWCA SYGNAŁU": "// CAÇADOR DE SINAL",
    "> WITAJ, NETRUNNERZE.": "> ACORDE, NETRUNNER.",
    "BRAK": "AUSENTE",
    "BRAK POŁĄCZENIA": "SEM CONEXÃO",
    "Brak programu ping (pakiet iputils)": "ping não encontrado (pacote iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Ande com o laptop ou mude o roteador de lugar e observe o indicador. Quanto mais rápido o contador estala, melhor o sinal. A marca amarela é o recorde.",
    "DESZYFROWANIE ETERU": "DECIFRANDO O ÉTER",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia":
        "Som indisponível – instale: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "INTERFACE",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "CALIBRANDO A MATRIZ DO RADAR",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Cada linha é uma busca. Faixas claras = canais ocupados; linhas interrompidas = redes que aparecem e desaparecem. Colunas escuras são espaço livre.",
    "MIN / MAX 60 s": "MÍN / MÁX 60 s",
    "REKORD": "RECORDE",
    "ROUTER": "ROTEADOR",
    "ROUTER (Wi-Fi)": "ROTEADOR (Wi-Fi)",
    "SKACZE": "IRREGULAR",
    "STABILNOŚĆ": "ESTABILIDADE",
    "STABILNY": "ESTÁVEL",
    "STRATY": "PERDA",
    "TELEMETRIA": "TELEMETRIA",
    "TEST POST": "TESTE POST",
    "TRYB DEMO": "MODO DEMO",
    "WAHA SIĘ": "OSCILANDO",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ AGUARDANDO AS PRIMEIRAS BUSCAS… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ clique ou pressione uma tecla para avançar ]",
    "adres routera": "endereço do roteador",
    "czekam na odpowiedzi…": "aguardando respostas…",
    "nie wykryto bramy – wpisz adres routera": "gateway não detectado – insira o endereço do roteador",
    "nmcli (wolniej)": "nmcli (mais lento)",
    "ostatnie 60 s": "últimos 60 s",
    "ping zakończył działanie – ponawiam": "ping parou – tentando de novo",
    "{s} s temu": "há {s} s",
    "{v} dBm ({t} s temu)": "{v} dBm (há {t} s)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "CARREGANDO DRIVERS DE ESPECTRO",
    "ŁĄCZE RX / TX": "LINK RX / TX",
    "ŚREDNIA 10 s": "MÉDIA 10 s",
    "ŚREDNIO": "MÉDIA",
    "ŹRÓDŁO": "FONTE",
    "≋ WODOSPAD": "≋ CASCATA",
    "▶ ANIMACJA STARTOWA": "▶ ANIMAÇÃO INICIAL",
    "◎ ŁOWCA": "◎ CAÇADOR",
    "☢ LICZNIK GEIGERA": "☢ CONTADOR GEIGER",
    "⚙ OPCJE": "⚙ OPÇÕES",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ PROBLEMA NO WI-FI – a conexão com o roteador está instável (perda {loss}%, ping {avg} ms). A culpa é do alcance ou de interferências, não da operadora.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEMA ALÉM DO ROTEADOR – o Wi-Fi está bem, mas a internet tem perdas ou atrasos. Isso é com a operadora ou a linha.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET ESTÁVEL (sem dados do roteador).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.":
        "✔ CONEXÃO ESTÁVEL – Wi-Fi e internet funcionam corretamente.",
    "⟲ RESET REKORDU": "⟲ REINICIAR RECORDE",
    "⧗ ZBIERAM DANE…": "⧗ REUNINDO DADOS…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 SONS (falta qt6-multimedia)",
    "🔊 DŹWIĘKI": "🔊 SONS",
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach":
        "// HISTÓRICO DE TESTES – compare resultados antes e depois das mudanças",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// VELOCIDADE AO VIVO",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · centro = você · mais perto = sinal mais forte",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, reserva: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie":
        "MUITO RÁPIDO – vários streams 4K e jogos ao mesmo tempo",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami":
        "ULTRARRÁPIDO – tudo ao mesmo tempo, inclusive downloads grandes",
    "DIAGNOSTYKA SYSTEMU": "DIAGNÓSTICO DO SISTEMA",
    "DOBRZE – 4K, wideorozmowy, granie online": "BOM – 4K, videochamadas, jogos online",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.":
        "Os dados ficam só na memória – nada é gravado no disco.",
    "Diagnostyka systemu": "Diagnóstico do sistema",
    "KONTAKTY": "CONTATOS",
    "LEKKI (maks. ~50 MB)": "LEVE (máx. ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Nesta distribuição os nomes dos pacotes podem ser diferentes. Instale o PySide6 (com som) pelo pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi":
        "a biblioteca gráfica – sem ela o programa nem abre",
    "wszystkie zależności na miejscu.": "todas as dependências presentes.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.":
        "Sem os itens OBRIGATÓRIOS o programa não funcionará corretamente.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "Sem sessão gráfica (DISPLAY / WAYLAND_DISPLAY). Inicie o programa pela área de trabalho.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Clique em INICIAR TESTE para medir a velocidade da internet.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana":
        "NetworkManager não vê nenhuma placa Wi-Fi – verifique se ela não está bloqueada",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków":
        "Não mostrar ao iniciar quando faltarem só extras opcionais",
    "OPCJONALNE": "OPCIONAL",
    "PEŁNY (8 s w każdą stronę)": "COMPLETO (8 s por sentido)",
    "POBIERANIE": "DOWNLOAD",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.":
        "Depois de instalar o som ou a fonte, reinicie o programa.",
    "SERWER": "SERVIDOR",
    "Skopiuj i wklej w terminalu:": "Copie e cole no terminal:",
    "TRYB": "MODO",
    "Test przerwany.": "Teste cancelado.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "LENTO – navegação e música; vídeo em baixa qualidade",
    "WYMAGANE": "OBRIGATÓRIO",
    "WYSYŁANIE": "UPLOAD",
    "Wi-Fi jest wyłączone w systemie": "O Wi-Fi está desligado no sistema",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Tamanho do ponto = largura do canal. O ângulo não indica direção – cada rede só tem um lugar fixo.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Tudo no lugar – nada a instalar.",
    "ZAMKNIJ": "FECHAR",
    "automatyczne wykrycie adresu routera": "detecção automática do endereço do roteador",
    "czcionka, w której program wygląda najlepiej": "a fonte em que o programa fica melhor",
    "dźwięki i licznik Geigera": "sons e contador Geiger",
    "karta Wi-Fi": "placa Wi-Fi",
    "musi działać w tle": "precisa estar ativo em segundo plano",
    "nazwa sieci i prędkość łącza w łowcy sygnału": "nome da rede e velocidade do link no caçador de sinal",
    "radio Wi-Fi": "rádio Wi-Fi",
    "skanowanie sieci – bez tego program nic nie zobaczy": "busca de redes – sem ela o programa não vê nada",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)":
        "speedtest-cli não está instalado (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "serviço NetworkManager",
    "zakładka PING": "a aba PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "servidor reserva do teste de velocidade (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} MB de dados usados",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "MÉDIO – HD e videochamadas, 4K pode travar",
    "■ STOP": "■ PARAR",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MEDINDO UPLOAD…",
    "▲ WYSYŁANIE": "▲ UPLOAD",
    "▶ START TESTU": "▶ INICIAR TESTE",
    "▼ MIERZĘ POBIERANIE…": "▼ MEDINDO DOWNLOAD…",
    "▼ POBIERANIE": "▼ DOWNLOAD",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH NOS ALARMES",
    "⚡ PRĘDKOŚĆ": "⚡ VELOCIDADE",
    "✔ SKOPIOWANO": "✔ COPIADO",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ VERIFICAR DE NOVO",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MEDINDO LATÊNCIA…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ TESTE speedtest.net (até ~40 s)…",
    "🎨 MOTYW": "🎨 TEMA",
    "📋 KOPIUJ POLECENIA": "📋 COPIAR COMANDOS",
    "📺 EFEKT CRT": "📺 EFEITO CRT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 LIMPAR HISTÓRICO",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 VERIFICAR DEPENDÊNCIAS",
    "CZAS": "HORA",
    "SYGNAŁ Wi-Fi": "SINAL Wi-Fi",
    "DANE": "DADOS",
    "PROBLEM": "PROBLEMA",
    "INFO": "INFO",
    "OK": "OK",
    "BSSID": "BSSID",
    "CH": "CAN",
    "FREQ": "FREQ",
    "dBm": "dBm",
    "PING": "PING",
}

IT = {  # włoski
    "czekam…": "in attesa…",
    "[ukryta sieć]": "[rete nascosta]",
    "otwarta": "aperta",
    "brak": "nessuna",
    "brak zakłóceń": "nessuna interferenza",
    "zakłócenia ≈ {db} dBm": "interferenze ≈ {db} dBm",
    "Najlepszy kanał: <b>{ch}</b> ({load})": "Canale migliore: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11": " &nbsp;·&nbsp; tra i canali non sovrapposti 1 / 6 / 11",
    " – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})":
        " – canale DFS (radar, possibili interruzioni); senza DFS: <b>{ch}</b> ({load})",
    " &nbsp;·&nbsp; spośród kanałów PSC": " &nbsp;·&nbsp; tra i canali PSC",
    "WOLNY": "LIBERO",
    "LUŹNO": "TRANQUILLO",
    "UMIARKOWANIE": "MODERATO",
    "TŁOK": "AFFOLLATO",
    "KRYTYCZNIE": "CRITICO",
    "BARDZO DOBRY": "OTTIMO",
    "DOBRY": "BUONO",
    "SŁABY": "DEBOLE",
    "BARDZO SŁABY": "MOLTO DEBOLE",
    "UWAGA": "ATTENZIONE",
    "Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.":
        "Nessun risultato della scansione – controlla che il Wi-Fi sia acceso.",
    "Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.":
        "Non sei connesso via Wi-Fi (oppure la tua rete non è stata riconosciuta). Scegli la tua rete nell'elenco <b>LA MIA RETE</b> per ricevere i consigli per il router.",
    "kanał {ch} · {bw} MHz": "canale {ch} · {bw} MHz",
    "<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). Przestaw na <b>{new}</b> – tam {r2} ({db2}).":
        "<b>{ssid}</b> ({band}): il canale {cur} è occupato ({r}, interferenze {db}). Passa a <b>{new}</b> – lì è {r2} ({db2}).",
    "−{g} dB zakłóceń": "−{g} dB di interferenze",
    "czysty kanał": "canale pulito",
    "<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).":
        "<b>{ssid}</b> ({band}): il canale {cur} è una buona scelta ({r}, interferenze {db}).",
    "bez zmian": "nessuna modifica",
    "<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.":
        "<b>{ssid}</b>: a 2,4 GHz usi {bw} MHz con {n} reti vicine. Imposta <b>20 MHz</b> – meno interferenze, connessione più stabile.",
    "mniej kolizji": "meno collisioni",
    "<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> na kanałach {ch} ({r}).":
        "<b>{ssid}</b>: il canale da 160 MHz si sovrappone ai vicini. Valuta <b>80 MHz</b> sui canali {ch} ({r}).",
    "<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – 80 MHz da wyraźnie wyższe prędkości.":
        "<b>{ssid}</b>: usi solo {bw} MHz, mentre il blocco {ch} è {r} – 80 MHz daranno velocità nettamente più alte.",
    " Alternatywa bez DFS: {ch} – {r} ({db})": " Alternativa senza DFS: {ch} – {r} ({db})",
    ", więc tu zostanie lepiej.": ", quindi conviene restare qui.",
    "<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje radar, sieć 5 GHz znika na ~1 min i zmienia kanał.":
        "<b>{ssid}</b>: i canali {ch} sono DFS (condivisi con i radar). Quando il router rileva un radar, la rete a 5 GHz scompare per ~1 min e cambia canale.",
    "Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej środka mieszkania albo dodaj punkt dostępowy (mesh).":
        "Il segnale della tua rete <b>{ssid}</b> è {v} ({pct}%, ≈{dbm} dBm). Questo limita la velocità più del canale – sposta il router più in alto / più vicino al centro della casa oppure aggiungi un access point (mesh).",
    "W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – pomiar dotyczy miejsca, w którym stoi ten komputer.":
        "Nella banda {band}, {n} reti vicine sono qui più forti di <b>{ssid}</b> – misura presa dove si trova questo computer.",
    "<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.":
        "<b>{ssid}</b> è <b>aperta</b> – chiunque può connettersi. Attiva WPA2/WPA3.",
    "<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.":
        "<b>{ssid}</b> usa una cifratura obsoleta ({sec}). Imposta WPA2/WPA3.",
    "<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.":
        "<b>{ssid}</b>: {sec}. Se il router lo consente, attiva la modalità WPA2/WPA3.",
    "Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry sygnał – przełącz się na nią, będzie szybciej.":
        "Sei connesso a 2,4 GHz, ma la tua rete <b>{ssid}</b> ({band}) qui ha un buon segnale – passa a quella, sarà più veloce.",
    "STATUS": "STATO",
    "Nie rozpoznano Twojej sieci.": "La tua rete non è stata riconosciuta.",
    "WYKRYTO PROBLEMY: {n}": "PROBLEMI RILEVATI: {n}",
    "DO POPRAWY: {n}": "DA MIGLIORARE: {n}",
    "WSZYSTKO W PORZĄDKU": "TUTTO A POSTO",
    "DIAGNOZA": "DIAGNOSI",
    "ZALECANE USTAWIENIA ROUTERA": "IMPOSTAZIONI CONSIGLIATE DEL ROUTER",
    "PASMO": "BANDA",
    "SIEĆ": "RETE",
    "TERAZ": "ORA",
    "ZALECANE": "CONSIGLIATO",
    "EFEKT": "EFFETTO",
    "NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE": "POSTO MIGLIORE IN OGNI BANDA",
    "{band}: brak sieci w zasięgu": "{band}: nessuna rete in portata",
    "{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}": "{band}: canale {ch} a {bw} MHz – {r} ({db}){dfs}",
    "SĄSIEDZTWO": "VICINATO",
    "Obce sieci: {n} ({counts})": "Altre reti: {n} ({counts})",
    "Otwarte: {o} · ukryte: {h}": "Aperte: {o} · nascoste: {h}",
    "Najsilniejsi sąsiedzi:": "Vicini più forti:",
    "Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. Wartości są uśredniane z kolejnych skanów.":
        "Misurato dove si trova questo computer; il router può “sentire” i dintorni in modo un po' diverso. I valori sono mediati su più scansioni consecutive.",
    "Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager":
        "nmcli non trovato. Installa: sudo pacman -S networkmanager",
    "nmcli zakończył się kodem {code}": "nmcli terminato con codice {code}",
    "⚠ DFS // STREFA RADARÓW": "⚠ DFS // ZONA RADAR",
    "[ BRAK SYGNAŁÓW W TYM PAŚMIE ]": "[ NESSUN SEGNALE IN QUESTA BANDA ]",
    "// SPEKTRUM {band}": "// SPETTRO {band}",
    "SYGNAŁ": "SEGNALE",
    "// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia":
        "// CARICO DEI CANALI  ·  numero di reti · colore = interferenze",
    "SIEĆ // SSID": "RETE // SSID",
    "SZER.": "LARGH.",
    "ZABEZP.": "SICUREZZA",
    "PRĘDKOŚĆ": "VELOCITÀ",
    "POŁĄCZONO": "CONNESSO",
    "▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ": "▸ NODI IN PORTATA: <b>{n}</b> &nbsp;//&nbsp; ",
    "<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}":
        "<br>▸ LA TUA RETE <b>{ssid}</b>: canale {ch}, segnale {pct}% – altre reti su questo canale: {n}",
    "▸ BRAK SIECI W TYM PAŚMIE": "▸ NESSUNA RETE IN QUESTA BANDA",
    " (albo karta Wi-Fi go nie obsługuje)": " (oppure la tua scheda Wi-Fi non la supporta)",
    "// HISTORIA SYGNAŁU  ·  dBm": "// STORICO DEL SEGNALE  ·  dBm",
    "WSZYSTKIE": "TUTTE",
    "OKNO": "FINESTRA",
    "UMIARK.": "MODER.",
    "KRYT.": "CRIT.",
    "TWOJA SIEĆ": "LA TUA RETE",
    "// MAPA KANAŁÓW · liczba nachodzących sieci": "// MAPPA DEI CANALI · numero di reti sovrapposte",
    " · ◆ TWOJA": " · ◆ TUA",
    " · ★ ZALECANY": " · ★ CONSIGLIATO",
    "{r} · zakłócenia {db}": "{r} · interferenze {db}",
    "nachodzi: {n} · na tym kanale: {names}": "sovrapposte: {n} · su questo canale: {names}",
    "OCENA": "VALUTAZIONE",
    "ZAKŁÓCENIA": "INTERFERENZE",
    "NACHODZI": "SOVRAPPOSIZIONE",
    "SIECI NA KANALE": "RETI SUL CANALE",
    "UWAGI": "NOTE",
    "AUTO · sieć, z którą jesteś połączony": "AUTO · la rete a cui sei connesso",
    "POKAŻ PUSTE KANAŁY": "MOSTRA CANALI VUOTI",
    "MOJA SIEĆ": "LA MIA RETE",
    " (poza zasięgiem)": " (fuori portata)",
    "◆ TWOJA": "◆ TUA",
    "★ ZALECANY": "★ CONSIGLIATO",
    "▣ DIAGNOZA": "▣ DIAGNOSI",
    "HISTORIA": "STORICO",
    "▶ SKANUJ": "▶ SCANSIONA",
    "PAUZA": "PAUSA",
    "AKTYWNY SKAN": "SCANSIONE ATTIVA",
    "Wymusza nowe skanowanie przy każdym odświeżeniu.\nWyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam.":
        "Forza una nuova scansione a ogni aggiornamento.\nDisattiva per leggere solo i risultati che NetworkManager raccoglie da solo.",
    "INICJALIZACJA SKANERA…": "INIZIALIZZAZIONE SCANNER…",
    "CYKL": "CICLO",
    "SKANOWANIE ETERU…": "SCANSIONE DELL'ETERE…",
    "LINK OK · {t} · {n} WĘZŁÓW": "LINK OK · {t} · {n} NODI",
    "🌐 JĘZYKI": "🌐 LINGUE",
    "// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata": "// LATENZA · ultimi 5 min · ✕ = perdita",
    "// OSTATNIE 2 MINUTY": "// ULTIMI 2 MINUTI",
    "// WODOSPAD {band} · najnowsze u góry": "// CASCATA {band} · i più recenti in alto",
    "// ŁOWCA SYGNAŁU": "// CACCIATORE DI SEGNALE",
    "> WITAJ, NETRUNNERZE.": "> SVEGLIA, NETRUNNER.",
    "BRAK": "MANCANTE",
    "BRAK POŁĄCZENIA": "NESSUNA CONNESSIONE",
    "Brak programu ping (pakiet iputils)": "ping non trovato (pacchetto iputils)",
    "Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord.":
        "Muoviti con il portatile o sposta il router e osserva l'indicatore. Più fitto crepita il contatore, migliore è il segnale. La tacca gialla è il record.",
    "DESZYFROWANIE ETERU": "DECIFRAZIONE DELL'ETERE",
    "Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia":
        "Audio non disponibile – installa: sudo pacman -S qt6-multimedia",
    "INTERFEJS": "INTERFACCIA",
    "INTERNET": "INTERNET",
    "KALIBRACJA MATRYCY RADARU": "CALIBRAZIONE MATRICE RADAR",
    "Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, które się pojawiają i znikają. Ciemne kolumny to wolne miejsce.":
        "Ogni riga è una scansione. Strisce chiare = canali occupati; linee spezzate = reti che vanno e vengono. Le colonne scure sono spazio libero.",
    "MIN / MAX 60 s": "MIN / MAX 60 s",
    "REKORD": "RECORD",
    "ROUTER": "ROUTER",
    "ROUTER (Wi-Fi)": "ROUTER (Wi-Fi)",
    "SKACZE": "A SBALZI",
    "STABILNOŚĆ": "STABILITÀ",
    "STABILNY": "STABILE",
    "STRATY": "PERDITE",
    "TELEMETRIA": "TELEMETRIA",
    "TEST POST": "CONTROLLO POST",
    "TRYB DEMO": "MODALITÀ DEMO",
    "WAHA SIĘ": "OSCILLA",
    "[ CZEKAM NA PIERWSZE SKANY… ]": "[ IN ATTESA DELLE PRIME SCANSIONI… ]",
    "[ kliknij lub naciśnij klawisz, aby pominąć ]": "[ clicca o premi un tasto per saltare ]",
    "adres routera": "indirizzo del router",
    "czekam na odpowiedzi…": "in attesa di risposte…",
    "nie wykryto bramy – wpisz adres routera": "gateway non rilevato – inserisci l'indirizzo del router",
    "nmcli (wolniej)": "nmcli (più lento)",
    "ostatnie 60 s": "ultimi 60 s",
    "ping zakończył działanie – ponawiam": "ping terminato – riprovo",
    "{s} s temu": "{s} s fa",
    "{v} dBm ({t} s temu)": "{v} dBm ({t} s fa)",
    "ŁADOWANIE STEROWNIKÓW WIDMA": "CARICAMENTO DRIVER DI SPETTRO",
    "ŁĄCZE RX / TX": "COLLEGAMENTO RX / TX",
    "ŚREDNIA 10 s": "MEDIA 10 s",
    "ŚREDNIO": "MEDIA",
    "ŹRÓDŁO": "FONTE",
    "≋ WODOSPAD": "≋ CASCATA",
    "▶ ANIMACJA STARTOWA": "▶ ANIMAZIONE INIZIALE",
    "◎ ŁOWCA": "◎ CACCIATORE",
    "☢ LICZNIK GEIGERA": "☢ CONTATORE GEIGER",
    "⚙ OPCJE": "⚙ OPZIONI",
    "⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). Winny jest zasięg lub zakłócenia, nie dostawca.":
        "⚠ PROBLEMA DEL WI-FI – il collegamento al router è instabile (perdite {loss}%, ping {avg} ms). La colpa è della copertura o delle interferenze, non del provider.",
    "⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. To sprawa dostawcy albo łącza.":
        "⚠ PROBLEMA OLTRE IL ROUTER – il Wi-Fi funziona bene, ma internet ha perdite o ritardi. Dipende dal provider o dalla linea.",
    "✔ INTERNET DZIAŁA STABILNIE (brak danych z routera).": "✔ INTERNET STABILE (nessun dato dal router).",
    "✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo.":
        "✔ CONNESSIONE STABILE – Wi-Fi e internet funzionano correttamente.",
    "⟲ RESET REKORDU": "⟲ AZZERA RECORD",
    "⧗ ZBIERAM DANE…": "⧗ RACCOLTA DATI…",
    "🔇 DŹWIĘKI (brak qt6-multimedia)": "🔇 SUONI (manca qt6-multimedia)",
    "🔊 DŹWIĘKI": "🔊 SUONI",
    "// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach":
        "// STORICO DEI TEST – confronta i risultati prima e dopo le modifiche",
    "// PRZEPUSTOWOŚĆ NA ŻYWO": "// VELOCITÀ IN DIRETTA",
    "// SONAR · środek = Ty · bliżej = silniejszy sygnał": "// SONAR · centro = tu · più vicino = segnale più forte",
    "AUTO (Cloudflare, zapas: speedtest.net)": "AUTO (Cloudflare, riserva: speedtest.net)",
    "BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie": "MOLTO VELOCE – più stream 4K e gaming insieme",
    "BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami":
        "FULMINEO – tutto insieme, compresi i download pesanti",
    "DIAGNOSTYKA SYSTEMU": "DIAGNOSTICA DI SISTEMA",
    "DOBRZE – 4K, wideorozmowy, granie online": "BUONO – 4K, videochiamate, gioco online",
    "Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku.":
        "I dati restano solo in memoria – nulla viene salvato su disco.",
    "Diagnostyka systemu": "Diagnostica di sistema",
    "KONTAKTY": "CONTATTI",
    "LEKKI (maks. ~50 MB)": "LEGGERO (max ~50 MB)",
    "Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) zainstalujesz przez pip: pip install --user pyside6":
        "Su questa distribuzione i nomi dei pacchetti possono variare. Installa PySide6 (audio incluso) con pip: pip install --user pyside6",
    "biblioteka okienkowa – bez niej program w ogóle się nie uruchomi":
        "la libreria grafica – senza di essa il programma non si avvia affatto",
    "wszystkie zależności na miejscu.": "tutte le dipendenze presenti.",
    "Bez elementów WYMAGANYCH program nie zadziała poprawnie.":
        "Senza gli elementi OBBLIGATORI il programma non funzionerà correttamente.",
    "Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu.":
        "Nessuna sessione grafica (DISPLAY / WAYLAND_DISPLAY). Avvia il programma dal desktop.",
    "Naciśnij START, aby zmierzyć prędkość internetu.": "Premi AVVIA TEST per misurare la velocità di internet.",
    "NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana":
        "NetworkManager non vede nessuna scheda Wi-Fi – controlla che non sia bloccata",
    "Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków":
        "Non mostrare all'avvio se mancano solo extra opzionali",
    "OPCJONALNE": "OPZIONALE",
    "PEŁNY (8 s w każdą stronę)": "COMPLETO (8 s per direzione)",
    "POBIERANIE": "DOWNLOAD",
    "Po instalacji dźwięku lub czcionki uruchom program ponownie.":
        "Dopo aver installato l'audio o il font, riavvia il programma.",
    "SERWER": "SERVER",
    "Skopiuj i wklej w terminalu:": "Copia e incolla in un terminale:",
    "TRYB": "MODALITÀ",
    "Test przerwany.": "Test annullato.",
    "WOLNO – przeglądanie i muzyka; wideo w niskiej jakości": "LENTO – navigazione e musica; video in bassa qualità",
    "WYMAGANE": "OBBLIGATORIO",
    "WYSYŁANIE": "UPLOAD",
    "Wi-Fi jest wyłączone w systemie": "Il Wi-Fi è disattivato nel sistema",
    "Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.":
        "Dimensione del punto = larghezza del canale. L'angolo non indica una direzione – ogni rete ha solo un posto fisso.",
    "Wszystko na miejscu – nic nie trzeba instalować.": "Tutto a posto – niente da installare.",
    "ZAMKNIJ": "CHIUDI",
    "automatyczne wykrycie adresu routera": "rilevamento automatico dell'indirizzo del router",
    "czcionka, w której program wygląda najlepiej": "il font con cui il programma rende meglio",
    "dźwięki i licznik Geigera": "suoni e contatore Geiger",
    "karta Wi-Fi": "scheda Wi-Fi",
    "musi działać w tle": "deve essere attivo in background",
    "nazwa sieci i prędkość łącza w łowcy sygnału":
        "nome della rete e velocità del collegamento nel cacciatore di segnale",
    "radio Wi-Fi": "radio Wi-Fi",
    "skanowanie sieci – bez tego program nic nie zobaczy":
        "scansione delle reti – senza di essa il programma non vede nulla",
    "speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)":
        "speedtest-cli non è installato (sudo pacman -S speedtest-cli)",
    "usługa NetworkManager": "servizio NetworkManager",
    "zakładka PING": "la scheda PING",
    "zapasowy serwer testu prędkości (speedtest.net)": "server di riserva per il test di velocità (speedtest.net)",
    "zużyto {mb} MB danych": "{mb} MB di dati usati",
    "ŚREDNIO – HD i wideorozmowy, 4K może się zacinać": "MEDIO – HD e videochiamate, il 4K può scattare",
    "■ STOP": "■ STOP",
    "▲ MIERZĘ WYSYŁANIE…": "▲ MISURO L'UPLOAD…",
    "▲ WYSYŁANIE": "▲ UPLOAD",
    "▶ START TESTU": "▶ AVVIA TEST",
    "▼ MIERZĘ POBIERANIE…": "▼ MISURO IL DOWNLOAD…",
    "▼ POBIERANIE": "▼ DOWNLOAD",
    "◉ SONAR": "◉ SONAR",
    "⚡ GLITCH PRZY ALARMACH": "⚡ GLITCH SUGLI ALLARMI",
    "⚡ PRĘDKOŚĆ": "⚡ VELOCITÀ",
    "✔ SKOPIOWANO": "✔ COPIATO",
    "⟳ SPRAWDŹ PONOWNIE": "⟳ RICONTROLLA",
    "⧗ MIERZĘ OPÓŹNIENIE…": "⧗ MISURO LA LATENZA…",
    "⧗ TEST speedtest.net (do ~40 s)…": "⧗ TEST speedtest.net (fino a ~40 s)…",
    "🎨 MOTYW": "🎨 TEMA",
    "📋 KOPIUJ POLECENIA": "📋 COPIA COMANDI",
    "📺 EFEKT CRT": "📺 EFFETTO CRT",
    "🗑 WYCZYŚĆ HISTORIĘ": "🗑 CANCELLA STORICO",
    "🧩 SPRAWDŹ ZALEŻNOŚCI": "🧩 VERIFICA DIPENDENZE",
    "CZAS": "ORA",
    "SYGNAŁ Wi-Fi": "SEGNALE Wi-Fi",
    "DANE": "DATI",
    "PROBLEM": "PROBLEMA",
    "INFO": "INFO",
    "OK": "OK",
    "BSSID": "BSSID",
    "CH": "CAN",
    "FREQ": "FREQ",
    "dBm": "dBm",
    "PING": "PING",
}


# Polski nie ma słownika – to język źródłowy (klucze).
TRANSLATIONS = {"en": EN, "es": ES, "fr": FR, "sq": SQ, "de": DE, "pt": PT, "it": IT}
LANGUAGES = [("pl", "Polski"), ("en", "English"), ("es", "Español"), ("fr", "Français"), ("sq", "Shqip"),
             ("de", "Deutsch"), ("pt", "Português"), ("it", "Italiano")]


def lang_from_locale(name):
    """'es_ES.UTF-8' → 'es'. Język spoza LANGUAGES → angielski."""
    code = re.split(r"[_.@-]", (name or "").strip().lower())[0]
    return code if code in dict(LANGUAGES) else "en"


def _(text, **kw):
    """Tłumaczenie: polski jest językiem źródłowym, pozostałe języki z TRANSLATIONS."""
    text = TRANSLATIONS.get(LANG, {}).get(text, text)
    return text.format(**kw) if kw else text


def sec_label(a):
    return _("otwarta") if a.security == "otwarta" else a.security


DBM_MIN, DBM_MAX = -100, -20

CH5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128,
       132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177]
DFS_CHANNELS = set(range(52, 145))

BANDS = {
    "2.4": dict(title="2.4 GHz", fmin=2390, fmax=2500,
                channels=list(range(1, 15)), candidates=[1, 6, 11]),
    "5": dict(title="5 GHz", fmin=5160, fmax=5895,
              channels=CH5, candidates=CH5),
    "6": dict(title="6 GHz", fmin=5935, fmax=7125,
              channels=list(range(1, 234, 4)),
              candidates=list(range(5, 234, 16))),   # kanały PSC
}


def ch_freq(band, ch):
    if band == "2.4":
        return 2484 if ch == 14 else 2407 + 5 * ch
    if band == "5":
        return 5000 + 5 * ch
    return 5950 + 5 * ch


def band_of(freq):
    if 2400 <= freq < 2500:
        return "2.4"
    if 5150 <= freq < 5925:
        return "5"
    if 5925 <= freq <= 7125:
        return "6"
    return None


def pct_to_dbm(pct):
    """Odwrotność mapowania NetworkManagera (-100 dBm = 0 %, -40 dBm = 100 %)."""
    return -100 + max(0, min(100, pct)) * 0.6


def center_channel(band, ch, bw):
    """Kanał środkowy bloku dla szerokości 40/80/160 MHz (nmcli podaje kanał główny)."""
    if bw <= 20:
        return ch
    n = bw // 5                       # liczba numerów kanałów w bloku
    if band == "2.4":                 # nie wiadomo, czy drugi kanał jest wyżej czy niżej
        return ch + 2 if ch <= 7 else ch - 2
    if band == "5":
        base = 36 if ch < 100 else (100 if ch < 149 else 149)
    else:
        base = 1
    start = base + ((ch - base) // n) * n
    return start + n // 2 - 2


@dataclass
class AP:
    bssid: str
    ssid: str
    channel: int
    freq: int
    signal: int          # %
    security: str
    rate: str
    in_use: bool
    bandwidth: int = 20

    @property
    def band(self):
        return band_of(self.freq)

    @property
    def dbm(self):
        return pct_to_dbm(self.signal)

    @property
    def name(self):
        return self.ssid if self.ssid else _("[ukryta sieć]")

    @property
    def center_freq(self):
        b = self.band
        if b is None or self.bandwidth <= 20:
            return self.freq
        return ch_freq(b, center_channel(b, self.channel, self.bandwidth))


def split_terse(line):
    """Dzieli linię `nmcli -t` po nieescapowanych dwukropkach."""
    out, cur, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if c == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def _int(s, default=0):
    m = re.search(r"\d+", s or "")
    return int(m.group()) if m else default


def parse_nmcli(text, with_bw):
    aps, seen = [], set()
    for line in text.splitlines():
        if not line.strip():
            continue
        f = split_terse(line)
        if len(f) < 8:
            continue
        in_use, bssid, ssid, chan, freq, rate, sig, sec = f[:8]
        bw = _int(f[8], 20) if with_bw and len(f) > 8 else 20
        freq_i = _int(freq)
        if band_of(freq_i) is None or bssid in seen:
            continue
        seen.add(bssid)
        aps.append(AP(bssid=bssid, ssid=ssid, channel=_int(chan), freq=freq_i,
                      signal=_int(sig), security=sec if sec and sec != "--" else "otwarta",
                      rate=rate, in_use=in_use.strip() == "*", bandwidth=bw or 20))
    return aps


def channel_load(band, aps, ch):
    """(liczba sieci nachodzących na kanał, łączna moc zakłóceń w mW)."""
    fc = ch_freq(band, ch)
    lo, hi = fc - 10, fc + 10
    count, score = 0, 0.0
    for a in aps:
        alo = a.center_freq - a.bandwidth / 2
        ahi = a.center_freq + a.bandwidth / 2
        ov = min(hi, ahi) - max(lo, alo)
        if ov > 0:
            count += 1
            score += (ov / 20.0) * 10 ** (a.dbm / 10.0)
    return count, score


def fmt_load(score):
    return _("brak zakłóceń") if score <= 0 else _("zakłócenia ≈ {db} dBm", db=f"{10 * math.log10(score):.0f}")


def recommend(band, aps):
    cands = BANDS[band]["candidates"]
    scored = sorted((channel_load(band, aps, c)[1], c) for c in cands)
    best_score, best = scored[0]
    txt = _("Najlepszy kanał: <b>{ch}</b> ({load})", ch=best, load=fmt_load(best_score))
    if band == "2.4":
        txt += _(" &nbsp;·&nbsp; spośród niezachodzących 1 / 6 / 11")
    elif band == "5":
        nd = [s for s in scored if s[1] <= 48]      # 36–48: bez DFS, pełna moc w UE
        if best in DFS_CHANNELS and nd:
            txt += _(" – kanał DFS (radar, możliwe przerwy); bez DFS: <b>{ch}</b> ({load})",
                     ch=nd[0][1], load=fmt_load(nd[0][0]))
    elif band == "6":
        txt += _(" &nbsp;·&nbsp; spośród kanałów PSC")
    return txt


# --- diagnoza -----------------------------------------------------------------

SEG5 = [(36, 64), (100, 144), (149, 177)]
_SUFFIX = re.compile(r"[\s_\-.]*(5\s?g(hz)?|2[.,]?4\s?g(hz)?|6\s?e|6\s?g(hz)?|wi-?fi\s?[4567])$", re.I)
H_GREEN, H_CYAN, H_YELLOW, H_ORANGE, H_MAGENTA = "#05ffa1", "#00f0ff", "#f9f002", "#ff9e00", "#ff2a6d"
H_DIM, H_TXT = "#6b6890", "#d6d4f0"


def norm_ssid(s):
    """'Dom5G', 'Dom_5GHz', 'Router12_Wi-Fi5' -> wspólna nazwa bazowa."""
    s, prev = (s or "").strip().lower(), None
    while prev != s:
        prev, s = s, _SUFFIX.sub("", s)
    return s


def mac_prefix(bssid):
    return bssid.upper()[:14]          # 5 pierwszych bajtów: ten sam router ma zwykle kolejne adresy


def find_own(aps, manual=None):
    """Sieci użytkownika: wybrana ręcznie albo ta, z którą jest połączony + jej "rodzeństwo" z innych pasm."""
    if manual:
        return [a for a in aps if a.ssid and norm_ssid(a.ssid) == manual]
    cur = [a for a in aps if a.in_use]
    if not cur:
        return []
    norms = {norm_ssid(a.ssid) for a in cur if a.ssid}
    prefs = {mac_prefix(a.bssid) for a in cur}
    return [a for a in aps if (a.ssid and norm_ssid(a.ssid) in norms) or mac_prefix(a.bssid) in prefs]


def span_of(a):
    return a.center_freq - a.bandwidth / 2, a.center_freq + a.bandwidth / 2


def span_load(aps, lo, hi):
    """(liczba nachodzących sieci, moc zakłóceń w mW wpadająca w zakres lo..hi MHz)."""
    count, score = 0, 0.0
    for a in aps:
        alo, ahi = span_of(a)
        ov = min(hi, ahi) - max(lo, alo)
        if ov > 0:
            count += 1
            score += ov / (ahi - alo) * 10 ** (a.dbm / 10.0)
    return count, score


def to_db(score):
    return 10 * math.log10(score) if score > 0 else None


def fmt_db(score):
    d = to_db(score)
    return _("brak") if d is None else f"{d:.0f} dBm"


def rate(score):
    """Ocena kanału po mocy zakłóceń: (etykieta, kolor, poziom 0-4)."""
    d = to_db(score)
    if d is None:
        return _("WOLNY"), H_GREEN, 0
    if d < -80:
        return _("LUŹNO"), H_CYAN, 1
    if d < -67:
        return _("UMIARKOWANIE"), H_YELLOW, 2
    if d < -55:
        return _("TŁOK"), H_ORANGE, 3
    return _("KRYTYCZNIE"), H_MAGENTA, 4


def block_centers(band, bw):
    """Kanały środkowe możliwych bloków danej szerokości."""
    if band == "2.4":
        return [1, 6, 11] if bw <= 20 else [3, 11]
    n = bw // 5
    if band == "5":
        out = []
        for s0, e in SEG5:
            if bw <= 20:
                out += [c for c in CH5 if s0 <= c <= e]
                continue
            s = s0
            while s + n - 4 <= e:
                out.append(s + n // 2 - 2)
                s += n
        return out
    if bw <= 20:
        return list(range(5, 234, 16))
    out, s = [], 1
    while s + n - 4 <= 233:
        out.append(s + n // 2 - 2)
        s += n
    return out


def block_range(center, bw):
    half = max(0, (bw // 5) // 2 - 2)
    return center - half, center + half


def block_label(band, center, bw):
    lo, hi = block_range(center, bw) if band != "2.4" else (center, center)
    return f"{center}" if lo == hi else f"{lo}–{hi}"


def is_dfs(band, center, bw):
    if band != "5":
        return False
    lo, hi = block_range(center, bw)
    return lo <= 144 and hi >= 52


def best_block(band, bw, others):
    """Najlepszy blok dla sieci o szerokości bw. W 5 GHz omija 149+ (w UE ograniczona moc)
    i woli kanały bez DFS, jeśli są niewiele gorsze (≤3 dB)."""
    cands = block_centers(band, bw)
    if band == "5":   # w UE: bez kanału 144, a 149+ tylko z ograniczoną mocą
        cands = [c for c in cands if block_range(c, bw)[1] <= 140] or cands
    scored = []
    for c in cands:
        f = ch_freq(band, c)
        scored.append((span_load(others, f - bw / 2, f + bw / 2)[1], c))
    if not scored:
        return None
    scored.sort()
    best_s, best_c = scored[0]
    if band == "5" and is_dfs(band, best_c, bw):
        nd = [x for x in scored if not is_dfs(band, x[1], bw)]
        if nd and (nd[0][0] <= best_s * 2 or nd[0][0] == 0):
            best_s, best_c = nd[0]
    return best_s, best_c


def signal_verdict(dbm):
    if dbm >= -60:
        return _("BARDZO DOBRY"), H_GREEN
    if dbm >= -67:
        return _("DOBRY"), H_CYAN
    if dbm >= -74:
        return _("SŁABY"), H_YELLOW
    return _("BARDZO SŁABY"), H_MAGENTA


def analyze(aps, manual=None):
    own = find_own(aps, manual)
    own_ids = {a.bssid for a in own}
    others = [a for a in aps if a.bssid not in own_ids]
    res = {"own": own, "bands": {}, "items": [], "settings": [], "others": others, "all": aps,
           "manual": manual}
    items = res["items"]

    if not aps:
        items.append(("PROBLEM", _("Brak wyników skanowania – sprawdź, czy Wi-Fi jest włączone.")))
        return res
    if not own:
        items.append(("INFO", _("Nie jesteś połączony przez Wi-Fi (albo nie rozpoznano Twojej sieci). "
                                "Wybierz swoją sieć z listy <b>MOJA SIEĆ</b>, żeby dostać zalecenia dla routera.")))

    for b in ("2.4", "5", "6"):
        bo = [a for a in others if a.band == b]
        mine = sorted([a for a in own if a.band == b], key=lambda a: (not a.in_use, -a.signal))
        info = {"others": bo, "mine": mine, "rec": None, "rows": []}
        if not bo and not mine:
            res["bands"][b] = info
            continue

        ref_bw = mine[0].bandwidth if mine else (20 if b == "2.4" else 80)
        best = best_block(b, ref_bw, bo)
        rec = None
        if mine:
            a = mine[0]
            lo, hi = span_of(a)
            cur = span_load(bo, lo, hi)[1]
            cur_center = center_channel(b, a.channel, a.bandwidth)
            if best:
                bs, bc = best
                change = (bc != cur_center and cur > 0 and (bs == 0 or cur / bs >= 4)
                          and rate(bs)[2] < rate(cur)[2])
                rec = dict(center=bc if change else cur_center, bw=a.bandwidth, score=bs if change else cur,
                           cur=cur, change=change, ap=a)
                ssid = a.name
                now = _("kanał {ch} · {bw} MHz", ch=block_label(b, cur_center, a.bandwidth), bw=a.bandwidth)
                if change:
                    gain = (to_db(cur) or -100) - (to_db(bs) or -100)
                    items.append(("UWAGA", _("<b>{ssid}</b> ({band}): kanał {cur} jest zajęty ({r}, zakłócenia {db}). "
                                             "Przestaw na <b>{new}</b> – tam {r2} ({db2}).",
                                             ssid=ssid, band=BANDS[b]['title'], cur=block_label(b, cur_center, a.bandwidth),
                                             r=rate(cur)[0], db=fmt_db(cur), new=block_label(b, bc, a.bandwidth),
                                             r2=rate(bs)[0], db2=fmt_db(bs))))
                    res["settings"].append((b, ssid, now,
                                            _("kanał {ch} · {bw} MHz", ch=block_label(b, bc, a.bandwidth), bw=a.bandwidth),
                                            _("−{g} dB zakłóceń", g=f"{gain:.0f}") if bs > 0 else _("czysty kanał")))
                else:
                    items.append(("OK", _("<b>{ssid}</b> ({band}): kanał {cur} to dobry wybór ({r}, zakłócenia {db}).",
                                          ssid=ssid, band=BANDS[b]['title'], cur=block_label(b, cur_center, a.bandwidth),
                                          r=rate(cur)[0], db=fmt_db(cur))))
                    res["settings"].append((b, ssid, now, _("bez zmian"), "—"))

            # szerokość kanału
            if b == "2.4" and a.bandwidth >= 40 and len(bo) >= 3:
                items.append(("UWAGA", _("<b>{ssid}</b>: w 2,4 GHz używasz {bw} MHz przy {n} sąsiednich sieciach. "
                                         "Ustaw <b>20 MHz</b> – mniej zakłóceń, stabilniejsze połączenie.",
                                         ssid=a.name, bw=a.bandwidth, n=len(bo))))
                res["settings"].append((b, a.name, f"{a.bandwidth} MHz", "20 MHz", _("mniej kolizji")))
            if b == "5" and a.bandwidth >= 160:
                b80 = best_block(b, 80, bo)
                if b80 and cur > 0 and (b80[0] == 0 or cur / b80[0] >= 4):
                    items.append(("UWAGA", _("<b>{ssid}</b>: kanał 160 MHz nachodzi na sąsiadów. Rozważ <b>80 MHz</b> "
                                             "na kanałach {ch} ({r}).", ssid=a.name, ch=block_label(b, b80[1], 80),
                                             r=rate(b80[0])[0])))
            if b == "5" and a.bandwidth < 80:
                b80 = best_block(b, 80, bo)
                if b80 and rate(b80[0])[2] <= 1:
                    items.append(("INFO", _("<b>{ssid}</b>: masz tylko {bw} MHz, a blok {ch} jest {r} – "
                                            "80 MHz da wyraźnie wyższe prędkości.", ssid=a.name, bw=a.bandwidth,
                                            ch=block_label(b, b80[1], 80), r=rate(b80[0])[0].lower())))
            if rec and is_dfs(b, rec["center"], a.bandwidth):
                nd = [c for c in block_centers(b, a.bandwidth) if not is_dfs(b, c, a.bandwidth)
                      and block_range(c, a.bandwidth)[1] <= 140]
                alt = ""
                if nd:
                    f = ch_freq(b, nd[0])
                    s_nd = span_load(bo, f - a.bandwidth / 2, f + a.bandwidth / 2)[1]
                    alt = (_(" Alternatywa bez DFS: {ch} – {r} ({db})", ch=block_label(b, nd[0], a.bandwidth),
                             r=rate(s_nd)[0], db=fmt_db(s_nd))
                           + (_(", więc tu zostanie lepiej.") if rate(s_nd)[2] > rate(rec['score'])[2] else "."))
                items.append(("INFO", _("<b>{ssid}</b>: kanały {ch} to DFS (współdzielone z radarami). Gdy router wykryje "
                                        "radar, sieć 5 GHz znika na ~1 min i zmienia kanał.",
                                        ssid=a.name, ch=block_label(b, rec['center'], a.bandwidth)) + alt))
            # sygnał
            for m in mine:
                verdict, _c = signal_verdict(m.dbm)
                if m.in_use and m.dbm < -67:
                    items.append(("PROBLEM", _("Sygnał Twojej sieci <b>{ssid}</b> jest {v} ({pct}%, ≈{dbm} dBm). "
                                               "To ogranicza prędkość bardziej niż kanał – przestaw router wyżej / bliżej "
                                               "środka mieszkania albo dodaj punkt dostępowy (mesh).",
                                               ssid=m.name, v=verdict.lower(), pct=m.signal, dbm=f"{m.dbm:.0f}")))
            stronger = [x for x in bo if x.dbm > a.dbm + 6]
            if stronger and a.dbm < -65:
                items.append(("INFO", _("W {band} {n} sąsiednich sieci jest u Ciebie silniejszych niż <b>{ssid}</b> – "
                                        "pomiar dotyczy miejsca, w którym stoi ten komputer.",
                                        band=BANDS[b]['title'], n=len(stronger), ssid=a.name)))
            # zabezpieczenia
            sec = a.security.upper()
            if a.security == "otwarta":
                items.append(("PROBLEM", _("<b>{ssid}</b> jest <b>otwarta</b> – każdy może się podłączyć. Włącz WPA2/WPA3.",
                                           ssid=a.name)))
            elif "WEP" in sec or ("WPA1" in sec and "WPA2" not in sec and "WPA3" not in sec):
                items.append(("PROBLEM", _("<b>{ssid}</b> używa przestarzałego szyfrowania ({sec}). Ustaw WPA2/WPA3.",
                                           ssid=a.name, sec=a.security)))
            elif "WPA3" not in sec:
                items.append(("INFO", _("<b>{ssid}</b>: {sec}. Jeśli router pozwala, włącz tryb WPA2/WPA3.",
                                        ssid=a.name, sec=a.security)))
        elif best:
            rec = dict(center=best[1], bw=ref_bw, score=best[0], cur=None, change=False, ap=None)
        info["rec"] = rec

        # zestawienie kanałów
        for c in BANDS[b]["channels"]:
            f = ch_freq(b, c)
            cnt, sc = span_load(bo, f - 10, f + 10)
            own_here = any(span_of(m)[0] < f + 10 and span_of(m)[1] > f - 10 for m in mine)
            rec_here = False
            if rec:
                rf = ch_freq(b, rec["center"])
                rec_here = rf - rec["bw"] / 2 < f + 10 and rf + rec["bw"] / 2 > f - 10 if b != "2.4" else c == rec["center"]
            info["rows"].append(dict(ch=c, freq=f, overlap=cnt, score=sc,
                                     primary=[a for a in bo + mine if a.channel == c],
                                     own=own_here, rec=rec_here, dfs=(b == "5" and 52 <= c <= 144)))
        res["bands"][b] = info

    # przełączenie na 5 GHz
    cur = [a for a in own if a.in_use]
    if cur and cur[0].band == "2.4":
        alt = [a for a in own if a.band in ("5", "6") and a.dbm >= -72]
        if alt:
            items.append(("INFO", _("Jesteś połączony przez 2,4 GHz, a Twoja sieć <b>{ssid}</b> ({band}) ma tu dobry "
                                    "sygnał – przełącz się na nią, będzie szybciej.",
                                    ssid=alt[0].name, band=BANDS[alt[0].band]['title'])))
    order = {"PROBLEM": 0, "UWAGA": 1, "INFO": 2, "OK": 3}
    items.sort(key=lambda x: order[x[0]])
    return res


def report_html(res):
    tagc = {"PROBLEM": H_MAGENTA, "UWAGA": H_ORANGE, "INFO": H_CYAN, "OK": H_GREEN}
    hl = f"<span style='color:{H_CYAN}; font-weight:bold'>"

    def em(t):
        return t.replace("<b>", hl).replace("</b>", "</span>")

    def h(title, color=H_MAGENTA):
        return (f"<p style='margin-top:14px; margin-bottom:4px; color:{color}; font-weight:bold'>"
                f"// {title}</p>")

    out = [f"<div style='color:{H_TXT}'>"]
    own, aps = res["own"], res["all"]

    # status
    out.append(h(_("STATUS")))
    if own:
        rows = []
        for a in sorted(own, key=lambda a: (a.band, -a.signal)):
            v, vc = signal_verdict(a.dbm)
            rows.append(f"<tr><td style='color:{H_CYAN}'>{'◆ ' if a.in_use else ''}{a.name}</td>"
                        f"<td>{BANDS[a.band]['title']}</td><td style='color:{H_YELLOW}'>ch {a.channel}</td>"
                        f"<td>{a.bandwidth} MHz</td><td>{a.signal}% · {a.dbm:.0f} dBm</td>"
                        f"<td style='color:{vc}'>{v}</td></tr>")
        out.append("<table cellspacing='0' cellpadding='3'>" + "".join(rows) + "</table>")
    else:
        out.append(f"<p style='color:{H_DIM}'>{_('Nie rozpoznano Twojej sieci.')}</p>")

    # ocena ogólna
    problems = sum(1 for t, _ in res["items"] if t == "PROBLEM")
    warns = sum(1 for t, _ in res["items"] if t == "UWAGA")
    if problems:
        verdict, vc = _("WYKRYTO PROBLEMY: {n}", n=problems), H_MAGENTA
    elif warns:
        verdict, vc = _("DO POPRAWY: {n}", n=warns), H_ORANGE
    else:
        verdict, vc = _("WSZYSTKO W PORZĄDKU"), H_GREEN
    out.append(f"<p style='font-size:15px; font-weight:bold; color:{vc}; margin-top:8px'>▸ {verdict}</p>")

    # diagnoza
    out.append(h(_("DIAGNOZA")))
    for tag, text in res["items"]:
        out.append(f"<p style='margin:3px 0 6px 0'><span style='color:{tagc[tag]}; font-weight:bold'>"
                   f"[{_(tag)}]</span> {em(text)}</p>")

    # zalecane ustawienia
    if res["settings"]:
        out.append(h(_("ZALECANE USTAWIENIA ROUTERA")))
        rows = [f"<tr style='color:{H_CYAN}; font-weight:bold'>"
                + "".join(f"<td>{_(c)}</td>" for c in ("PASMO", "SIEĆ", "TERAZ", "ZALECANE", "EFEKT")) + "</tr>"]
        for b, ssid, now, new, gain in res["settings"]:
            nc = H_DIM if new == _("bez zmian") else H_GREEN
            rows.append(f"<tr><td>{BANDS[b]['title']}</td><td>{ssid}</td><td>{now}</td>"
                        f"<td style='color:{nc}; font-weight:bold'>{new}</td><td>{gain}</td></tr>")
        out.append("<table cellspacing='0' cellpadding='4' border='0'>" + "".join(rows) + "</table>")

    # najlepsze kanały w każdym paśmie
    out.append(h(_("NAJLEPSZE MIEJSCE W KAŻDYM PAŚMIE")))
    for b in ("2.4", "5", "6"):
        info = res["bands"].get(b)
        if not info or (not info["others"] and not info["mine"]):
            out.append(f"<p style='margin:2px 0; color:{H_DIM}'>{_('{band}: brak sieci w zasięgu', band=BANDS[b]['title'])}</p>")
            continue
        bw = info["mine"][0].bandwidth if info["mine"] else (20 if b == "2.4" else 80)
        best = best_block(b, bw, info["others"])
        if best:
            lab, col, _lvl = rate(best[0])
            dfs = " · DFS" if is_dfs(b, best[1], bw) else ""
            line = _("{band}: kanał {ch} przy {bw} MHz – {r} ({db}){dfs}", band=BANDS[b]['title'],
                     ch=f"{hl}{block_label(b, best[1], bw)}</span>", bw=bw,
                     r=f"<span style='color:{col}'>{lab}</span>", db=fmt_db(best[0]), dfs=dfs)
            out.append(f"<p style='margin:2px 0'>{line}</p>")

    # sąsiedztwo
    others = res["others"]
    out.append(h(_("SĄSIEDZTWO")))
    counts = " · ".join(f"{BANDS[b]['title']}: {sum(1 for a in others if a.band == b)}" for b in ("2.4", "5", "6"))
    open_n = sum(1 for a in others if a.security == "otwarta")
    hidden = sum(1 for a in others if not a.ssid)
    nn = f"<b style='color:{H_YELLOW}'>{len(others)}</b>"
    out.append(f"<p style='margin:2px 0'>{_('Obce sieci: {n} ({counts})', n=nn, counts=counts)}</p>")
    out.append(f"<p style='margin:2px 0'>{_('Otwarte: {o} · ukryte: {h}', o=open_n, h=hidden)}</p>")
    top = sorted(others, key=lambda a: -a.signal)[:5]
    if top:
        rows = "".join(f"<tr><td>{a.name}</td><td>{BANDS[a.band]['title']}</td>"
                       f"<td style='color:{H_YELLOW}'>ch {a.channel}</td><td>{a.bandwidth} MHz</td>"
                       f"<td>{a.signal}%</td></tr>" for a in top)
        out.append(f"<p style='margin:6px 0 2px 0; color:{H_DIM}'>{_('Najsilniejsi sąsiedzi:')}</p>"
                   f"<table cellspacing='0' cellpadding='3'>{rows}</table>")
    note = _("Pomiar z miejsca, w którym stoi ten komputer; router może „słyszeć” okolicę trochę inaczej. "
             "Wartości są uśredniane z kolejnych skanów.")
    out.append(f"<p style='margin-top:12px; color:{H_DIM}; font-size:10px'>{note}</p>")
    out.append("</div>")
    return "".join(out)


# --- łowca sygnału: źródła odczytu --------------------------------------------

def parse_proc_wireless(text):
    """/proc/net/wireless -> (interfejs, dBm) pierwszej połączonej karty albo None."""
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        f = rest.split()
        if len(f) >= 3:
            try:
                lvl = float(f[2].rstrip("."))
            except ValueError:
                continue
            if lvl > 0:                       # stary format (0-255): przelicz na dBm
                lvl -= 256
            if -110 < lvl < 0:
                return iface.strip(), lvl
    return None


def parse_iw_link(text):
    """`iw dev X link` -> dict(dbm, ssid, freq, rx, tx) albo None, gdy nie połączono."""
    m = re.search(r"signal:\s*(-?\d+)", text)
    if not m:
        return None
    out = {"dbm": float(m.group(1))}
    for key, pat in (("ssid", r"SSID:\s*(.+)"), ("freq", r"freq:\s*([\d.]+)"),
                     ("rx", r"rx bitrate:\s*([\d.]+ \S+)"), ("tx", r"tx bitrate:\s*([\d.]+ \S+)")):
        mm = re.search(pat, text)
        if mm:
            out[key] = mm.group(1).strip()
    return out


def parse_iw_dev(text):
    m = re.search(r"Interface\s+(\S+)", text)
    return m.group(1) if m else None


def geiger_interval(dbm):
    """Odstęp między trzaskami licznika Geigera w ms: im lepszy sygnał, tym gęściej."""
    x = max(0.0, min(1.0, (dbm + 90) / 45))
    return 1200 * (0.04 ** x)


# --- ping ---------------------------------------------------------------------

def parse_ping_line(line):
    """Zwraca ms (float) dla odpowiedzi, None dla straty, False gdy linia nic nie znaczy."""
    m = re.search(r"icmp_seq=\d+.*?time[=<]([\d.]+)", line)
    if m:
        return float(m.group(1))
    low = line.lower()
    if "no answer yet" in low or "unreachable" in low or "timed out" in low:
        return None
    return False


def ping_stats(data, now, window=60):
    vals = [v for t, v in data if now - t <= window]
    ok = [v for v in vals if v is not None]
    n = len(vals)
    if not n:
        return None
    jit = [abs(b - a) for a, b in zip(ok, ok[1:])]
    return dict(n=n, lost=n - len(ok), loss=(n - len(ok)) / n * 100,
                avg=sum(ok) / len(ok) if ok else None, min=min(ok) if ok else None,
                max=max(ok) if ok else None, jitter=sum(jit) / len(jit) if jit else 0.0,
                last=vals[-1])


def ping_verdict(rs, ist):
    """(tekst, kolor) – czy winne jest Wi-Fi, czy łącze za routerem."""
    def enough(s):
        return s is not None and s["n"] >= 8
    if not enough(rs) and not enough(ist):
        return _("⧗ ZBIERAM DANE…"), H_YELLOW
    r_bad = enough(rs) and (rs["loss"] >= 2 or (rs["avg"] or 999) > 30 or rs["jitter"] > 25)
    i_bad = enough(ist) and (ist["loss"] >= 2 or (ist["avg"] or 999) > 120 or ist["jitter"] > 40)
    if r_bad:
        return _("⚠ PROBLEM W WI-FI – połączenie z routerem jest niestabilne (straty {loss}%, ping {avg} ms). "
                 "Winny jest zasięg lub zakłócenia, nie dostawca.",
                 loss=f"{rs['loss']:.0f}", avg=f"{rs['avg']:.0f}" if rs["avg"] else "—"), H_MAGENTA
    if i_bad:
        return _("⚠ PROBLEM ZA ROUTEREM – Wi-Fi działa dobrze, ale internet ma straty lub opóźnienia. "
                 "To sprawa dostawcy albo łącza."), H_ORANGE
    if not enough(rs):
        return _("✔ INTERNET DZIAŁA STABILNIE (brak danych z routera)."), H_GREEN
    return _("✔ POŁĄCZENIE STABILNE – Wi-Fi i internet działają prawidłowo."), H_GREEN


# --- wodospad -----------------------------------------------------------------

WF_BINS, WF_ROWS = 480, 360
WF_DB_MIN, WF_DB_MAX = -100, -30


def waterfall_row(band, aps, bins=WF_BINS):
    """Moc (dBm) w każdym przedziale częstotliwości pasma albo None tam, gdzie cisza."""
    cfg = BANDS[band]
    fmin, fmax = cfg["fmin"], cfg["fmax"]
    step = (fmax - fmin) / bins
    power = [0.0] * bins
    for a in aps:
        lo, hi = span_of(a)
        c, half = a.center_freq, a.bandwidth / 2
        p = 10 ** (a.dbm / 10)
        i0 = max(0, int((lo - fmin) / step))
        i1 = min(bins - 1, int((hi - fmin) / step))
        for i in range(i0, i1 + 1):
            x = (fmin + (i + 0.5) * step - c) / half
            if abs(x) < 1:
                power[i] += p * (1 - x * x)
    return [10 * math.log10(v) if v > 0 else None for v in power]


def _lerp_rgb(stops, x):
    for (x0, c0), (x1, c1) in zip(stops, stops[1:]):
        if x <= x1:
            k = (x - x0) / (x1 - x0) if x1 > x0 else 0
            return tuple(int(c0[i] + (c1[i] - c0[i]) * k) for i in range(3))
    return stops[-1][1]


WF_STOPS_DEFAULT = WF_STOPS = [(0.0, (16, 10, 40)), (0.25, (70, 18, 120)), (0.5, (190, 20, 120)), (0.68, (255, 42, 109)),
            (0.84, (255, 158, 0)), (0.95, (249, 240, 2)), (1.0, (255, 255, 220))]
WF_LUT = [0xFF000000 | (r << 16) | (g << 8) | b for r, g, b in (_lerp_rgb(WF_STOPS, i / 255) for i in range(256))]
WF_BG = 0xFF07060D


def waterfall_colors(row):
    out = []
    for d in row:
        if d is None:
            out.append(WF_BG)
        else:
            x = (d - WF_DB_MIN) / (WF_DB_MAX - WF_DB_MIN)
            out.append(WF_LUT[int(max(0.0, min(1.0, x)) * 255)])
    return out


# --- sekwencja startowa ---------------------------------------------------------

def boot_lines(has_nmcli, demo):
    def row(label, status):
        return (f"> {label} ").ljust(44, ".") + f" {status}"
    return [
        "RADAR//WIFI · NETRUNNER SPECTRUM ANALYZER v2.077",
        "",
        row(_("TEST POST"), "OK"),
        row(_("ŁADOWANIE STEROWNIKÓW WIDMA"), "OK"),
        row("NETWORKMANAGER (nmcli)", _("TRYB DEMO") if demo else ("OK" if has_nmcli else _("BRAK"))),
        row(_("KALIBRACJA MATRYCY RADARU"), "OK"),
        row(_("DESZYFROWANIE ETERU"), "100%"),
        "",
        _("> WITAJ, NETRUNNERZE."),
    ]


# --- test prędkości (bez Qt – działa w osobnym wątku) ------------------------------

CF_HOST = "speed.cloudflare.com"
SPEED_UA = "radar-wifi/2.077 (+speed test)"


class SpeedTestCore:
    """Pomiar prędkości. Dane trafiają tylko do pamięci i są od razu wyrzucane – nic nie jest zapisywane."""

    def __init__(self, duration=8.0, cap_mb=None, streams=4, on_sample=None, on_phase=None):
        self.duration = duration
        self.cap = cap_mb * 1_000_000 if cap_mb else 2_000_000_000
        self.streams = streams
        self.on_sample = on_sample or (lambda phase, mbps: None)
        self.on_phase = on_phase or (lambda phase: None)
        self.stopped = False
        self.used = 0

    def stop(self):
        self.stopped = True

    # --- Cloudflare
    def _conn(self):
        return http.client.HTTPSConnection(CF_HOST, timeout=10)

    def latency(self, n=7):
        self.on_phase("ping")
        c = self._conn()
        times = []
        try:
            for i in range(n):
                if self.stopped:
                    break
                t0 = time.perf_counter()
                c.request("GET", "/__down?bytes=0", headers={"User-Agent": SPEED_UA})
                c.getresponse().read()
                dt = (time.perf_counter() - t0) * 1000
                if i:                                  # pierwszy pomiar zawiera zestawienie TLS
                    times.append(dt)
        finally:
            c.close()
        times.sort()
        return times[len(times) // 2] if times else None, (max(times) - min(times)) if times else None

    def _measure(self, phase, worker):
        self.on_phase(phase)
        lock = threading.Lock()
        counter = [0]
        stop = threading.Event()
        errors = []

        def add(n):
            with lock:
                counter[0] += n
                full = counter[0] >= self.cap
            return not (stop.is_set() or full or self.stopped)

        threads = [threading.Thread(target=self._guard, args=(worker, add, stop, errors), daemon=True)
                   for _ in range(self.streams)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        series = [(0.0, 0)]
        while True:
            time.sleep(0.25)
            el = time.perf_counter() - t0
            with lock:
                total = counter[0]
            series.append((el, total))
            back = [p for p in series if el - p[0] <= 0.75]
            if len(back) >= 2 and back[-1][0] > back[0][0]:
                self.on_sample(phase, (back[-1][1] - back[0][1]) * 8 / (back[-1][0] - back[0][0]) / 1e6)
            if el >= self.duration or total >= self.cap or self.stopped or (errors and total == 0 and el > 3):
                break
            if errors and not any(t.is_alive() for t in threads):
                break
        stop.set()
        for t in threads:
            t.join(2)
        self.used += series[-1][1]
        if series[-1][1] == 0:
            raise RuntimeError(errors[0] if errors else "no data")
        # wynik bez pierwszej sekundy (rozpędzanie połączenia)
        warm = [p for p in series if p[0] >= 1.0] or series
        a, b = warm[0], series[-1]
        if b[0] - a[0] < 0.5:
            a = series[0]
        return (b[1] - a[1]) * 8 / (b[0] - a[0]) / 1e6

    @staticmethod
    def _guard(worker, add, stop, errors):
        try:
            worker(add, stop)
        except Exception as e:                         # błąd jednego strumienia nie przerywa testu
            errors.append(str(e) or e.__class__.__name__)

    def _down_worker(self, add, stop):
        c = self._conn()
        try:
            while not stop.is_set():
                c.request("GET", "/__down?bytes=25000000", headers={"User-Agent": SPEED_UA})
                r = c.getresponse()
                while not stop.is_set():
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    if not add(len(chunk)):
                        break
                if stop.is_set():
                    break
        finally:
            c.close()

    def _up_worker(self, add, stop):
        block = os.urandom(65536)
        size = 4_000_000
        c = self._conn()
        try:
            while not stop.is_set():
                c.putrequest("POST", "/__up")
                c.putheader("User-Agent", SPEED_UA)
                c.putheader("Content-Type", "application/octet-stream")
                c.putheader("Content-Length", str(size))
                c.endheaders()
                sent = 0
                while sent < size:
                    n = min(len(block), size - sent)
                    c.send(block[:n])
                    sent += n
                    if not add(n):
                        break
                if sent < size:
                    break
                c.getresponse().read()
        finally:
            c.close()

    def run_cloudflare(self):
        ping, jitter = self.latency()
        down = self._measure("down", self._down_worker)
        up = None if self.stopped else self._measure("up", self._up_worker)
        return dict(source="Cloudflare", ping=ping, jitter=jitter, down=down, up=up, used=self.used)

    # --- speedtest.net (pakiet speedtest-cli)
    def run_speedtest_cli(self):
        self.on_phase("stc")
        out = subprocess.run(["speedtest-cli", "--json", "--secure"], capture_output=True, text=True, timeout=180)
        if out.returncode != 0:
            raise RuntimeError((out.stderr or out.stdout).strip().splitlines()[-1] if (out.stderr or out.stdout).strip()
                               else f"speedtest-cli exit {out.returncode}")
        return parse_speedtest_json(out.stdout)


def parse_speedtest_json(text):
    d = json.loads(text)
    srv = d.get("server") or {}
    name = ", ".join(x for x in (srv.get("sponsor"), srv.get("name")) if x)
    return dict(source="speedtest.net" + (f" ({name})" if name else ""), ping=d.get("ping"), jitter=None,
                down=(d.get("download") or 0) / 1e6, up=(d.get("upload") or 0) / 1e6,
                used=(d.get("bytes_received") or 0) + (d.get("bytes_sent") or 0))


def speed_verdict(down):
    """Co da się zrobić przy takiej prędkości pobierania."""
    if down is None:
        return "—", H_DIM
    if down >= 300:
        return _("BŁYSKAWICZNIE – wszystko naraz, łącznie z dużymi pobraniami"), H_CYAN
    if down >= 100:
        return _("BARDZO SZYBKO – kilka strumieni 4K i granie jednocześnie"), H_GREEN
    if down >= 25:
        return _("DOBRZE – 4K, wideorozmowy, granie online"), H_GREEN
    if down >= 10:
        return _("ŚREDNIO – HD i wideorozmowy, 4K może się zacinać"), H_YELLOW
    return _("WOLNO – przeglądanie i muzyka; wideo w niskiej jakości"), H_MAGENTA


# --- kontrola zależności --------------------------------------------------------------

PKG_NAMES = {       # nazwa w Arch -> (apt, dnf); None = brak pewnego odpowiednika
    "pyside6": (None, None),
    "networkmanager": ("network-manager", "NetworkManager"),
    "qt6-multimedia": (None, None),
    "qt6-multimedia-ffmpeg": (None, None),
    "iw": ("iw", "iw"),
    "iputils": ("iputils-ping", "iputils"),
    "iproute2": ("iproute2", "iproute"),
    "speedtest-cli": ("speedtest-cli", "speedtest-cli"),
    "ttf-jetbrains-mono": ("fonts-jetbrains-mono", "jetbrains-mono-fonts"),
}


def _run_quiet(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=3, env=dict(os.environ, LC_ALL="C"))
        return r.returncode, r.stdout
    except Exception:
        return -1, ""


def check_dependencies(demo=False, has_sound=True, has_font=True, which=shutil.which, run=_run_quiet,
                       has_pyside=True):
    """Lista elementów: dict(key, name, ok, required, what, pkgs, cmd)."""
    items = []

    def add(key, name, ok, required, what, pkgs=(), cmd=None):
        items.append(dict(key=key, name=name, ok=ok, required=required, what=what, pkgs=list(pkgs), cmd=cmd))

    add("pyside6", "PySide6 (Qt for Python)", has_pyside, True,
        _("biblioteka okienkowa – bez niej program w ogóle się nie uruchomi"), ["pyside6"])

    has_nm = which("nmcli") is not None
    add("nmcli", "NetworkManager (nmcli)", has_nm, not demo,
        _("skanowanie sieci – bez tego program nic nie zobaczy"), ["networkmanager"])
    if has_nm and not demo:
        code, out = run(["nmcli", "-t", "-f", "RUNNING", "general"])
        running = code == 0 and "running" in out
        add("nm-service", _("usługa NetworkManager"), running, True,
            _("musi działać w tle"), cmd="sudo systemctl enable --now NetworkManager")
        if running:
            code, out = run(["nmcli", "-t", "-f", "TYPE", "device"])
            wifi = "wifi" in out.split()
            add("wifi-dev", _("karta Wi-Fi"), wifi, True,
                _("NetworkManager nie widzi karty Wi-Fi – sprawdź, czy nie jest zablokowana"),
                cmd="rfkill unblock wifi")
            if wifi:
                code, out = run(["nmcli", "radio", "wifi"])
                add("wifi-radio", _("radio Wi-Fi"), "enabled" in out, True,
                    _("Wi-Fi jest wyłączone w systemie"), cmd="nmcli radio wifi on")
    add("sound", "Qt Multimedia", has_sound, False, _("dźwięki i licznik Geigera"),
        ["qt6-multimedia", "qt6-multimedia-ffmpeg"])
    add("iw", "iw", which("iw") is not None, False, _("nazwa sieci i prędkość łącza w łowcy sygnału"), ["iw"])
    add("ping", "ping (iputils)", which("ping") is not None, False, _("zakładka PING"), ["iputils"])
    add("ip", "ip (iproute2)", which("ip") is not None, False, _("automatyczne wykrycie adresu routera"),
        ["iproute2"])
    add("speedtest", "speedtest-cli", which("speedtest-cli") is not None, False,
        _("zapasowy serwer testu prędkości (speedtest.net)"), ["speedtest-cli"])
    add("font", "JetBrains Mono", has_font, False, _("czcionka, w której program wygląda najlepiej"),
        ["ttf-jetbrains-mono"])
    return items


def install_commands(items, which=shutil.which):
    """Gotowe polecenia do skopiowania dla brakujących elementów (Arch: pacman; inne: apt/dnf)."""
    missing = [i for i in items if not i["ok"]]
    pkgs = [p for i in missing for p in i["pkgs"]]
    cmds, notes = [], []
    if pkgs:
        if which("pacman"):
            cmds.append("sudo pacman -S --needed " + " ".join(dict.fromkeys(pkgs)))
        else:
            mgr = "apt" if which("apt") else "dnf" if which("dnf") else None
            col = 0 if mgr == "apt" else 1
            names = [PKG_NAMES.get(p, (p, p))[col] for p in pkgs] if mgr else []
            names = [n for n in dict.fromkeys(names) if n]
            if mgr and names:
                cmds.append(f"sudo {mgr} install " + " ".join(names))
            if not mgr or any(PKG_NAMES.get(p, (p, p))[col] is None for p in pkgs):
                notes.append(_("Na tej dystrybucji nazwy pakietów mogą się różnić. PySide6 (razem z dźwiękiem) "
                               "zainstalujesz przez pip: pip install --user pyside6"))
    for i in missing:
        if i["cmd"]:
            cmds.append(i["cmd"])
    if any(i["key"] in ("sound", "font") for i in missing):
        notes.append(_("Po instalacji dźwięku lub czcionki uruchom program ponownie."))
    return cmds, notes


# --- dane demonstracyjne ------------------------------------------------------

class DemoSource:
    NAMES = ["Dom_Kowalskich", "UPC4812933", "Orange_Swiatlowod_7F21", "PLAY_Internet_5G",
             "TP-Link_3F2A", "FunBox3-1A2B", "DIRECT-4C-HP LaserJet", "", "Netia_204A",
             "Biuro-Goście", "NOKIA-A1B0", "iPhone (Ania)", "Vectra-WiFi-88C1", "Mieszkanie 12",
             "Kot_Internet", "TP-Link_5G_3F2A", "Orange_Swiatlowod_7F21_5G", "Dom_Kowalskich_5G",
             "UPC4812933-5G", "Netia_204A_6E", "MojaSiec_6E"]

    def __init__(self):
        rnd = random.Random(7)
        self.aps = []
        for i, name in enumerate(self.NAMES):
            if "6E" in name:
                band, ch, bw = "6", rnd.choice([5, 21, 37, 53, 85]), rnd.choice([80, 160])
            elif "5G" in name or i % 5 == 0:
                band, ch, bw = "5", rnd.choice([36, 40, 44, 48, 52, 100, 116, 149]), rnd.choice([20, 40, 80, 80])
            else:
                band, ch, bw = "2.4", rnd.choice([1, 1, 6, 6, 6, 11, 11, 3, 9, 13]), rnd.choice([20, 20, 40])
            mac = ":".join(f"{rnd.randrange(256):02X}" for _ in range(6))
            self.aps.append(AP(bssid=mac, ssid=name, channel=ch, freq=ch_freq(band, ch),
                               signal=rnd.randint(15, 95), security=rnd.choice(["WPA2", "WPA2 WPA3", "WPA3", "otwarta"]),
                               rate=f"{rnd.choice([54, 130, 270, 540, 866, 1201])} Mbit/s",
                               in_use=(i == 0), bandwidth=bw))

    def snapshot(self):
        for a in self.aps:
            a.signal = max(5, min(99, a.signal + random.randint(-4, 4)))
        return [AP(**a.__dict__) for a in self.aps if random.random() > 0.04]


# --- raport w konsoli ----------------------------------------------------------------

def font_in_fontconfig(family="JetBrains Mono", which=shutil.which, run=_run_quiet):
    if not which("fc-list"):
        return True                      # nie da się sprawdzić – nie zgłaszaj
    code, out = run(["fc-list", ":", "family"])
    return code != 0 or family.lower() in out.lower()


def console_lang():
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return lang_from_locale(v)
    return "en"


def console_report(items, cmds, notes, stream=None):
    """Wypisuje brakujące elementy i gotowe polecenia w terminalu. Zwraca liczbę braków."""
    stream = stream or sys.stderr
    color = hasattr(stream, "isatty") and stream.isatty() and not os.environ.get("NO_COLOR")

    def c(code, text):
        return f"\033[{code}m{text}\033[0m" if color else text
    missing = [i for i in items if not i["ok"]]
    if not missing:
        print(c("32", "✔ RADAR//WIFI: ") + _("wszystkie zależności na miejscu."), file=stream)
        return 0
    req = [i for i in missing if i["required"]]
    print("", file=stream)
    print(c("1;35", "▚▞ RADAR//WIFI · " + _("DIAGNOSTYKA SYSTEMU")), file=stream)
    print(c("35", "─" * 64), file=stream)
    for i in missing:
        tag = c("1;31", "✕ " + _("WYMAGANE")) if i["required"] else c("33", "○ " + _("OPCJONALNE"))
        print(f"  {tag:<24} {c('1', i['name'])} – {i['what']}", file=stream)
    if cmds:
        print("", file=stream)
        print(c("1;36", _("Skopiuj i wklej w terminalu:")), file=stream)
        for cmd in cmds:
            print("    " + c("1;32", cmd), file=stream)
    for n in notes:
        print(c("2", "  · " + n), file=stream)
    if req:
        print(c("1;31", "  " + _("Bez elementów WYMAGANYCH program nie zadziała poprawnie.")), file=stream)
    print(c("35", "─" * 64), file=stream)
    print("", file=stream)
    return len(missing)


def preflight_without_qt():
    """Uruchamiane, gdy nie ma PySide6: jedyne, co możemy zrobić, to raport w konsoli."""
    global LANG
    LANG = console_lang()
    items = check_dependencies("--demo" in sys.argv, has_sound=False, has_font=font_in_fontconfig(),
                               has_pyside=False)
    cmds, notes = install_commands(items)
    console_report(items, cmds, notes)
    sys.exit(1)


try:
    import PySide6  # noqa: F401  – sprawdzenie przed właściwym importem
except ImportError:
    preflight_without_qt()

# ----------------------------------------------------------------------------
#  GUI (Qt / PySide6)
# ----------------------------------------------------------------------------

from PySide6.QtCore import (QLocale, QObject, QPointF, QProcess, QProcessEnvironment, QRect, QRectF, QSize,
                            QSettings, Qt, QThread, QTimer, QUrl, Signal)
from PySide6.QtGui import (QActionGroup, QBrush, QColor, QConicalGradient, QFont, QFontDatabase, QIcon, QImage, QLinearGradient, QPainter,
                           QPainterPath, QPalette, QPen, QPixmap, QRadialGradient)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QPlainTextEdit,
                               QPushButton, QSizePolicy, QSpinBox, QSplitter, QStyle, QTabBar,
                               QStyledItemDelegate, QTableWidget, QTableWidgetItem,
                               QTabWidget, QTextBrowser, QToolTip, QVBoxLayout, QWidget)

try:                                   # dźwięk jest opcjonalny (pakiet qt6-multimedia)
    from PySide6.QtMultimedia import QSoundEffect
except Exception:
    QSoundEffect = None

# --- motywy ---------------------------------------------------------------------
# Kod jest napisany w kolorach motywu CYBERPUNK. Kolory neutralne (tła, ramki, tekst) podmienia
# funkcja themed(), a akcenty (C_CYAN itd.) są przepinane w apply_theme(). Kolory znaczeniowe
# (H_GREEN = dobrze, H_MAGENTA = źle…) są wspólne dla wszystkich motywów.
NEUTRAL_KEYS = {"#07060d": "bg", "#0d0a1c": "raised", "#0a0816": "base", "#0e0b1e": "alt", "#110d24": "header",
                "#2a2350": "border", "#1f1a3a": "grid", "#1a1630": "seg", "#120f24": "cell", "#141029": "rowline",
                "#3a3560": "disabled", "#6b6890": "dim", "#d6d4f0": "text"}
THEMES = {
    "cyberpunk": dict(name="CYBERPUNK", bg="#07060d", raised="#0d0a1c", base="#0a0816", alt="#0e0b1e",
                      header="#110d24", border="#2a2350", grid="#1f1a3a", seg="#1a1630", cell="#120f24",
                      rowline="#141029", disabled="#3a3560", dim="#6b6890", text="#d6d4f0",
                      a1="#00f0ff", a2="#ff2a6d", a3="#f9f002", a4="#05ffa1", a5="#ff9e00", a6="#b967ff",
                      neon=["#00f0ff", "#ff2a6d", "#f9f002", "#05ffa1", "#b967ff", "#ff9e00", "#ff6ad5", "#2d7bff",
                            "#c6ff00", "#7afcff", "#fe53bb", "#ff3864"]),
    "nightcity": dict(name="NEON CITY", bg="#0a0a05", raised="#14130a", base="#0e0d07", alt="#13120a",
                      header="#1a180c", border="#3b3716", grid="#2a2712", seg="#24210f", cell="#1a180c",
                      rowline="#1c1a0d", disabled="#4a4520", dim="#8c8455", text="#f2eed2",
                      a1="#fcee0a", a2="#00e5ff", a3="#ff3b3b", a4="#7dff6a", a5="#ff9e00", a6="#ff5ac8",
                      neon=["#fcee0a", "#00e5ff", "#ff3b3b", "#7dff6a", "#ff9e00", "#ff5ac8", "#ffffff", "#c9b800",
                            "#00a2ff", "#ff7a00", "#b8ff00", "#ff2e88"]),
    "matrix": dict(name="MATRIX", bg="#010802", raised="#04120a", base="#030d06", alt="#05140a",
                   header="#06180c", border="#0f3a1c", grid="#0b2a14", seg="#0b2212", cell="#071a0d",
                   rowline="#08190d", disabled="#1d4a2a", dim="#3f8a55", text="#c4ffd2",
                   a1="#00ff66", a2="#b4ff3a", a3="#e8ffe8", a4="#00ff66", a5="#9dff00", a6="#3dffb4",
                   neon=["#00ff66", "#b4ff3a", "#e8ffe8", "#3dffb4", "#7dff9e", "#00c853", "#c6ff00", "#00ffa8",
                         "#59ff59", "#a8ffcf", "#2bd96b", "#d4ff6a"]),
    "synthwave": dict(name="SYNTHWAVE", bg="#0d0221", raised="#1a0533", base="#12032a", alt="#170530",
                      header="#1f063d", border="#3d1466", grid="#2b0f4d", seg="#26093f", cell="#1d0636",
                      rowline="#20073a", disabled="#4d2a73", dim="#9b78c4", text="#f8e9ff",
                      a1="#ff6ec7", a2="#2de2e6", a3="#ffb86c", a4="#72f1b8", a5="#fe4450", a6="#b967ff",
                      neon=["#ff6ec7", "#2de2e6", "#ffb86c", "#72f1b8", "#b967ff", "#fe4450", "#f9c80e", "#ff8bd1",
                            "#00b3ff", "#ff2a9d", "#9effef", "#ffd319"]),
    "bladerunner": dict(name="AMBER NOIR", bg="#0b0705", raised="#1a0f08", base="#120b06", alt="#170e07",
                        header="#1f130a", border="#47280f", grid="#33200f", seg="#2a1a0c", cell="#1f140a",
                        rowline="#21150b", disabled="#5a3a1c", dim="#a3825f", text="#ffeedd",
                        a1="#ff8c1a", a2="#1ad1c4", a3="#ffd166", a4="#9be564", a5="#ff4d2e", a6="#e86fff",
                        neon=["#ff8c1a", "#1ad1c4", "#ffd166", "#9be564", "#ff4d2e", "#e86fff", "#6fd3ff", "#ffb347",
                              "#00a896", "#ff6f59", "#c0f5fa", "#f4a261"]),
}
THEME = "cyberpunk"
_THEME_RE = re.compile("|".join(re.escape(k) for k in NEUTRAL_KEYS))
_THEME_MAP = {}


def themed(s):
    """Podmienia kolory neutralne motywu CYBERPUNK na kolory bieżącego motywu."""
    if not _THEME_MAP or not isinstance(s, str):
        return s
    return _THEME_RE.sub(lambda m: _THEME_MAP[m.group(0)], s)


def apply_theme(key):
    global THEME, C_CYAN, C_MAGENTA, C_YELLOW, C_GREEN, C_ORANGE, C_VIOLET, BG, BG_TOP, PANEL, GRID, AXIS_TXT, TXT
    global CYAN, MAGENTA, YELLOW, NEON, H_DIM, H_TXT, WF_STOPS, WF_LUT, WF_BG, _THEME_MAP
    THEME = key if key in THEMES else "cyberpunk"
    t = THEMES[THEME]
    _THEME_MAP = {} if THEME == "cyberpunk" else {k: t[v] for k, v in NEUTRAL_KEYS.items()}
    C_CYAN, C_MAGENTA, C_YELLOW, C_GREEN, C_ORANGE, C_VIOLET = t["a1"], t["a2"], t["a3"], t["a4"], t["a5"], t["a6"]
    BG, BG_TOP, PANEL, GRID = QColor(t["bg"]), QColor(t["raised"]), QColor(t["base"]), QColor(t["grid"])
    AXIS_TXT, TXT = QColor(t["dim"]), QColor(t["text"])
    CYAN, MAGENTA, YELLOW = QColor(C_CYAN), QColor(C_MAGENTA), QColor(C_YELLOW)
    NEON = list(t["neon"])
    H_DIM, H_TXT = t["dim"], t["text"]
    if THEME == "cyberpunk":
        WF_STOPS = list(WF_STOPS_DEFAULT)
    else:
        def rgb(h):
            return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))
        bgc = rgb(t["raised"])
        WF_STOPS = [(0.0, bgc), (0.3, tuple(int(c * 0.45) for c in rgb(t["a2"]))), (0.55, rgb(t["a2"])),
                    (0.75, rgb(t["a1"])), (0.92, rgb(t["a3"])), (1.0, (255, 255, 235))]
    WF_LUT = [0xFF000000 | (r << 16) | (g << 8) | b for r, g, b in (_lerp_rgb(WF_STOPS, i / 255) for i in range(256))]
    WF_BG = 0xFF000000 | int(t["bg"][1:], 16)


MONO = ["JetBrains Mono", "Fira Code", "Hack", "Source Code Pro", "Cascadia Mono", "Consolas",
        "DejaVu Sans Mono", "Monospace"]
apply_theme("cyberpunk")


def ap_color(bssid):
    h = int(hashlib.md5(bssid.encode()).hexdigest()[:6], 16)
    return QColor(NEON[h % len(NEON)])


def signal_color(pct):
    if pct >= 70:
        return QColor(H_CYAN)
    if pct >= 50:
        return QColor(H_GREEN)
    if pct >= 30:
        return QColor(H_YELLOW)
    return QColor(H_MAGENTA)


def small_font(pt=8, bold=False):
    f = QFont()
    f.setFamilies(MONO)
    f.setStyleHint(QFont.Monospace)
    f.setPointSizeF(pt)
    f.setBold(bold)
    return f


def alpha(col, a):
    c = QColor(col)
    c.setAlpha(a)
    return c


def glow_path(p, path, col, width=1.8, strong=False):
    """Linia z neonową poświatą (kilka coraz cieńszych, coraz mniej przezroczystych pociągnięć)."""
    p.setBrush(Qt.NoBrush)
    layers = ((width + 10, 16), (width + 5, 40), (width + 2, 90)) if strong else ((width + 6, 18), (width + 3, 45))
    for w, a in layers:
        p.setPen(QPen(alpha(col, a), w, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(path)
    p.setPen(QPen(col, width, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPath(path)


def paint_background(p, rect):
    g = QLinearGradient(0, rect.top(), 0, rect.bottom())
    g.setColorAt(0, BG_TOP)
    g.setColorAt(1, BG)
    p.fillRect(rect, g)


def paint_scanlines(p, rect):
    p.setPen(QPen(QColor(255, 255, 255, 7), 1))
    y = rect.top()
    while y < rect.bottom():
        p.drawLine(QPointF(rect.left(), y), QPointF(rect.right(), y))
        y += 3


def paint_hud(p, rect, title, accent=None, tag=None):
    """Narożniki w stylu HUD + etykieta sekcji."""
    accent = CYAN if accent is None else accent
    tag = MAGENTA if tag is None else tag
    L, T, R, B, s = rect.left(), rect.top(), rect.right(), rect.bottom(), 14
    p.setPen(QPen(accent, 2))
    for x, y, dx, dy in ((L, T, 1, 1), (R, T, -1, 1), (L, B, 1, -1), (R, B, -1, -1)):
        p.drawLine(QPointF(x, y), QPointF(x + dx * s, y))
        p.drawLine(QPointF(x, y), QPointF(x, y + dy * s))
    if title:
        p.setFont(small_font(8, True))
        tw = p.fontMetrics().horizontalAdvance(title)
        r = QRectF(L + s + 6, T - 8, tw + 14, 16)
        p.fillRect(r, BG)
        p.setPen(QPen(tag, 1))
        p.setBrush(Qt.NoBrush)              # bez tego drawRect() wypełniał etykietę pędzlem z poprzedniego rysowania
        p.drawRect(r)
        p.drawText(r, Qt.AlignCenter, title)


# --- skaner nmcli -------------------------------------------------------------

class NmcliScanner(QObject):
    result = Signal(list)
    error = Signal(str)
    BASE = "IN-USE,BSSID,SSID,CHAN,FREQ,RATE,SIGNAL,SECURITY"

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proc = None
        self.use_bw = True          # BANDWIDTH jest dostępne od NetworkManager 1.46
        self.rescan = True

    def busy(self):
        return self.proc is not None

    def scan(self):
        if not self.proc:
            self._start(self.rescan)

    def _start(self, rescan):
        self._rescan_now = rescan
        p = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("LC_ALL", "C")
        p.setProcessEnvironment(env)
        p.finished.connect(self._done)
        p.errorOccurred.connect(self._failed)
        fields = self.BASE + (",BANDWIDTH" if self.use_bw else "")
        self.proc = p
        p.start("nmcli", ["-t", "-e", "yes", "-f", fields, "device", "wifi", "list",
                          "--rescan", "yes" if rescan else "no"])

    def _failed(self, err):
        if err == QProcess.ProcessError.FailedToStart:
            self.proc = None
            self.error.emit(_("Nie znaleziono programu nmcli. Zainstaluj: sudo pacman -S networkmanager"))

    def _done(self, code, _status):
        p = self.proc
        if p is None:
            return
        out = bytes(p.readAllStandardOutput()).decode("utf-8", "replace")
        err = bytes(p.readAllStandardError()).decode("utf-8", "replace")
        p.deleteLater()
        self.proc = None
        if code != 0:
            if self.use_bw and "field" in err.lower():
                self.use_bw = False
                return self._start(self._rescan_now)
            if self._rescan_now:            # np. zbyt częste skanowanie – użyj ostatnich wyników
                return self._start(False)
            return self.error.emit(err.strip() or _("nmcli zakończył się kodem {code}", code=code))
        self.result.emit(parse_nmcli(out, self.use_bw))


class DemoScanner(QObject):
    result = Signal(list)
    error = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.src = DemoSource()

    def busy(self):
        return False

    def scan(self):
        QTimer.singleShot(150, lambda: self.result.emit(self.src.snapshot()))


# --- wspólna baza wykresów pasma ---------------------------------------------

class BandPlot(QWidget):
    clicked = Signal(str)
    ML, MR, MT, MB = 56, 16, 30, 30

    def __init__(self, band, parent=None):
        super().__init__(parent)
        self.band = band
        self.cfg = BANDS[band]
        self.aps = []
        self.selected = None
        self.setMouseTracking(True)

    def set_data(self, aps, selected):
        self.aps = aps
        self.selected = selected
        self.update()

    def fx(self, f):
        w = self.width() - self.ML - self.MR
        return self.ML + (f - self.cfg["fmin"]) / (self.cfg["fmax"] - self.cfg["fmin"]) * w

    def draw_channel_axis(self, p, y):
        p.setFont(small_font(8))
        fm = p.fontMetrics()
        used = {a.channel for a in self.aps}
        chans = self.cfg["channels"]
        order = sorted(range(len(chans)), key=lambda i: (chans[i] not in used, i))
        placed = []
        for i in order:
            c = chans[i]
            x = self.fx(ch_freq(self.band, c))
            t = str(c)
            tw = fm.horizontalAdvance(t)
            r = QRectF(x - tw / 2 - 3, y, tw + 6, fm.height())
            if any(r.intersects(o) for o in placed):
                continue
            placed.append(r)
            p.setPen(TXT if c in used else AXIS_TXT)
            p.drawText(r, Qt.AlignCenter, t)


# --- wykres widma ------------------------------------------------------------

class SpectrumView(BandPlot):
    def __init__(self, band, parent=None):
        super().__init__(band, parent)
        self.setMinimumHeight(240)
        self._cache = None

    def set_data(self, aps, selected):
        self._cache = None
        super().set_data(aps, selected)

    def resizeEvent(self, e):
        self._cache = None
        super().resizeEvent(e)

    def fy(self, dbm):
        b = self.height() - self.MB
        return b - (dbm - DBM_MIN) / (DBM_MAX - DBM_MIN) * (b - self.MT)

    def shape(self, a):
        xl = self.fx(a.center_freq - a.bandwidth / 2)
        xr = self.fx(a.center_freq + a.bandwidth / 2)
        yb = self.fy(DBM_MIN)
        yt = self.fy(max(DBM_MIN, min(DBM_MAX, a.dbm)))
        return xl, xr, yb, yt

    def paintEvent(self, _e):
        dpr = self.devicePixelRatioF()
        if self._cache is None or self._cache.size() != self.size() * dpr:
            pm = QPixmap(self.size() * dpr)
            pm.setDevicePixelRatio(dpr)
            cp = QPainter(pm)
            self.paint_static(cp)
            cp.end()
            self._cache = pm
        p = QPainter(self)
        p.drawPixmap(0, 0, self._cache)
        self.paint_sweep(p)
        p.end()

    def paint_sweep(self, p):
        """Animowana wiązka radaru przesuwająca się po widmie."""
        L, T = self.ML, self.MT
        R, B = self.width() - self.MR, self.height() - self.MB
        x = L + (time.monotonic() % 4.0) / 4.0 * (R - L)
        tail = 90
        g = QLinearGradient(x - tail, 0, x, 0)
        g.setColorAt(0, alpha(CYAN, 0))
        g.setColorAt(1, alpha(CYAN, 38))
        p.fillRect(QRectF(max(L, x - tail), T, min(tail, x - L), B - T), g)
        p.setPen(QPen(alpha(CYAN, 60), 5))
        p.drawLine(QPointF(x, T), QPointF(x, B))
        p.setPen(QPen(alpha(CYAN, 200), 1.2))
        p.drawLine(QPointF(x, T), QPointF(x, B))

    def paint_static(self, p):
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T = self.ML, self.MT
        R, B = self.width() - self.MR, self.height() - self.MB

        if self.band == "5":   # zakres DFS
            x1, x2 = self.fx(5250), self.fx(5730)
            p.fillRect(QRectF(x1, T, x2 - x1, B - T), alpha(MAGENTA, 12))
            p.setPen(alpha(MAGENTA, 160))
            p.setFont(small_font(8))
            p.drawText(QRectF(x1, T - 18, x2 - x1, 14), Qt.AlignCenter, _("⚠ DFS // STREFA RADARÓW"))

        p.setFont(small_font(8))
        for d in range(DBM_MIN, DBM_MAX + 1, 10):
            y = self.fy(d)
            p.setPen(QPen(GRID, 1))
            p.drawLine(QPointF(L, y), QPointF(R, y))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(0, y - 8, L - 8, 16), Qt.AlignRight | Qt.AlignVCenter, str(d))
        p.setPen(alpha(CYAN, 150))
        p.drawText(QRectF(4, 2, 60, 14), Qt.AlignLeft, "dBm")

        pen = QPen(GRID, 1, Qt.DotLine)
        for c in self.cfg["channels"]:
            x = self.fx(ch_freq(self.band, c))
            p.setPen(pen)
            p.drawLine(QPointF(x, T), QPointF(x, B))
        self.draw_channel_axis(p, B + 6)

        if not self.aps:
            p.setPen(alpha(MAGENTA, 200))
            p.setFont(small_font(12, True))
            p.drawText(QRectF(L, T, R - L, B - T), Qt.AlignCenter, _("[ BRAK SYGNAŁÓW W TYM PAŚMIE ]"))
        else:
            p.save()
            p.setClipRect(QRectF(L, 0, R - L, B + 1))
            ordered = sorted(self.aps, key=lambda a: a.dbm)
            for a in ordered:
                xl, xr, yb, yt = self.shape(a)
                w = xr - xl
                yc = yb + (yt - yb) * 4 / 3          # punkt kontrolny -> wierzchołek dokładnie w yt
                path = QPainterPath(QPointF(xl, yb))
                path.cubicTo(QPointF(xl + w * 0.12, yc), QPointF(xr - w * 0.12, yc), QPointF(xr, yb))
                col = ap_color(a.bssid)
                sel = a.bssid == self.selected
                g = QLinearGradient(0, yt, 0, yb)
                g.setColorAt(0, alpha(col, 120 if sel else 60))
                g.setColorAt(1, alpha(col, 0))
                p.fillPath(path, g)
                glow_path(p, path, col, 2.6 if sel else 1.6, strong=sel or a.in_use)

            # podpisy (od najsilniejszych, żeby miały najlepsze miejsca)
            p.setFont(small_font(9, bold=True))
            fm = p.fontMetrics()
            placed = []
            for a in reversed(ordered):
                xl, xr, yb, yt = self.shape(a)
                label = ("◆ " if a.in_use else "") + a.name
                tw = fm.horizontalAdvance(label)
                r = QRectF((xl + xr) / 2 - tw / 2, yt - fm.height() - 4, tw, fm.height())
                for _try in range(8):
                    if not any(r.intersects(o) for o in placed):
                        break
                    r.translate(0, -fm.height())
                if r.top() < 0:
                    continue
                placed.append(r)
                col = ap_color(a.bssid)
                p.setPen(alpha(col, 70))           # delikatna poświata tekstu
                p.drawText(r.translated(0, 1), Qt.AlignCenter, label)
                p.setPen(col)
                p.drawText(r, Qt.AlignCenter, label)
            p.restore()

        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8),
                  _("// SPEKTRUM {band}", band=BANDS[self.band]['title'].upper()))

    def ap_at(self, pos):
        best, best_d = None, 1e9
        for a in self.aps:
            xl, xr, yb, yt = self.shape(a)
            if xl <= pos.x() <= xr and yt - 12 <= pos.y() <= yb:
                d = abs(pos.y() - yt)
                if d < best_d:
                    best, best_d = a, d
        return best

    def mousePressEvent(self, e):
        a = self.ap_at(e.position())
        self.clicked.emit(a.bssid if a else "")

    def mouseMoveEvent(self, e):
        a = self.ap_at(e.position())
        if a:
            QToolTip.showText(e.globalPosition().toPoint(),
                              f"<b style='color:{C_MAGENTA}'>{a.name}</b><br>{a.bssid}"
                              f"<br>CH {a.channel} · {a.freq} MHz · {a.bandwidth} MHz"
                              f"<br>{_('SYGNAŁ')} {a.signal}% (≈{a.dbm:.0f} dBm)<br>{sec_label(a)}", self)
        else:
            QToolTip.hideText()


# --- zajętość kanałów --------------------------------------------------------

class ChannelLoadView(BandPlot):
    MT, MB = 26, 22

    def __init__(self, band, parent=None):
        super().__init__(band, parent)
        self.setMinimumHeight(120)
        self.setMaximumHeight(180)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.fillRect(self.rect(), PANEL)
        T, B = self.MT, self.height() - self.MB
        L, R = self.ML, self.width() - self.MR
        chans = self.cfg["channels"]
        loads = {c: channel_load(self.band, self.aps, c) for c in chans}
        maxc = max([3] + [v[0] for v in loads.values()])
        step = abs(self.fx(ch_freq(self.band, chans[1])) - self.fx(ch_freq(self.band, chans[0]))) if len(chans) > 1 else 20
        bw = max(4.0, min(step * 0.7, 26))

        p.setPen(QPen(GRID, 1))
        p.drawLine(QPointF(L, B), QPointF(R, B))
        p.setFont(small_font(8))
        for c in chans:
            cnt, score = loads[c]
            x = self.fx(ch_freq(self.band, c))
            if cnt == 0:
                p.setPen(Qt.NoPen)
                p.setBrush(GRID)
                p.drawRect(QRectF(x - bw / 2, B - 3, bw, 3))
                continue
            db = 10 * math.log10(score)
            col = QColor(H_MAGENTA if db >= -55 else H_ORANGE if db >= -67 else H_YELLOW if db >= -80 else H_GREEN)
            h = (B - T - 16) * cnt / maxc
            r = QRectF(x - bw / 2, B - h, bw, h)
            g = QLinearGradient(0, r.top(), 0, r.bottom())
            g.setColorAt(0, alpha(col, 230))
            g.setColorAt(1, alpha(col, 50))
            p.setPen(QPen(alpha(col, 50), 6))
            p.setBrush(Qt.NoBrush)
            p.drawRect(r)
            p.setPen(QPen(col, 1))
            p.setBrush(g)
            p.drawRect(r)
            p.setPen(col)
            p.drawText(QRectF(x - 15, B - h - 15, 30, 13), Qt.AlignCenter, str(cnt))
        self.draw_channel_axis(p, B + 4)
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8),
                  _("// OBCIĄŻENIE KANAŁÓW  ·  liczba sieci · kolor = zakłócenia"), accent=MAGENTA, tag=CYAN)
        p.end()


# --- tabela sieci ------------------------------------------------------------

class SortItem(QTableWidgetItem):
    def __init__(self, text, key):
        super().__init__(text)
        self.key = key

    def __lt__(self, other):
        try:
            return self.key < other.key
        except (AttributeError, TypeError):
            return super().__lt__(other)


class SignalDelegate(QStyledItemDelegate):
    def paint(self, p, opt, idx):
        pct = idx.data(Qt.UserRole)
        if pct is None:
            return super().paint(p, opt, idx)
        p.save()
        p.setRenderHint(QPainter.Antialiasing)
        if opt.state & QStyle.State_Selected:
            p.fillRect(opt.rect, alpha(MAGENTA, 70))
        # pasek segmentowy jak w starym wzmacniaczu / HUD-zie
        r = QRectF(opt.rect.adjusted(6, 8, -48, -8))
        n, gap = 12, 2
        sw = (r.width() - gap * (n - 1)) / n
        lit = round(pct / 100 * n)
        col = signal_color(pct)
        for i in range(n):
            seg = QRectF(r.x() + i * (sw + gap), r.y(), sw, r.height())
            p.fillRect(seg, col if i < lit else QColor(themed("#1a1630")))
        p.setFont(small_font(9, True))
        p.setPen(col)
        p.drawText(opt.rect.adjusted(0, 0, -6, 0), Qt.AlignRight | Qt.AlignVCenter, f"{pct}%")
        p.restore()


class APTable(QTableWidget):
    selected_bssid = Signal(str)
    COLS = ["SIEĆ // SSID", "BSSID", "CH", "FREQ", "SZER.", "SYGNAŁ", "dBm", "ZABEZP.", "PRĘDKOŚĆ"]

    def __init__(self, parent=None):
        super().__init__(0, len(self.COLS), parent)
        self.setHorizontalHeaderLabels([_(c) for c in self.COLS])
        self.verticalHeader().hide()
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setItemDelegateForColumn(5, SignalDelegate(self))
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        h = self.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.ResizeToContents)
        h.setSectionResizeMode(0, QHeaderView.Stretch)
        h.setSectionResizeMode(5, QHeaderView.Fixed)
        self.setColumnWidth(5, 190)
        self.sortByColumn(5, Qt.DescendingOrder)
        self.itemSelectionChanged.connect(self._sel)

    def _sel(self):
        rows = self.selectionModel().selectedRows()
        self.selected_bssid.emit(self.item(rows[0].row(), 1).text() if rows else "")

    def set_data(self, aps, selected):
        self.blockSignals(True)
        self.setSortingEnabled(False)
        self.setRowCount(len(aps))
        for r, a in enumerate(aps):
            pm = QPixmap(12, 12)
            pm.fill(ap_color(a.bssid))
            name = SortItem(("◆ " if a.in_use else "") + a.name, a.name.lower())
            name.setIcon(QIcon(pm))
            if a.in_use:
                f = name.font()
                f.setBold(True)
                name.setFont(f)
                name.setToolTip(_("POŁĄCZONO"))
                name.setForeground(QBrush(MAGENTA))
            sig = SortItem("", a.signal)
            sig.setData(Qt.UserRole, a.signal)
            items = [name, SortItem(a.bssid, a.bssid), SortItem(str(a.channel), a.channel),
                     SortItem(f"{a.freq} MHz", a.freq), SortItem(f"{a.bandwidth} MHz", a.bandwidth),
                     sig, SortItem(f"{a.dbm:.0f}", a.dbm), SortItem(sec_label(a), a.security),
                     SortItem(a.rate, _int(a.rate))]
            items[1].setForeground(QBrush(AXIS_TXT))
            items[2].setForeground(QBrush(YELLOW))
            for c, it in enumerate(items):
                if c in (2, 3, 4, 6):
                    it.setTextAlignment(Qt.AlignCenter)
                self.setItem(r, c, it)
        self.setSortingEnabled(True)
        self.clearSelection()
        for r in range(self.rowCount()):
            if self.item(r, 1).text() == selected:
                self.selectRow(r)
                break
        self.blockSignals(False)


# --- zakładka pasma ----------------------------------------------------------

class BandTab(QWidget):
    selected = Signal(str)

    def __init__(self, band, parent=None):
        super().__init__(parent)
        self.band = band
        self.info = QLabel()
        self.info.setTextFormat(Qt.RichText)
        self.info.setWordWrap(True)          # długie zalecenie (np. z DFS) zawija się zamiast poszerzać okno
        self.info.setStyleSheet(themed(f"padding: 7px 12px; font-size: 12px; background: #0d0a1c;"
                                f"border-left: 3px solid {C_MAGENTA}; color: #d6d4f0;"))
        self.spectrum = SpectrumView(band)
        self.load = ChannelLoadView(band)
        self.table = APTable()
        split = QSplitter(Qt.Vertical)
        top = QWidget()
        tl = QVBoxLayout(top)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(0)
        tl.addWidget(self.spectrum, 3)
        tl.addWidget(self.load, 1)
        split.addWidget(top)
        split.addWidget(self.table)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 4, 6, 6)
        lay.addWidget(self.info)
        lay.addWidget(split, 1)
        self.spectrum.clicked.connect(self.selected)
        self.table.selected_bssid.connect(self.selected)

    def set_data(self, aps, selected):
        self.spectrum.set_data(aps, selected)
        self.load.set_data(aps, selected)
        self.table.set_data(aps, selected)
        if aps:
            mine = [a for a in aps if a.in_use]
            txt = _("▸ WĘZŁY W ZASIĘGU: <b>{n}</b> &nbsp;//&nbsp; ", n=len(aps)) + recommend(self.band, aps)
            if mine:
                m = mine[0]
                c, s = channel_load(self.band, [a for a in aps if a.bssid != m.bssid], m.channel)
                txt += _("<br>▸ TWOJA SIEĆ <b>{ssid}</b>: kanał {ch}, sygnał {pct}% – inne sieci na tym kanale: {n}",
                         ssid=m.name, ch=m.channel, pct=m.signal, n=c)
            hl = f"<span style='color:{C_CYAN}; font-weight:bold'>"
            self.info.setText(themed(txt.replace("<b>", hl).replace("</b>", "</span>")))
        else:
            self.info.setText(themed(f"<span style='color:{C_MAGENTA}'>{_('▸ BRAK SIECI W TYM PAŚMIE')}</span>"
                              + _(" (albo karta Wi-Fi go nie obsługuje)")))


# --- historia sygnału --------------------------------------------------------

class HistoryView(QWidget):
    ML, MR, MT, MB = 56, 170, 24, 28

    def __init__(self, parent=None):
        super().__init__(parent)
        self.hist = {}          # bssid -> deque[(t, dbm)]
        self.meta = {}          # bssid -> (name, band, in_use)
        self.band = None
        self.window = 300
        self.selected = None

    def add(self, aps, t):
        for a in aps:
            self.hist.setdefault(a.bssid, deque(maxlen=2000)).append((t, a.dbm))
            self.meta[a.bssid] = (a.name, a.band, a.in_use)
        for k in list(self.hist):
            dq = self.hist[k]
            while dq and t - dq[0][0] > 3600:
                dq.popleft()
            if not dq:
                del self.hist[k]
                del self.meta[k]
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T = self.ML, self.MT
        R, B = self.width() - self.MR, self.height() - self.MB
        now = time.monotonic()

        def fx(t):
            return R - (now - t) / self.window * (R - L)

        def fy(d):
            return B - (max(DBM_MIN, min(DBM_MAX, d)) - DBM_MIN) / (DBM_MAX - DBM_MIN) * (B - T)

        p.setFont(small_font(8))
        for d in range(DBM_MIN, DBM_MAX + 1, 10):
            p.setPen(QPen(GRID, 1))
            p.drawLine(QPointF(L, fy(d)), QPointF(R, fy(d)))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(0, fy(d) - 8, L - 8, 16), Qt.AlignRight | Qt.AlignVCenter, str(d))
        step = 60 if self.window <= 300 else 300
        for s in range(0, self.window + 1, step):
            x = R - s / self.window * (R - L)
            p.setPen(QPen(GRID, 1, Qt.DotLine))
            p.drawLine(QPointF(x, T), QPointF(x, B))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(x - 30, B + 6, 60, 14), Qt.AlignCenter, "T-0" if s == 0 else f"T-{s // 60}m")

        ends = []
        p.save()
        p.setClipRect(QRectF(L, T - 2, R - L, B - T + 4))
        for bssid, dq in self.hist.items():
            name, band, in_use = self.meta[bssid]
            if self.band and band != self.band:
                continue
            pts = [(fx(t), fy(d)) for t, d in dq if now - t <= self.window + 10]
            if not pts:
                continue
            col = ap_color(bssid)
            sel = bssid == self.selected
            path = QPainterPath(QPointF(*pts[0]))
            for x, y in pts[1:]:
                path.lineTo(x, y)
            glow_path(p, path, col, 2.6 if sel else 1.4, strong=sel)
            if now - dq[-1][0] < 30:
                ends.append((pts[-1][1], ("◆ " if in_use else "") + name, col))
        p.restore()
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8), _("// HISTORIA SYGNAŁU  ·  dBm"))

        p.setFont(small_font(8, bold=True))
        fh = p.fontMetrics().height()
        last = -1e9
        for y, name, col in sorted(ends, key=lambda e: (e[0], e[1])):
            y = max(y, last + fh)
            last = y
            p.setPen(col)
            p.drawText(QRectF(R + 8, y - fh / 2, self.MR - 10, fh), Qt.AlignLeft | Qt.AlignVCenter,
                       p.fontMetrics().elidedText(name, Qt.ElideRight, self.MR - 12))


class HistoryTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.view = HistoryView()
        self.band = QComboBox()
        for label, val in [(_("WSZYSTKIE"), None), ("2.4 GHZ", "2.4"), ("5 GHZ", "5"), ("6 GHZ", "6")]:
            self.band.addItem(label, val)
        self.win = QComboBox()
        for label, val in [("1 min", 60), ("5 min", 300), ("15 min", 900), ("60 min", 3600)]:
            self.win.addItem(label, val)
        self.win.setCurrentIndex(1)
        self.band.currentIndexChanged.connect(self._opts)
        self.win.currentIndexChanged.connect(self._opts)
        bar = QHBoxLayout()
        bar.addWidget(QLabel(_("PASMO")))
        bar.addWidget(self.band)
        bar.addSpacing(16)
        bar.addWidget(QLabel(_("OKNO")))
        bar.addWidget(self.win)
        bar.addStretch(1)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(bar)
        lay.addWidget(self.view, 1)

    def _opts(self):
        self.view.band = self.band.currentData()
        self.view.window = self.win.currentData()
        self.view.update()


# --- zakładka diagnozy -------------------------------------------------------

class ChannelMapView(QWidget):
    """Mapa ciepła: wszystkie kanały wszystkich pasm w jednym widoku."""
    LBL, MT, ROW, GAP = 78, 26, 46, 26

    def __init__(self, parent=None):
        super().__init__(parent)
        self.res = None
        self.cells = []          # (QRectF, band, row)
        self.setMouseTracking(True)
        self.setMinimumHeight(self.MT + 3 * (self.ROW + self.GAP) + 10)

    def set_result(self, res):
        self.res = res
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        self.cells = []
        if not self.res:
            return
        W = self.width() - 16
        y = self.MT + 6
        for b in ("2.4", "5", "6"):
            info = self.res["bands"].get(b, {})
            rows = info.get("rows") or [dict(ch=c, overlap=0, score=0, own=False, rec=False, dfs=False, primary=[])
                                        for c in BANDS[b]["channels"]]
            p.setFont(small_font(10, True))
            p.setPen(CYAN)
            p.drawText(QRectF(8, y, self.LBL - 10, self.ROW), Qt.AlignLeft | Qt.AlignVCenter,
                       BANDS[b]["title"].upper())
            n = len(rows)
            cw = (W - self.LBL) / n
            for i, r in enumerate(rows):
                rect = QRectF(self.LBL + i * cw + 1, y, cw - 2, self.ROW)
                self.cells.append((rect, b, r))
                lab, col, lvl = rate(r["score"])
                c = QColor(col)
                if r["overlap"] == 0:
                    p.fillRect(rect, QColor(themed("#120f24")))
                else:
                    p.fillRect(rect, alpha(c, 55 + lvl * 35))
                if r["dfs"]:
                    p.fillRect(QRectF(rect.left(), rect.bottom() - 3, rect.width(), 3), alpha(MAGENTA, 90))
                if r["own"]:
                    p.setPen(QPen(MAGENTA, 2))
                    p.setBrush(Qt.NoBrush)
                    p.drawRect(rect.adjusted(1, 1, -1, -1))
                if r["rec"]:
                    p.setPen(QPen(alpha(CYAN, 70), 5))
                    p.drawLine(QPointF(rect.left(), rect.top() - 4), QPointF(rect.right(), rect.top() - 4))
                    p.setPen(QPen(CYAN, 2))
                    p.drawLine(QPointF(rect.left(), rect.top() - 4), QPointF(rect.right(), rect.top() - 4))
                if cw >= 18:
                    p.setFont(small_font(7 if cw < 26 else 8))
                    p.setPen(TXT if r["overlap"] else AXIS_TXT)
                    p.drawText(QRectF(rect.left(), rect.top() + 2, rect.width(), 14), Qt.AlignCenter, str(r["ch"]))
                    if r["overlap"]:
                        p.setFont(small_font(9, True))
                        p.setPen(QColor("#ffffff"))
                        p.drawText(QRectF(rect.left(), rect.top() + 16, rect.width(), rect.height() - 18),
                                   Qt.AlignCenter, str(r["overlap"]))
                elif r["ch"] % 32 == 5 or i == 0:          # 6 GHz: podpisz co któryś kanał
                    p.setFont(small_font(7))
                    p.setPen(AXIS_TXT)
                    p.drawText(QRectF(rect.left() - 10, rect.bottom() + 1, 30, 12), Qt.AlignLeft, str(r["ch"]))
            y += self.ROW + self.GAP

        # legenda
        p.setFont(small_font(8))
        x = self.LBL
        ly = self.height() - 14
        for lab, col in ((_("WOLNY"), H_GREEN), (_("LUŹNO"), H_CYAN), (_("UMIARK."), H_YELLOW), (_("TŁOK"), H_ORANGE),
                         (_("KRYT."), H_MAGENTA)):
            p.fillRect(QRectF(x, ly - 4, 10, 10), QColor(col))
            p.setPen(TXT)
            p.drawText(QRectF(x + 14, ly - 7, 70, 14), Qt.AlignLeft | Qt.AlignVCenter, lab)
            x += 80
        p.setPen(QPen(MAGENTA, 2))
        p.drawRect(QRectF(x, ly - 4, 10, 10))
        p.setPen(TXT)
        p.drawText(QRectF(x + 14, ly - 7, 90, 14), Qt.AlignLeft | Qt.AlignVCenter, _("TWOJA SIEĆ"))
        x += 110
        p.setPen(QPen(CYAN, 2))
        p.drawLine(QPointF(x, ly - 4), QPointF(x + 10, ly - 4))
        p.setPen(TXT)
        p.drawText(QRectF(x + 14, ly - 7, 90, 14), Qt.AlignLeft | Qt.AlignVCenter, _("ZALECANE"))
        paint_scanlines(p, QRectF(self.rect()))
        paint_hud(p, QRectF(4, 12, self.width() - 8, self.height() - 16),
                  _("// MAPA KANAŁÓW · liczba nachodzących sieci"))

    def mouseMoveEvent(self, e):
        for rect, b, r in self.cells:
            if rect.contains(e.position()):
                lab = rate(r["score"])[0]
                names = ", ".join(a.name for a in r["primary"]) or "—"
                extra = (_(" · ◆ TWOJA") if r["own"] else "") + (_(" · ★ ZALECANY") if r["rec"] else "") + \
                        (" · DFS" if r["dfs"] else "")
                QToolTip.showText(e.globalPosition().toPoint(),
                                  f"<b>{BANDS[b]['title']} · CH {r['ch']}</b>{extra}<br>"
                                  + _("{r} · zakłócenia {db}", r=lab, db=fmt_db(r['score'])) + "<br>"
                                  + _("nachodzi: {n} · na tym kanale: {names}", n=r['overlap'], names=names), self)
                return
        QToolTip.hideText()


class StretchFitTable(QTableWidget):
    """Tabela, w której jedna kolumna wypełnia wolne miejsce, ale nigdy nie jest węższa od swojego nagłówka.
    Gdy miejsca brakuje, pojawia się poziomy pasek przewijania (zamiast uciętego nagłówka) –
    minimalna szerokość okna się nie zmienia."""

    def __init__(self, rows, cols, stretch_col, parent=None):
        super().__init__(rows, cols, parent)
        self.stretch_col = stretch_col
        self._fitting = False
        self._pending = False
        h = self.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.ResizeToContents)
        h.setSectionResizeMode(stretch_col, QHeaderView.Stretch)
        h.sectionResized.connect(lambda *_a: self.schedule_fit())

    def schedule_fit(self):
        if not self._pending and not self._fitting:
            self._pending = True
            QTimer.singleShot(0, self.fit)

    def fit(self):
        self._pending = False
        h = self.horizontalHeader()
        col = self.stretch_col
        need = h.sectionSizeHint(col)
        others = sum(h.sectionSize(i) for i in range(self.columnCount()) if i != col)
        stretch = self.viewport().width() - others >= need
        self._fitting = True
        try:
            if stretch and h.sectionResizeMode(col) != QHeaderView.Stretch:
                h.setSectionResizeMode(col, QHeaderView.Stretch)
            elif not stretch:
                if h.sectionResizeMode(col) != QHeaderView.Fixed:
                    h.setSectionResizeMode(col, QHeaderView.Fixed)
                if h.sectionSize(col) != need:
                    h.resizeSection(col, need)
        finally:
            self._fitting = False

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.schedule_fit()


class DiagnosisTab(QWidget):
    COLS = ["PASMO", "CH", "OCENA", "ZAKŁÓCENIA", "NACHODZI", "SIECI NA KANALE", "UWAGI"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.settings = QSettings("radar-wifi", "radar-wifi")
        self.manual = str(self.settings.value("own_network", "") or "")
        self.ema = {}
        self.aps = []
        self.groups = None

        self.combo = QComboBox()
        self.combo.setMinimumWidth(320)
        self.combo.addItem(_("AUTO · sieć, z którą jesteś połączony"), "")
        self.combo.currentIndexChanged.connect(self._combo)
        self.show_empty = QCheckBox(_("POKAŻ PUSTE KANAŁY"))
        self.show_empty.toggled.connect(self._render)
        lbl = QLabel(_("MOJA SIEĆ"))
        lbl.setStyleSheet(themed(f"color: {C_MAGENTA}; font-weight: bold;"))
        bar = QHBoxLayout()
        bar.addWidget(lbl)
        bar.addWidget(self.combo)
        bar.addSpacing(16)
        bar.addWidget(self.show_empty)
        bar.addStretch(1)

        self.report = QTextBrowser()
        self.report.setOpenLinks(False)
        self.report.setStyleSheet(themed("QTextBrowser { background: #0a0816; border: 1px solid #2a2350;"
                                  f" border-left: 3px solid {C_MAGENTA}; padding: 8px; font-size: 12px; }}"))
        self.map = ChannelMapView()
        self.table = StretchFitTable(0, len(self.COLS), self.COLS.index("SIECI NA KANALE"))
        self.table.setHorizontalHeaderLabels([_(c) for c in self.COLS])
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)

        right = QSplitter(Qt.Vertical)
        right.addWidget(self.map)
        right.addWidget(self.table)
        right.setStretchFactor(0, 0)
        right.setStretchFactor(1, 1)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.report)
        split.addWidget(right)
        split.setStretchFactor(0, 2)
        split.setStretchFactor(1, 3)
        split.setSizes([480, 720])

        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(bar)
        lay.addWidget(split, 1)

    def _combo(self):
        self.manual = self.combo.currentData() or ""
        self.settings.setValue("own_network", self.manual)
        self._render()

    def set_data(self, aps):
        sm = []
        for a in aps:                                     # wygładzanie – żeby zalecenia nie skakały
            v = 0.6 * self.ema.get(a.bssid, a.signal) + 0.4 * a.signal
            self.ema[a.bssid] = v
            c = AP(**a.__dict__)
            c.signal = round(v)
            sm.append(c)
        self.aps = sm
        self._update_combo()
        self._render()

    def _update_combo(self):
        groups = {}
        for a in sorted(self.aps, key=lambda a: -a.signal):
            if a.ssid:
                groups.setdefault(norm_ssid(a.ssid), [])
                if a.ssid not in groups[norm_ssid(a.ssid)]:
                    groups[norm_ssid(a.ssid)].append(a.ssid)
        if self.manual and self.manual not in groups:
            groups[self.manual] = [self.manual + _(" (poza zasięgiem)")]
        key = sorted(groups)
        if key == self.groups:
            return
        self.groups = key
        self.combo.blockSignals(True)
        while self.combo.count() > 1:
            self.combo.removeItem(1)
        for k in sorted(groups, key=lambda k: groups[k][0].lower()):
            self.combo.addItem(" / ".join(groups[k]), k)
        idx = self.combo.findData(self.manual) if self.manual else 0
        self.combo.setCurrentIndex(max(0, idx))
        self.combo.blockSignals(False)

    def _render(self):
        res = analyze(self.aps, self.manual or None)
        sb = self.report.verticalScrollBar()
        pos = sb.value()
        self.report.setHtml(themed(report_html(res)))
        sb.setValue(pos)
        self.map.set_result(res)

        rows = []
        for b in ("2.4", "5", "6"):
            info = res["bands"].get(b, {})
            if not info.get("rows"):
                continue
            for r in info["rows"]:
                if not self.show_empty.isChecked() and not (r["overlap"] or r["own"] or r["rec"] or r["primary"]):
                    continue
                rows.append((b, r))
        t = self.table
        sbt = t.verticalScrollBar().value()
        t.setRowCount(len(rows))
        for i, (b, r) in enumerate(rows):
            lab, col, lvl = rate(r["score"])
            notes = []
            if r["own"]:
                notes.append(_("◆ TWOJA"))
            if r["rec"]:
                notes.append(_("★ ZALECANY"))
            if r["dfs"]:
                notes.append("DFS")
            vals = [BANDS[b]["title"], str(r["ch"]), lab, fmt_db(r["score"]), str(r["overlap"]),
                    ", ".join(f"{a.name} ({a.signal}%)" for a in sorted(r["primary"], key=lambda a: -a.signal)) or "—",
                    " · ".join(notes)]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c in (1, 2, 3, 4):
                    it.setTextAlignment(Qt.AlignCenter)
                if c == 1:
                    it.setForeground(QBrush(YELLOW))
                if c == 2:
                    it.setForeground(QBrush(QColor(col)))
                    f = it.font()
                    f.setBold(True)
                    it.setFont(f)
                if c == 6:
                    it.setForeground(QBrush(MAGENTA if r["own"] else CYAN))
                t.setItem(i, c, it)
        t.verticalScrollBar().setValue(sbt)
        t.schedule_fit()


# --- dźwięki -------------------------------------------------------------------

class SoundBank:
    """Krótkie dźwięki generowane w locie (bez plików). Wymaga qt6-multimedia."""
    SR = 22050

    def __init__(self):
        self.enabled = True
        self.fx = {}
        self.available = QSoundEffect is not None
        if not self.available:
            return
        self.dir = tempfile.mkdtemp(prefix="radar-wifi-")
        atexit.register(shutil.rmtree, self.dir, True)
        for name, (samples, vol) in self._make().items():
            path = os.path.join(self.dir, name + ".wav")
            with wave.open(path, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(self.SR)
                w.writeframes(b"".join(struct.pack("<h", int(max(-1.0, min(1.0, s)) * 32000)) for s in samples))
            e = QSoundEffect()
            e.setSource(QUrl.fromLocalFile(path))
            e.setVolume(vol)
            self.fx[name] = e

    def _tone(self, freqs, dur, shape="sine", decay=None):
        n = int(dur * self.SR)
        out, ph = [], 0.0
        for i in range(n):
            f = freqs[0] + (freqs[-1] - freqs[0]) * i / n
            ph += 2 * math.pi * f / self.SR
            v = math.sin(ph)
            if shape == "square":
                v = 0.6 if v > 0 else -0.6
            env = math.sin(math.pi * i / n) if decay is None else math.exp(-i / (n * decay))
            out.append(v * env)
        return out

    def _make(self):
        rnd = random.Random(1)
        n = int(0.004 * self.SR)
        click = [rnd.uniform(-1, 1) * math.exp(-i / (n / 5)) for i in range(n)]
        key = [rnd.uniform(-1, 1) * math.exp(-i / 18) * 0.6 for i in range(int(0.006 * self.SR))]
        boot = self._tone([440], 0.09) + self._tone([660], 0.09) + self._tone([880, 990], 0.22, decay=0.4)
        alert = self._tone([880], 0.12, "square") + self._tone([587], 0.16, "square")
        return {"click": (click, 0.55), "key": (key, 0.18), "blip": (self._tone([1500, 2600], 0.07), 0.16),
                "alert": (alert, 0.3), "boot": (boot, 0.3)}

    def play(self, name, force=False):
        if (self.enabled or force) and name in self.fx:
            self.fx[name].play()


SOUNDS = None


def sound(name, force=False):
    if SOUNDS:
        SOUNDS.play(name, force)


# --- łowca sygnału -------------------------------------------------------------

class SignalSource(QObject):
    """Odczyt siły sygnału bieżącego połączenia kilka razy na sekundę."""
    sample = Signal(float)
    info = Signal(dict)

    def __init__(self, demo=False, parent=None):
        super().__init__(parent)
        self.demo = demo
        self.mode = "—"
        self.iface = None
        self.proc = None
        self.last_slow = 0.0
        self.t0 = time.monotonic()
        self.has_iw = shutil.which("iw") is not None
        self.has_nmcli = shutil.which("nmcli") is not None
        if self.has_iw:
            try:
                self.iface = parse_iw_dev(subprocess.run(["iw", "dev"], capture_output=True, text=True,
                                                         timeout=2).stdout)
            except Exception:
                self.iface = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(300)

    def poll(self):
        if self.demo:
            t = time.monotonic() - self.t0
            self.mode = "DEMO"
            self.sample.emit(-66 + 13 * math.sin(t / 7) + 4 * math.sin(t / 1.7) + random.gauss(0, 1.2))
            return
        try:
            with open("/proc/net/wireless") as f:
                r = parse_proc_wireless(f.read())
        except OSError:
            r = None
        now = time.monotonic()
        if r:
            self.mode = "/proc/net/wireless"
            self.iface = self.iface or r[0]
            self.sample.emit(r[1])
            if self.has_iw and now - self.last_slow > 2:      # SSID i prędkość łącza – rzadziej
                self.last_slow = now
                self._run(["iw", "dev", r[0], "link"], self._iw_done)
            return
        if self.proc:
            return
        if self.has_iw and self.iface and now - self.last_slow > 0.9:
            self.last_slow = now
            self.mode = "iw"
            self._run(["iw", "dev", self.iface, "link"], self._iw_done, emit=True)
        elif self.has_nmcli and now - self.last_slow > 2:
            self.last_slow = now
            self.mode = _("nmcli (wolniej)")
            self._run(["nmcli", "-t", "-f", "IN-USE,SIGNAL", "device", "wifi", "list", "--rescan", "no"],
                      self._nm_done)

    def _run(self, args, cb, emit=False):
        if self.proc:
            return
        p = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("LC_ALL", "C")
        p.setProcessEnvironment(env)
        p.finished.connect(lambda *_a: self._finish(p, cb, emit))
        p.errorOccurred.connect(lambda e: self._finish(p, None, False) if e == QProcess.ProcessError.FailedToStart else None)
        self.proc = p
        p.start(args[0], args[1:])

    def _finish(self, p, cb, emit):
        out = bytes(p.readAllStandardOutput()).decode("utf-8", "replace")
        p.deleteLater()
        self.proc = None
        if cb:
            cb(out, emit)

    def _iw_done(self, out, emit):
        r = parse_iw_link(out)
        if r:
            self.info.emit(r)
            if emit:
                self.sample.emit(r["dbm"])

    def _nm_done(self, out, _emit):
        for line in out.splitlines():
            f = split_terse(line)
            if len(f) >= 2 and f[0].strip() == "*":
                self.sample.emit(pct_to_dbm(_int(f[1])))
                return


class GaugeView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.value = None
        self.target = None
        self.peak = None
        self.setMinimumSize(340, 300)
        self.anim = QTimer(self)
        self.anim.timeout.connect(self._step)
        self.anim.start(30)

    def set_target(self, dbm, peak):
        self.target = dbm
        self.peak = peak
        if self.value is None:
            self.value = dbm

    def _step(self):
        if self.target is None or not self.isVisible():
            return
        d = self.target - self.value
        if abs(d) > 0.05:
            self.value += d * 0.18
            self.update()

    @staticmethod
    def pos(dbm):
        return max(0.0, min(1.0, (dbm - DBM_MIN) / (DBM_MAX - DBM_MIN)))

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        side = min(self.width(), self.height() * 1.15) - 40
        r = QRectF((self.width() - side) / 2, 24, side, side)
        n, start, sweep = 48, 225.0, 270.0
        pos = self.pos(self.value) if self.value is not None else 0
        seg = sweep / n
        for i in range(n):
            a0 = start - i * seg
            seg_dbm = DBM_MIN + (i + 0.5) / n * (DBM_MAX - DBM_MIN)
            col = QColor(signal_verdict(seg_dbm)[1])
            lit = (i + 0.5) / n <= pos
            if lit:
                p.setPen(QPen(alpha(col, 50), 26, Qt.SolidLine, Qt.FlatCap))
                p.drawArc(r, int(a0 * 16), int(-(seg - 1.6) * 16))
            p.setPen(QPen(col if lit else QColor(themed("#1a1630")), 16, Qt.SolidLine, Qt.FlatCap))
            p.drawArc(r, int(a0 * 16), int(-(seg - 1.6) * 16))
        # podziałka
        p.setFont(small_font(8))
        cx, cy, rad = r.center().x(), r.center().y(), side / 2
        for d in range(DBM_MIN, DBM_MAX + 1, 10):
            ang = math.radians(start - self.pos(d) * sweep)
            x, y = cx + math.cos(ang) * (rad - 30), cy - math.sin(ang) * (rad - 30)
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(x - 18, y - 8, 36, 16), Qt.AlignCenter, str(d))
        # rekord
        if self.peak is not None:
            ang = math.radians(start - self.pos(self.peak) * sweep)
            x1, y1 = cx + math.cos(ang) * (rad + 14), cy - math.sin(ang) * (rad + 14)
            x2, y2 = cx + math.cos(ang) * (rad + 2), cy - math.sin(ang) * (rad + 2)
            p.setPen(QPen(YELLOW, 3))
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
        # wartość w środku
        if self.value is None:
            p.setPen(AXIS_TXT)
            p.setFont(small_font(14, True))
            p.drawText(r, Qt.AlignCenter, _("BRAK POŁĄCZENIA"))
        else:
            verdict, vc = signal_verdict(self.value)
            col = QColor(vc)
            f = small_font(46, True)
            p.setFont(f)
            txt = f"{self.value:.0f}"
            tr = QRectF(r.left(), cy - 46, r.width(), 70)
            p.setPen(alpha(col, 60))
            p.drawText(tr.translated(0, 2), Qt.AlignCenter, txt)
            p.setPen(col)
            p.drawText(tr, Qt.AlignCenter, txt)
            p.setFont(small_font(11, True))
            p.setPen(TXT)
            p.drawText(QRectF(r.left(), cy + 22, r.width(), 20), Qt.AlignCenter,
                       f"dBm  ·  {round((self.value + 100) / 0.6) if self.value > -100 else 0}%")
            p.setPen(col)
            p.setFont(small_font(12, True))
            p.drawText(QRectF(r.left(), cy + 46, r.width(), 22), Qt.AlignCenter, verdict)
        paint_hud(p, QRectF(6, 10, self.width() - 12, self.height() - 16), _("// ŁOWCA SYGNAŁU"))


class SparkView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = deque(maxlen=1200)
        self.window = 120
        self.setMinimumHeight(140)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T, R, B = 50, 22, self.width() - 12, self.height() - 22
        now = time.monotonic()
        lo, hi = -100, -30

        def fy(d):
            return B - (max(lo, min(hi, d)) - lo) / (hi - lo) * (B - T)
        p.setFont(small_font(8))
        for d in range(lo, hi + 1, 10):
            p.setPen(QPen(GRID, 1))
            p.drawLine(QPointF(L, fy(d)), QPointF(R, fy(d)))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(0, fy(d) - 8, L - 6, 16), Qt.AlignRight | Qt.AlignVCenter, str(d))
        pts = [(R - (now - t) / self.window * (R - L), fy(d)) for t, d in self.data if now - t <= self.window]
        if len(pts) > 1:
            path = QPainterPath(QPointF(*pts[0]))
            for x, y in pts[1:]:
                path.lineTo(x, y)
            last = self.data[-1][1]
            glow_path(p, path, QColor(signal_verdict(last)[1]), 1.8, strong=True)
        p.setPen(AXIS_TXT)
        p.drawText(QRectF(L, B + 4, 80, 14), Qt.AlignLeft, f"-{self.window}s")
        p.drawText(QRectF(R - 80, B + 4, 80, 14), Qt.AlignRight, "T-0")
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8), _("// OSTATNIE 2 MINUTY"), accent=MAGENTA, tag=CYAN)


class HunterTab(QWidget):
    def __init__(self, source, parent=None):
        super().__init__(parent)
        self.source = source
        self.samples = deque(maxlen=4000)
        self.peak = None
        self.peak_t = None
        self.network = None
        self.link = {}
        self.last_label = 0
        self.gauge = GaugeView()
        self.spark = SparkView()
        self.spark.data = self.samples
        self.stats = QLabel()
        self.stats.setTextFormat(Qt.RichText)
        self.stats.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.stats.setStyleSheet(themed(f"background: #0a0816; border: 1px solid #2a2350; border-left: 3px solid {C_CYAN};"
                                 " padding: 12px; font-size: 13px;"))
        self.geiger_btn = QPushButton(_("☢ LICZNIK GEIGERA"))
        self.geiger_btn.setCheckable(True)
        self.geiger_btn.setChecked(SOUNDS is not None and SOUNDS.available)
        if not (SOUNDS and SOUNDS.available):
            self.geiger_btn.setEnabled(False)
            self.geiger_btn.setToolTip(_("Dźwięk niedostępny – zainstaluj: sudo pacman -S qt6-multimedia"))
        reset = QPushButton(_("⟲ RESET REKORDU"))
        reset.clicked.connect(self.reset_peak)
        tip = QLabel(_("Chodź z laptopem albo przestawiaj router i obserwuj wskaźnik. "
                       "Im gęściej trzeszczy licznik, tym lepszy sygnał. Żółta kreska to rekord."))
        tip.setWordWrap(True)
        tip.setStyleSheet(themed("color: #6b6890; padding: 6px 2px;"))

        side = QVBoxLayout()
        side.addWidget(self.stats, 1)
        side.addWidget(self.geiger_btn)
        side.addWidget(reset)
        side.addWidget(tip)
        top = QHBoxLayout()
        top.addWidget(self.gauge, 3)
        top.addLayout(side, 2)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(top, 3)
        lay.addWidget(self.spark, 2)

        self.geiger = QTimer(self)
        self.geiger.setSingleShot(True)
        self.geiger.timeout.connect(self._tick)
        self.geiger.start(500)
        source.sample.connect(self.on_sample)
        source.info.connect(self.on_info)
        self.render_stats()

    def detach(self):
        for sig, slot in ((self.source.sample, self.on_sample), (self.source.info, self.on_info)):
            try:
                sig.disconnect(slot)
            except (RuntimeError, TypeError):
                pass

    def reset_peak(self):
        self.peak = None
        self.render_stats()

    def set_network(self, ap):
        self.network = ap
        self.render_stats()

    def on_info(self, info):
        self.link = info

    def recent(self, sec):
        now = time.monotonic()
        return [d for t, d in self.samples if now - t <= sec]

    def on_sample(self, dbm):
        now = time.monotonic()
        self.samples.append((now, dbm))
        avg1 = sum(self.recent(1.2)) / max(1, len(self.recent(1.2)))
        if self.peak is None or avg1 > self.peak:
            self.peak, self.peak_t = avg1, now
        self.gauge.set_target(avg1, self.peak)
        if self.isVisible():
            self.spark.update()
            if now - self.last_label > 0.5:
                self.last_label = now
                self.render_stats()

    def _tick(self):
        cur = self.recent(1.2)
        if cur and self.isVisible() and self.geiger_btn.isChecked():
            sound("click", force=True)
            dbm = sum(cur) / len(cur)
            self.geiger.start(int(geiger_interval(dbm) * random.uniform(0.55, 1.45)))
        else:
            self.geiger.start(400)

    def render_stats(self):
        def row(k, v, c=TXT.name()):
            return (f"<tr><td style='color:#6b6890; padding-right:14px'>{k}</td>"
                    f"<td style='color:{c}; font-weight:bold'>{v}</td></tr>")
        s10, s60 = self.recent(10), self.recent(60)
        name = self.link.get("ssid") or (self.network.name if self.network else "—")
        rows = [row(_("SIEĆ"), name, C_CYAN),
                row(_("INTERFEJS"), self.source.iface or "—"),
                row(_("ŹRÓDŁO"), self.source.mode)]
        if self.link.get("rx"):
            rows.append(row(_("ŁĄCZE RX / TX"), f"{self.link.get('rx', '—')} / {self.link.get('tx', '—')}", C_YELLOW))
        if s10:
            avg = sum(s10) / len(s10)
            sd = (sum((x - avg) ** 2 for x in s10) / len(s10)) ** 0.5
            rows += [row(_("ŚREDNIA 10 s"), f"{avg:.1f} dBm", signal_verdict(avg)[1]),
                     row(_("MIN / MAX 60 s"), f"{min(s60):.0f} / {max(s60):.0f} dBm"),
                     row(_("STABILNOŚĆ"), (_("STABILNY") if sd < 2 else _("WAHA SIĘ") if sd < 5 else _("SKACZE")) +
                         f" (±{sd:.1f})", H_GREEN if sd < 2 else H_YELLOW if sd < 5 else H_MAGENTA)]
        if self.peak is not None:
            ago = int(time.monotonic() - self.peak_t)
            rows.append(row(_("REKORD"), _("{v} dBm ({t} s temu)", v=f"{self.peak:.0f}", t=ago), C_YELLOW))
        self.stats.setText(themed(f"<p style='color:{C_MAGENTA}; font-weight:bold'>// {_('TELEMETRIA')}</p>"
                           f"<table cellspacing='0' cellpadding='3'>{''.join(rows)}</table>"))


# --- monitor ping ---------------------------------------------------------------

def default_gateway():
    try:
        out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=2).stdout
        m = re.search(r"default via (\S+)", out)
        return m.group(1) if m else ""
    except Exception:
        return ""


class PingTarget(QObject):
    updated = Signal()
    alarm = Signal()

    def __init__(self, host, parent=None):
        super().__init__(parent)
        self.host = host
        self.data = deque(maxlen=3600)
        self.proc = None
        self.buf = ""
        self.error = ""
        self.streak = 0
        self.active = False                  # ping rusza dopiero po pierwszym otwarciu zakładki PING
        self.retry = QTimer(self)
        self.retry.setSingleShot(True)
        self.retry.timeout.connect(self.start)

    def activate(self):
        if not self.active:
            self.active = True
            self.start()

    def set_host(self, host):
        self.stop()
        self.host = host.strip()
        self.data.clear()
        self.error = ""
        self.start()
        self.updated.emit()

    def start(self):
        if not self.active or not self.host or self.proc:
            return
        if not shutil.which("ping"):
            self.error = _("Brak programu ping (pakiet iputils)")
            self.updated.emit()
            return
        p = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("LC_ALL", "C")
        p.setProcessEnvironment(env)
        p.setProcessChannelMode(QProcess.MergedChannels)
        p.readyReadStandardOutput.connect(self._read)
        p.finished.connect(self._finished)
        self.proc = p
        self.buf = ""
        p.start("ping", ["-O", "-n", "-i", "1", self.host])

    def stop(self):
        self.retry.stop()
        if self.proc:
            p, self.proc = self.proc, None
            try:
                p.finished.disconnect(self._finished)
            except (RuntimeError, TypeError):
                pass
            p.kill()
            p.waitForFinished(300)
            p.deleteLater()

    def _read(self):
        if not self.proc:
            return
        self.buf += bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace")
        *lines, self.buf = self.buf.split("\n")
        for line in lines:
            v = parse_ping_line(line)
            if v is False:
                if "unknown host" in line.lower() or "name or service" in line.lower() or "failure" in line.lower():
                    self.error = line.strip()[:120]
                continue
            self.data.append((time.monotonic(), v))
            self.error = ""
            if v is None:
                self.streak += 1
                if self.streak == 3:
                    self.alarm.emit()
            else:
                self.streak = 0
        self.updated.emit()

    def _finished(self, *_a):
        if self.proc:
            rest = bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace").strip()
            self.proc.deleteLater()
            self.proc = None
            if rest and not self.error:
                self.error = rest.splitlines()[-1][:120]
        if not self.error:
            self.error = _("ping zakończył działanie – ponawiam")
        self.updated.emit()
        self.retry.start(3000)

    def stats(self, window=60):
        return ping_stats(self.data, time.monotonic(), window)


class PingMonitor(QObject):
    updated = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        settings = QSettings("radar-wifi", "radar-wifi")
        self.router = PingTarget(default_gateway(), self)
        self.internet = PingTarget(str(settings.value("ping_host", "1.1.1.1")), self)
        for t in (self.router, self.internet):
            t.updated.connect(self.updated)
        self.router.alarm.connect(alert)

    @property
    def active(self):
        return self.router.active

    def activate(self):
        """Pierwsze otwarcie zakładki PING – od tej chwili ping działa w tle (także po zmianie języka/motywu)."""
        if not self.active:
            self.router.activate()
            self.internet.activate()
            self.updated.emit()


class PingView(QWidget):
    def __init__(self, mon, parent=None):
        super().__init__(parent)
        self.mon = mon
        self.window = 300
        self.setMinimumHeight(220)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T, R, B = 56, 26, self.width() - 150, self.height() - 26
        now = time.monotonic()
        series = [(self.mon.router, CYAN, _("ROUTER")), (self.mon.internet, MAGENTA, _("INTERNET"))]
        vals = [v for t, _c, _l in series for tt, v in t.data if v is not None and now - tt <= self.window]
        top = 20
        if vals:
            vs = sorted(vals)
            top = max(20, vs[int(len(vs) * 0.97)] * 1.3)
        step = next((s for s in (5, 10, 20, 50, 100, 200, 500, 1000, 5000) if top / s <= 6), 10000)
        top = math.ceil(top / step) * step

        def fx(t):
            return R - (now - t) / self.window * (R - L)

        def fy(v):
            return B - min(v, top) / top * (B - T)
        p.setFont(small_font(8))
        v = 0
        while v <= top:
            p.setPen(QPen(GRID, 1))
            p.drawLine(QPointF(L, fy(v)), QPointF(R, fy(v)))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(0, fy(v) - 8, L - 6, 16), Qt.AlignRight | Qt.AlignVCenter, f"{v:g}")
            v += step
        p.drawText(QRectF(4, 4, 60, 14), Qt.AlignLeft, "ms")
        for s in range(0, self.window + 1, 60):
            x = R - s / self.window * (R - L)
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(x - 30, B + 6, 60, 14), Qt.AlignCenter, "T-0" if s == 0 else f"T-{s // 60}m")
        ly = T + 6
        for tgt, col, label in series:
            pts, path = [], None
            for t, v in tgt.data:
                if now - t > self.window + 2:
                    continue
                if v is None:                       # strata – pionowy znacznik
                    x = fx(t)
                    p.fillRect(QRectF(x - 1.5, T, 3, B - T), alpha(col, 70))
                    p.setPen(QPen(col, 2))
                    p.drawLine(QPointF(x - 4, T - 2), QPointF(x + 4, T + 6))
                    p.drawLine(QPointF(x + 4, T - 2), QPointF(x - 4, T + 6))
                    if path is not None:
                        glow_path(p, path, col, 1.6)
                    path = None
                    continue
                pt = QPointF(fx(t), fy(v))
                if path is None:
                    path = QPainterPath(pt)
                else:
                    path.lineTo(pt)
            if path is not None:
                glow_path(p, path, col, 1.6)
            st = tgt.stats(60)
            p.setFont(small_font(9, True))
            p.setPen(col)
            p.drawText(QRectF(R + 12, ly, 140, 16), Qt.AlignLeft, f"{label}")
            p.setFont(small_font(8))
            p.setPen(TXT)
            last = st["last"] if st else None
            p.drawText(QRectF(R + 12, ly + 16, 140, 14), Qt.AlignLeft,
                       (f"{last:.1f} ms" if isinstance(last, float) else "— ms"))
            ly += 44
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8), _("// OPÓŹNIENIE · ostatnie 5 min · ✕ = strata"))


class PingTab(QWidget):
    def __init__(self, mon, parent=None):
        super().__init__(parent)
        self.mon = mon
        self.r_edit = QLineEdit(mon.router.host)
        self.r_edit.setPlaceholderText(_("adres routera"))
        self.i_edit = QLineEdit(mon.internet.host)
        self.i_edit.setPlaceholderText("1.1.1.1")
        for e in (self.r_edit, self.i_edit):
            e.setMaximumWidth(220)
        self.r_edit.editingFinished.connect(lambda: self._apply(mon.router, self.r_edit))
        self.i_edit.editingFinished.connect(lambda: self._apply(mon.internet, self.i_edit, save=True))
        bar = QHBoxLayout()
        for label, ed, col in ((_("ROUTER"), self.r_edit, C_CYAN), (_("INTERNET"), self.i_edit, C_MAGENTA)):
            lb = QLabel(label)
            lb.setStyleSheet(themed(f"color: {col}; font-weight: bold;"))
            bar.addWidget(lb)
            bar.addWidget(ed)
            bar.addSpacing(16)
        bar.addStretch(1)
        self.verdict = QLabel()
        self.verdict.setWordWrap(True)
        self.verdict.setTextFormat(Qt.RichText)
        self.verdict.setStyleSheet(themed(f"padding: 9px 12px; font-size: 13px; background: #0d0a1c;"
                                   f" border-left: 3px solid {C_MAGENTA};"))
        self.cards = [QLabel(), QLabel()]
        cards = QHBoxLayout()
        for c, col in zip(self.cards, (C_CYAN, C_MAGENTA)):
            c.setTextFormat(Qt.RichText)
            c.setStyleSheet(themed(f"background: #0a0816; border: 1px solid #2a2350; border-top: 2px solid {col}; padding: 10px;"))
            cards.addWidget(c)
        self.view = PingView(mon)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(bar)
        lay.addWidget(self.verdict)
        lay.addLayout(cards)
        lay.addWidget(self.view, 1)
        self.last = 0
        mon.updated.connect(self.refresh)
        self.refresh()

    def showEvent(self, e):
        super().showEvent(e)
        self.mon.activate()

    def detach(self):
        try:
            self.mon.updated.disconnect(self.refresh)
        except (RuntimeError, TypeError):
            pass

    def _apply(self, target, edit, save=False):
        if edit.text().strip() != target.host:
            target.set_host(edit.text())
            if save:
                QSettings("radar-wifi", "radar-wifi").setValue("ping_host", target.host)

    def refresh(self):
        now = time.monotonic()
        if now - self.last < 0.25:
            return
        self.last = now
        rs, ist = self.mon.router.stats(), self.mon.internet.stats()
        text, col = ping_verdict(rs, ist)
        self.verdict.setText(themed(f"<span style='color:{col}; font-weight:bold'>{text}</span>"))
        for card, tgt, label, c in ((self.cards[0], self.mon.router, _("ROUTER (Wi-Fi)"), C_CYAN),
                                    (self.cards[1], self.mon.internet, _("INTERNET"), C_MAGENTA)):
            st = tgt.stats(60)
            def f(v, unit=" ms"):
                return "—" if v is None else f"{v:.1f}{unit}"
            if not tgt.active:
                body = f"<span style='color:#6b6890'>{_('czekam…')}</span>"
            elif tgt.error and not st:
                body = f"<span style='color:{H_MAGENTA}'>{tgt.error}</span>"
            elif not tgt.host:
                body = f"<span style='color:#6b6890'>{_('nie wykryto bramy – wpisz adres routera')}</span>"
            elif not st:
                body = f"<span style='color:#6b6890'>{_('czekam na odpowiedzi…')}</span>"
            else:
                lc = H_GREEN if st["loss"] == 0 else H_YELLOW if st["loss"] < 2 else H_MAGENTA
                last = st["last"]
                body = (f"<span style='font-size:26px; font-weight:bold; color:{c}'>"
                        f"{f(last, '') if isinstance(last, float) else '✕'}</span> ms<br>"
                        f"<table cellpadding='2'>"
                        f"<tr><td style='color:#6b6890'>{_('ŚREDNIO')}</td><td>{f(st['avg'])}</td>"
                        f"<td style='color:#6b6890'>&nbsp; MIN/MAX</td><td>{f(st['min'], '')}/{f(st['max'])}</td></tr>"
                        f"<tr><td style='color:#6b6890'>JITTER</td><td>{f(st['jitter'])}</td>"
                        f"<td style='color:#6b6890'>&nbsp; {_('STRATY')}</td>"
                        f"<td style='color:{lc}; font-weight:bold'>{st['loss']:.1f}% ({st['lost']}/{st['n']})</td></tr>"
                        f"</table><span style='color:#6b6890; font-size:10px'>{_('ostatnie 60 s')}</span>")
            card.setText(themed(f"<span style='color:{c}; font-weight:bold'>// {label}</span> "
                         f"<span style='color:#6b6890'>{tgt.host or ''}</span><br>{body}"))
        if self.isVisible():
            self.view.update()


# --- wodospad -------------------------------------------------------------------

class WaterfallData:
    """Historia wodospadu. Trzyma surowe wiersze (dBm na kanał) i koloruje je bieżącym motywem –
    po zmianie motywu cała historia (i tło) przechodzi na nowe kolory. Nowy wiersz koloruje się raz,
    całość tylko po zmianie motywu."""

    def __init__(self):
        self.rows, self.times, self._colored = {}, {}, {}
        self._theme = None
        self._img = {}
        for b in BANDS:
            self.rows[b] = deque(maxlen=WF_ROWS)
            self.times[b] = deque(maxlen=WF_ROWS)
            self._colored[b] = deque(maxlen=WF_ROWS)

    @staticmethod
    def _color_row(row):
        return array("I", waterfall_colors(row)).tobytes()

    def add(self, aps, t):
        for b in BANDS:
            row = waterfall_row(b, [a for a in aps if a.band == b])
            self.rows[b].appendleft(row)
            self.times[b].appendleft(t)
            if self._theme == THEME:
                self._colored[b].appendleft(self._color_row(row))
        self._img.clear()

    def image(self, band):
        if self._theme != THEME:                 # zmiana motywu – pokoloruj historię od nowa
            self._theme = THEME
            for b in BANDS:
                self._colored[b] = deque((self._color_row(r) for r in self.rows[b]), maxlen=WF_ROWS)
            self._img.clear()
        img = self._img.get(band)
        if img is None:
            rows = self._colored[band]
            empty = array("I", [WF_BG]).tobytes() * (WF_BINS * (WF_ROWS - len(rows)))
            data = b"".join(rows) + empty
            img = QImage(data, WF_BINS, WF_ROWS, WF_BINS * 4, QImage.Format_RGB32).copy()
            self._img[band] = img
        return img


class WaterfallView(BandPlot):
    ML, MR, MT, MB = 70, 80, 30, 30

    def __init__(self, data, parent=None):
        super().__init__("2.4", parent)
        self.data = data
        self.own = []
        self.setMinimumHeight(300)

    def set_band(self, band):
        self.band = band
        self.cfg = BANDS[band]
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T = self.ML, self.MT
        R, B = self.width() - self.MR, self.height() - self.MB
        p.setRenderHint(QPainter.SmoothPixmapTransform, True)
        p.drawImage(QRectF(L, T, R - L, B - T), self.data.image(self.band))
        p.setRenderHint(QPainter.SmoothPixmapTransform, False)
        # linie kanałów
        pen = QPen(alpha(QColor("#ffffff"), 18), 1, Qt.DotLine)
        for c in self.cfg["channels"]:
            x = self.fx(ch_freq(self.band, c))
            p.setPen(pen)
            p.drawLine(QPointF(x, T), QPointF(x, B))
        self.draw_channel_axis(p, B + 6)
        # Twoja sieć
        for a in self.own:
            if a.band == self.band:
                x = self.fx(a.center_freq)
                p.setPen(QPen(alpha(MAGENTA, 200), 1.5, Qt.DashLine))
                p.drawLine(QPointF(x, T), QPointF(x, B))
                p.setFont(small_font(8, True))
                p.setPen(MAGENTA)
                p.drawText(QRectF(x - 60, T - 16, 120, 14), Qt.AlignCenter, "◆ " + a.name)
        # oś czasu
        times = self.data.times[self.band]
        rowh = (B - T) / WF_ROWS
        now = time.monotonic()
        p.setFont(small_font(8))
        last_y = -100
        for i, t in enumerate(times):
            y = T + i * rowh
            age = int(now - t)
            if y - last_y >= 40 and (i == 0 or age % 60 < 6):
                last_y = y
                p.setPen(QPen(GRID, 1))
                p.drawLine(QPointF(L - 5, y), QPointF(L, y))
                p.setPen(AXIS_TXT)
                p.drawText(QRectF(0, y - 7, L - 8, 14), Qt.AlignRight | Qt.AlignVCenter,
                           "T-0" if i == 0 else f"-{age // 60}:{age % 60:02d}")
        if not times:
            p.setPen(AXIS_TXT)
            p.setFont(small_font(11, True))
            p.drawText(QRectF(L, T, R - L, B - T), Qt.AlignCenter, _("[ CZEKAM NA PIERWSZE SKANY… ]"))
        # skala kolorów
        g = QLinearGradient(0, B, 0, T)
        for x, (r, gg, bb) in WF_STOPS:
            g.setColorAt(x, QColor(r, gg, bb))
        cb = QRectF(R + 22, T, 14, B - T)
        p.fillRect(cb, g)
        p.setPen(QPen(GRID, 1))
        p.drawRect(cb)
        p.setFont(small_font(8))
        for d in range(WF_DB_MIN, WF_DB_MAX + 1, 10):
            y = B - (d - WF_DB_MIN) / (WF_DB_MAX - WF_DB_MIN) * (B - T)
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(R + 40, y - 7, 40, 14), Qt.AlignLeft | Qt.AlignVCenter, str(d))
        p.drawText(QRectF(R + 14, T - 18, 60, 14), Qt.AlignLeft, "dBm")
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8),
                  _("// WODOSPAD {band} · najnowsze u góry", band=BANDS[self.band]["title"].upper()))

    def mouseMoveEvent(self, e):
        L, T = self.ML, self.MT
        R, B = self.width() - self.MR, self.height() - self.MB
        x, y = e.position().x(), e.position().y()
        if not (L <= x <= R and T <= y <= B):
            return QToolTip.hideText()
        f = self.cfg["fmin"] + (x - L) / (R - L) * (self.cfg["fmax"] - self.cfg["fmin"])
        ch = min(self.cfg["channels"], key=lambda c: abs(ch_freq(self.band, c) - f))
        row = int((y - T) / (B - T) * WF_ROWS)
        times = self.data.times[self.band]
        when = _("{s} s temu", s=int(time.monotonic() - times[row])) if row < len(times) else "—"
        QToolTip.showText(e.globalPosition().toPoint(), f"CH {ch} · {f:.0f} MHz<br>{when}", self)


class WaterfallTab(QWidget):
    def __init__(self, data, parent=None):
        super().__init__(parent)
        self.view = WaterfallView(data)
        self.band = QComboBox()
        for b in BANDS:
            self.band.addItem(BANDS[b]["title"].upper(), b)
        self.band.currentIndexChanged.connect(lambda: self.view.set_band(self.band.currentData()))
        info = QLabel(_("Każdy wiersz to jeden skan. Jasne pasy = zajęte kanały; przerywane linie = sieci, "
                        "które się pojawiają i znikają. Ciemne kolumny to wolne miejsce."))
        info.setWordWrap(True)
        info.setStyleSheet(themed("color: #6b6890;"))
        bar = QHBoxLayout()
        lb = QLabel(_("PASMO"))
        bar.addWidget(lb)
        bar.addWidget(self.band)
        bar.addSpacing(16)
        bar.addWidget(info, 1)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(bar)
        lay.addWidget(self.view, 1)

    def refresh(self, own):
        self.view.own = own
        if self.isVisible():
            self.view.update()


# --- test prędkości: interfejs ----------------------------------------------------

class SpeedWorker(QThread):
    sample = Signal(str, float)
    phase = Signal(str)
    result = Signal(dict)
    failed = Signal(str)

    def __init__(self, source, light, parent=None):
        super().__init__(parent)
        self.source = source
        self.light = light
        self.core = SpeedTestCore(duration=8.0, cap_mb=25 if light else None,
                                  on_sample=lambda ph, m: self.sample.emit(ph, m),
                                  on_phase=lambda ph: self.phase.emit(ph))

    def stop(self):
        self.core.stop()

    def run(self):
        errs = []
        if self.source in ("auto", "cf"):
            try:
                res = self.core.run_cloudflare()
                if self.core.stopped:
                    return self.failed.emit(_("Test przerwany."))
                return self.result.emit(res)
            except Exception as e:
                if self.core.stopped:
                    return self.failed.emit(_("Test przerwany."))
                errs.append(f"Cloudflare: {e}")
                if self.source == "cf":
                    return self.failed.emit("; ".join(errs))
        if shutil.which("speedtest-cli"):
            try:
                return self.result.emit(self.core.run_speedtest_cli())
            except Exception as e:
                errs.append(f"speedtest-cli: {e}")
        else:
            errs.append(_("speedtest-cli nie jest zainstalowany (sudo pacman -S speedtest-cli)"))
        self.failed.emit("; ".join(errs))


class SpeedChart(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = []                       # (sekunda testu, faza, Mb/s)
        self.setMinimumHeight(200)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        L, T, R, B = 60, 26, self.width() - 16, self.height() - 26
        tmax = max([20.0] + [t for t, _ph, _m in self.data])
        top = max([50.0] + [m for _t, _ph, m in self.data]) * 1.15
        step = next((s for s in (10, 25, 50, 100, 200, 250, 500, 1000, 2500) if top / s <= 6), 5000)
        top = math.ceil(top / step) * step

        def fx(t):
            return L + t / tmax * (R - L)

        def fy(v):
            return B - v / top * (B - T)
        p.setFont(small_font(8))
        v = 0
        while v <= top:
            p.setPen(QPen(GRID, 1))
            p.drawLine(QPointF(L, fy(v)), QPointF(R, fy(v)))
            p.setPen(AXIS_TXT)
            p.drawText(QRectF(0, fy(v) - 8, L - 6, 16), Qt.AlignRight | Qt.AlignVCenter, f"{v:g}")
            v += step
        p.drawText(QRectF(4, 4, 80, 14), Qt.AlignLeft, "Mbit/s")
        for ph, col in (("down", CYAN), ("up", MAGENTA)):
            pts = [(fx(t), fy(m)) for t, phh, m in self.data if phh == ph]
            if len(pts) > 1:
                path = QPainterPath(QPointF(pts[0][0], B))
                for x, y in pts:
                    path.lineTo(x, y)
                fill = QPainterPath(path)
                fill.lineTo(pts[-1][0], B)
                g = QLinearGradient(0, T, 0, B)
                g.setColorAt(0, alpha(col, 70))
                g.setColorAt(1, alpha(col, 0))
                p.fillPath(fill, g)
                glow_path(p, path, col, 2.0, strong=True)
        p.setFont(small_font(9, True))
        p.setPen(CYAN)
        p.drawText(QRectF(R - 260, T + 6, 120, 16), Qt.AlignRight, "▼ " + _("POBIERANIE"))
        p.setPen(MAGENTA)
        p.drawText(QRectF(R - 130, T + 6, 120, 16), Qt.AlignRight, "▲ " + _("WYSYŁANIE"))
        paint_scanlines(p, QRectF(L, T, R - L, B - T))
        paint_hud(p, QRectF(L - 4, T - 4, R - L + 8, B - T + 8), _("// PRZEPUSTOWOŚĆ NA ŻYWO"))


class SpeedTab(QWidget):
    HCOLS = ["CZAS", "ŹRÓDŁO", "POBIERANIE", "WYSYŁANIE", "PING", "SYGNAŁ Wi-Fi", "DANE"]

    def __init__(self, get_signal, parent=None):
        super().__init__(parent)
        self.get_signal = get_signal
        self.worker = None
        self.t0 = 0
        self.light_cap_note = None
        self.settings = QSettings("radar-wifi", "radar-wifi")

        self.btn = QPushButton(_("▶ START TESTU"))
        self.btn.clicked.connect(self.toggle)
        self.mode = QComboBox()
        self.mode.addItem(_("PEŁNY (8 s w każdą stronę)"), False)
        self.mode.addItem(_("LEKKI (maks. ~50 MB)"), True)
        self.mode.setCurrentIndex(1 if self.settings.value("speed_light", "false") in (True, "true") else 0)
        self.mode.currentIndexChanged.connect(
            lambda: self.settings.setValue("speed_light", "true" if self.mode.currentData() else "false"))
        self.src = QComboBox()
        self.src.addItem(_("AUTO (Cloudflare, zapas: speedtest.net)"), "auto")
        self.src.addItem("Cloudflare", "cf")
        self.src.addItem("speedtest.net (speedtest-cli)", "stc")
        if not shutil.which("speedtest-cli"):
            self.src.model().item(2).setEnabled(False)
        bar = QHBoxLayout()
        bar.addWidget(self.btn)
        bar.addSpacing(10)
        bar.addWidget(QLabel(_("TRYB")))
        bar.addWidget(self.mode)
        bar.addSpacing(10)
        bar.addWidget(QLabel(_("SERWER")))
        bar.addWidget(self.src)
        bar.addStretch(1)
        note = QLabel(_("Dane trafiają tylko do pamięci – nic nie jest zapisywane na dysku."))
        note.setStyleSheet(themed("color: #6b6890;"))
        note.setMinimumWidth(1)              # notka nigdy nie wyznacza szerokości okna – patrz _place_note()
        bar.addWidget(note)
        self.bar, self.note = bar, note
        self.note_row = QHBoxLayout()        # tu trafia notka, gdy w pasku brakuje dla niej miejsca
        self.note_row.setContentsMargins(0, 0, 0, 0)
        self.note_row.addStretch(1)

        self.cards = {}
        cards = QHBoxLayout()
        for key, label, col in (("ping", "PING", C_YELLOW), ("down", _("▼ POBIERANIE"), C_CYAN),
                                ("up", _("▲ WYSYŁANIE"), C_MAGENTA)):
            c = QLabel()
            c.setTextFormat(Qt.RichText)
            c.setAlignment(Qt.AlignCenter)
            c.setMinimumHeight(96)
            c.setStyleSheet(themed(f"background: #0a0816; border: 1px solid #2a2350; border-top: 2px solid {col};"
                                   " padding: 8px;"))
            self.cards[key] = (c, label, col)
            cards.addWidget(c)
        self.verdict = QLabel()
        self.verdict.setTextFormat(Qt.RichText)
        self.verdict.setWordWrap(True)
        self.verdict.setStyleSheet(themed(f"padding: 9px 12px; font-size: 13px; background: #0d0a1c;"
                                          f" border-left: 3px solid {C_MAGENTA};"))
        self.chart = SpeedChart()
        self.table = QTableWidget(0, len(self.HCOLS))
        self.table.setHorizontalHeaderLabels([_(c) for c in self.HCOLS])
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        clear = QPushButton(_("🗑 WYCZYŚĆ HISTORIĘ"))
        clear.clicked.connect(self.clear_history)
        hb = QHBoxLayout()
        hl = QLabel(_("// HISTORIA POMIARÓW – porównuj wyniki przed i po zmianach"))
        hl.setStyleSheet(f"color: {C_MAGENTA}; font-weight: bold;")
        hb.addWidget(hl)
        hb.addStretch(1)
        hb.addWidget(clear)

        split = QSplitter(Qt.Vertical)
        split.addWidget(self.chart)
        bottom = QWidget()
        bl = QVBoxLayout(bottom)
        bl.setContentsMargins(0, 4, 0, 0)
        bl.addLayout(hb)
        bl.addWidget(self.table)
        split.addWidget(bottom)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(bar)
        lay.addLayout(self.note_row)
        lay.addLayout(cards)
        lay.addWidget(self.verdict)
        lay.addWidget(split, 1)
        self.vals = {"ping": None, "down": None, "up": None}
        self.render_cards(None)
        self.verdict.setText(themed(f"<span style='color:#6b6890'>{_('Naciśnij START, aby zmierzyć prędkość internetu.')}</span>"))
        self.load_history()

    # --- notka w pasku albo pod paskiem
    def _place_note(self):
        """Notka „Dane trafiają tylko do pamięci…” stoi w pasku, gdy mieści się w jednym wierszu;
        w wąskim oknie przechodzi do osobnego wiersza pod paskiem (dzięki temu nie poszerza okna)."""
        lay = self.layout()
        if lay is None:
            return
        m = lay.contentsMargins()
        avail = self.width() - m.left() - m.right()
        in_bar = self.bar.indexOf(self.note) >= 0
        need = self.bar.sizeHint().width()
        if not in_bar:
            need += self.bar.spacing() + self.note.sizeHint().width()
        fits = need <= avail
        if fits and not in_bar:
            self.note_row.removeWidget(self.note)
            self.bar.addWidget(self.note)
        elif not fits and in_bar:
            self.bar.removeWidget(self.note)
            self.note_row.addWidget(self.note)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._place_note()

    def showEvent(self, e):
        super().showEvent(e)
        self._place_note()

    # --- przebieg
    def toggle(self):
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.btn.setEnabled(False)
            return
        self.vals = {"ping": None, "down": None, "up": None}
        self.chart.data = []
        self.chart.update()
        self.worker = SpeedWorker(self.src.currentData(), self.mode.currentData(), self)
        self.worker.sample.connect(self.on_sample)
        self.worker.phase.connect(self.on_phase)
        self.worker.result.connect(self.on_result)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished.connect(self.on_finished)
        self.t0 = time.monotonic()
        self.btn.setText(_("■ STOP"))
        self._place_note()
        self.worker.start()
        sound("blip")

    def shutdown(self):
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(3000)

    def on_phase(self, ph):
        txt = {"ping": _("⧗ MIERZĘ OPÓŹNIENIE…"), "down": _("▼ MIERZĘ POBIERANIE…"),
               "up": _("▲ MIERZĘ WYSYŁANIE…"), "stc": _("⧗ TEST speedtest.net (do ~40 s)…")}.get(ph, ph)
        self.verdict.setText(f"<span style='color:{H_YELLOW}; font-weight:bold'>{txt}</span>")
        self.render_cards(ph)

    def on_sample(self, ph, mbps):
        self.vals[ph] = mbps
        self.chart.data.append((time.monotonic() - self.t0, ph, mbps))
        self.chart.update()
        self.render_cards(ph)

    def on_result(self, res):
        self.vals = {"ping": res.get("ping"), "down": res.get("down"), "up": res.get("up")}
        self.render_cards(None)
        text, col = speed_verdict(res.get("down"))
        used = res.get("used", 0) / 1e6
        self.verdict.setText(f"<span style='color:{col}; font-weight:bold'>▸ {text}</span>"
                             + themed(f"<span style='color:#6b6890'> &nbsp;·&nbsp; {res.get('source', '')} · "
                                      + _("zużyto {mb} MB danych", mb=f"{used:.0f}") + "</span>"))
        sig = self.get_signal()
        entry = dict(t=time.strftime("%Y-%m-%d %H:%M"), src=res.get("source", ""), down=res.get("down"),
                     up=res.get("up"), ping=res.get("ping"), sig=sig, mb=round(used))
        hist = self.history()
        hist.insert(0, entry)
        self.settings.setValue("speed_history", json.dumps(hist[:30]))
        self.load_history()
        sound("boot")

    def on_failed(self, msg):
        self.verdict.setText(f"<span style='color:{H_MAGENTA}; font-weight:bold'>✕ {msg}</span>")
        self.render_cards(None)
        alert()

    def on_finished(self):
        self.btn.setText(_("▶ START TESTU"))
        self._place_note()
        self.btn.setEnabled(True)

    def render_cards(self, active):
        for key, (card, label, col) in self.cards.items():
            v = self.vals.get(key)
            unit = "ms" if key == "ping" else "Mbit/s"
            num = "—" if v is None else (f"{v:.0f}" if v >= 100 or key == "ping" else f"{v:.1f}")
            mark = " ◂" if active == key else ""
            card.setText(themed(f"<span style='color:#6b6890; font-weight:bold'>{label}{mark}</span><br>"
                                f"<span style='font-size:34px; font-weight:bold; color:{col}'>{num}</span>"
                                f"<span style='color:#6b6890'> {unit}</span>"))

    # --- historia
    def history(self):
        try:
            return json.loads(str(self.settings.value("speed_history", "[]")))
        except ValueError:
            return []

    def clear_history(self):
        self.settings.setValue("speed_history", "[]")
        self.load_history()

    def load_history(self):
        hist = self.history()
        self.table.setRowCount(len(hist))
        for i, e in enumerate(hist):
            def mb(v):
                return "—" if v is None else f"{v:.1f} Mbit/s"
            vals = [e.get("t", ""), e.get("src", ""), mb(e.get("down")), mb(e.get("up")),
                    "—" if e.get("ping") is None else f"{e['ping']:.0f} ms",
                    "—" if e.get("sig") is None else f"{e['sig']:.0f} dBm", f"{e.get('mb', 0)} MB"]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                it.setTextAlignment(Qt.AlignCenter)
                if c == 2:
                    it.setForeground(QBrush(CYAN))
                elif c == 3:
                    it.setForeground(QBrush(MAGENTA))
                elif c == 5 and e.get("sig") is not None:
                    it.setForeground(QBrush(QColor(signal_verdict(e["sig"])[1])))
                self.table.setItem(i, c, it)


# --- sonar ---------------------------------------------------------------------------

def sonar_angle(bssid):
    """Stały kąt (0-360°) dla sieci – ta sama sieć zawsze w tym samym miejscu."""
    return int(hashlib.md5(("sonar" + bssid).encode()).hexdigest()[:6], 16) % 3600 / 10


class SonarView(QWidget):
    clicked = Signal(str)
    PERIOD = 4.0

    def __init__(self, parent=None):
        super().__init__(parent)
        self.aps = []
        self.band = None
        self.selected = ""
        self.blips = []                  # (QPointF, ap)
        self.setMouseTracking(True)
        self.setMinimumSize(420, 420)

    def set_data(self, aps, selected):
        self.aps = aps
        self.selected = selected

    def band_color(self, b):
        return {"2.4": CYAN, "5": MAGENTA, "6": YELLOW}.get(b, CYAN)

    def geometry_(self):
        side = min(self.width(), self.height()) - 50
        return QPointF(self.width() / 2, self.height() / 2 + 8), side / 2

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        paint_background(p, QRectF(self.rect()))
        c, R = self.geometry_()
        sweep = (time.monotonic() % self.PERIOD) / self.PERIOD * 360
        # tło tarczy
        g = QRadialGradient(c, R)
        g.setColorAt(0, alpha(CYAN, 26))
        g.setColorAt(1, alpha(CYAN, 4))
        p.setBrush(g)
        p.setPen(QPen(alpha(CYAN, 120), 2))
        p.drawEllipse(c, R, R)
        # pierścienie dBm
        p.setFont(small_font(8))
        for d in (-40, -55, -70, -85):
            r = R * (1 - GaugeView.pos(d))
            p.setPen(QPen(alpha(CYAN, 55), 1, Qt.DashLine))
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(c, r, r)
            p.setPen(alpha(CYAN, 150))
            p.drawText(QRectF(c.x() + 4, c.y() - r - 15, 60, 14), Qt.AlignLeft, f"{d}")
        # krzyż i podziałka
        p.setPen(QPen(alpha(CYAN, 45), 1))
        p.drawLine(QPointF(c.x() - R, c.y()), QPointF(c.x() + R, c.y()))
        p.drawLine(QPointF(c.x(), c.y() - R), QPointF(c.x(), c.y() + R))
        for a in range(0, 360, 10):
            ang = math.radians(a)
            l = 10 if a % 30 == 0 else 5
            p.setPen(QPen(alpha(CYAN, 110), 1))
            p.drawLine(QPointF(c.x() + math.cos(ang) * (R - l), c.y() - math.sin(ang) * (R - l)),
                       QPointF(c.x() + math.cos(ang) * R, c.y() - math.sin(ang) * R))
        # wiązka ze smugą
        cg = QConicalGradient(c, sweep)
        cg.setColorAt(0.0, alpha(CYAN, 150))
        cg.setColorAt(0.002, alpha(CYAN, 0))
        cg.setColorAt(0.80, alpha(CYAN, 0))
        cg.setColorAt(1.0, alpha(CYAN, 120))
        p.setPen(Qt.NoPen)
        p.setBrush(cg)
        p.drawEllipse(c, R, R)
        ang = math.radians(sweep)
        end = QPointF(c.x() + math.cos(ang) * R, c.y() - math.sin(ang) * R)
        p.setPen(QPen(alpha(CYAN, 70), 6))
        p.drawLine(c, end)
        p.setPen(QPen(CYAN, 1.6))
        p.drawLine(c, end)
        # sieci
        self.blips = []
        p.setFont(small_font(8, True))
        for a in sorted(self.aps, key=lambda a: a.dbm):
            if self.band and a.band != self.band:
                continue
            ba = sonar_angle(a.bssid)
            r = R * max(0.07, 1 - GaugeView.pos(a.dbm))
            pt = QPointF(c.x() + math.cos(math.radians(ba)) * r, c.y() - math.sin(math.radians(ba)) * r)
            self.blips.append((pt, a))
            since = (sweep - ba) % 360                       # ile stopni temu przeszła wiązka
            lvl = max(0.18, math.exp(-since / 110))
            col = self.band_color(a.band)
            size = {20: 3.5, 40: 4.5, 80: 5.5, 160: 7}.get(a.bandwidth, 4)
            mine = a.in_use or a.bssid == self.selected
            p.setPen(Qt.NoPen)
            p.setBrush(alpha(col, int(70 * lvl)))
            p.drawEllipse(pt, size * 3, size * 3)
            p.setBrush(alpha(col, int(255 * lvl)))
            p.drawEllipse(pt, size, size)
            if mine:
                p.setBrush(Qt.NoBrush)
                p.setPen(QPen(YELLOW if a.in_use else QColor("#ffffff"), 1.5))
                p.drawEllipse(pt, size + 6, size + 6)
            if lvl > 0.45 or mine:
                p.setPen(alpha(col, int(255 * max(lvl, 0.7 if mine else 0))))
                p.drawText(QRectF(pt.x() + size + 5, pt.y() - 8, 220, 16), Qt.AlignLeft | Qt.AlignVCenter,
                           ("◆ " if a.in_use else "") + a.name)
        # środek = Ty
        p.setPen(Qt.NoPen)
        p.setBrush(YELLOW)
        p.drawEllipse(c, 4, 4)
        paint_scanlines(p, QRectF(c.x() - R, c.y() - R, 2 * R, 2 * R))
        paint_hud(p, QRectF(8, 14, self.width() - 16, self.height() - 22),
                  _("// SONAR · środek = Ty · bliżej = silniejszy sygnał"))

    def blip_at(self, pos):
        best = min(self.blips, key=lambda b: (b[0].x() - pos.x()) ** 2 + (b[0].y() - pos.y()) ** 2, default=None)
        if best and (best[0].x() - pos.x()) ** 2 + (best[0].y() - pos.y()) ** 2 < 14 ** 2:
            return best[1]
        return None

    def mousePressEvent(self, e):
        a = self.blip_at(e.position())
        self.clicked.emit(a.bssid if a else "")

    def mouseMoveEvent(self, e):
        a = self.blip_at(e.position())
        if a:
            QToolTip.showText(e.globalPosition().toPoint(),
                              f"<b>{a.name}</b><br>{BANDS[a.band]['title']} · CH {a.channel} · {a.bandwidth} MHz"
                              f"<br>{a.signal}% (≈{a.dbm:.0f} dBm) · {sec_label(a)}", self)
        else:
            QToolTip.hideText()


class SonarTab(QWidget):
    selected = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.view = SonarView()
        self.view.clicked.connect(self.selected)
        self.band = QComboBox()
        for label, val in [(_("WSZYSTKIE"), None), ("2.4 GHZ", "2.4"), ("5 GHZ", "5"), ("6 GHZ", "6")]:
            self.band.addItem(label, val)
        self.band.currentIndexChanged.connect(self._band)
        self.legend = QLabel()
        self.legend.setTextFormat(Qt.RichText)
        self.legend.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.legend.setMinimumWidth(260)
        self.legend.setWordWrap(True)   # zdanie o wielkości punktu zawija się zamiast ucinać
        self.legend.setStyleSheet(themed(f"background: #0a0816; border: 1px solid #2a2350; border-left: 3px solid {C_CYAN};"
                                         " padding: 10px;"))
        side = QVBoxLayout()
        row = QHBoxLayout()
        row.addWidget(QLabel(_("PASMO")))
        row.addWidget(self.band, 1)
        side.addLayout(row)
        side.addWidget(self.legend, 1)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addWidget(self.view, 3)
        lay.addLayout(side, 1)

    def _band(self):
        self.view.band = self.band.currentData()
        self.refresh(self.view.aps, self.view.selected)

    def refresh(self, aps, selected):
        self.view.set_data(aps, selected)
        shown = [a for a in aps if not self.view.band or a.band == self.view.band]
        rows = []
        for a in sorted(shown, key=lambda a: -a.signal)[:14]:
            col = self.view.band_color(a.band).name()
            rows.append(f"<tr><td style='color:{col}'>●</td><td nowrap>{'◆ ' if a.in_use else ''}{a.name}</td>"
                        f"<td style='color:{signal_verdict(a.dbm)[1]}' align='right'>{a.dbm:.0f}</td></tr>")
        self.legend.setText(themed(
            f"<p style='color:{C_MAGENTA}; font-weight:bold'>// {_('KONTAKTY')}: {len(shown)}</p>"
            f"<p><span style='color:{C_CYAN}'>●</span> 2.4 GHz &nbsp; <span style='color:{C_MAGENTA}'>●</span> 5 GHz"
            f" &nbsp; <span style='color:{C_YELLOW}'>●</span> 6 GHz</p>"
            f"<p style='color:#6b6890'>{_('Wielkość punktu = szerokość kanału. Kąt nie oznacza kierunku – sieć ma po prostu stałe miejsce.')}</p>"
            f"<table cellspacing='0' cellpadding='2'>{''.join(rows)}</table>"))


# --- efekty CRT i glitch ------------------------------------------------------------

class CrtOverlay(QWidget):
    """Przezroczysta warstwa nad całym oknem: winieta, linie skanowania, chwilowy glitch.
    Nie przechwytuje myszy. Rysuje się tylko przy odświeżeniu tego, co pod spodem, więc nie obciąża CPU."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WA_NoSystemBackground)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setStyleSheet("background: transparent;")
        self.crt = True
        self.glitch_on = True
        self.frames = 0
        self.snapshot = None
        self.slices = []
        self.gtimer = QTimer(self)
        self.gtimer.timeout.connect(self._glitch_step)
        self.random = QTimer(self)
        self.random.setSingleShot(True)
        self.random.timeout.connect(self._random_glitch)
        self._schedule()
        self.setGeometry(parent.rect())
        self.raise_()
        self.show()

    def _schedule(self):
        self.random.start(random.randint(45_000, 120_000))

    def _random_glitch(self):
        self.glitch(0.6)
        self._schedule()

    def glitch(self, strength=1.0):
        if not self.glitch_on or self.frames or not self.window().isVisible():
            return
        self.raise_()
        self.hide()                               # zrzut bez samej nakładki
        self.snapshot = self.parentWidget().grab()
        self.show()
        self.strength = strength
        self.frames = 9
        self._new_slices()
        self.gtimer.start(40)

    def _new_slices(self):
        h = self.height()
        n = int(4 + 8 * self.strength)
        self.slices = []
        for _i in range(n):
            y = random.randint(0, max(1, h - 20))
            hh = random.randint(4, int(18 + 40 * self.strength))
            dx = random.choice((-1, 1)) * random.randint(6, int(20 + 60 * self.strength))
            self.slices.append((y, hh, dx))

    def _glitch_step(self):
        self.frames -= 1
        if self.frames <= 0:
            self.gtimer.stop()
            self.snapshot = None
            self.slices = []
        elif self.frames % 2:
            self._new_slices()
        self.update()

    def paintEvent(self, _e):
        if not self.crt and not self.frames:
            return
        p = QPainter(self)
        w, h = self.width(), self.height()
        if self.frames and self.snapshot is not None:
            dpr = self.snapshot.devicePixelRatio()
            for y, hh, dx in self.slices:
                src = QRectF(0, y * dpr, w * dpr, hh * dpr)
                p.drawPixmap(QRectF(dx, y, w, hh), self.snapshot, src)
                p.fillRect(QRectF(0, y, w, hh), alpha(random.choice((CYAN, MAGENTA)), 45))
            p.fillRect(QRectF(0, random.randint(0, h), w, 2), alpha(QColor("#ffffff"), 120))
        if self.crt:
            p.setPen(QPen(QColor(0, 0, 0, 34), 1))
            y = 0
            while y < h:
                p.drawLine(0, y, w, y)
                y += 3
            g = QRadialGradient(QPointF(w / 2, h / 2), max(w, h) * 0.75)
            g.setColorAt(0.0, QColor(0, 0, 0, 0))
            g.setColorAt(0.70, QColor(0, 0, 0, 0))
            g.setColorAt(1.0, QColor(0, 0, 0, 150))
            p.fillRect(self.rect(), g)


# --- okno zależności ------------------------------------------------------------------

ALERT_HOOKS = []


def alert():
    """Alarm: dźwięk + glitch obrazu (jeśli włączony)."""
    sound("alert")
    for hook in list(ALERT_HOOKS):
        try:
            hook()
        except RuntimeError:                 # okno już zamknięte
            ALERT_HOOKS.remove(hook)


def font_available():
    return "JetBrains Mono" in QFontDatabase.families()


class DependencyDialog(QDialog):
    def __init__(self, demo, parent=None):
        super().__init__(parent)
        self.demo = demo
        self.setWindowTitle(_("Diagnostyka systemu"))
        self.setMinimumSize(760, 560)
        self.setStyleSheet(themed("QDialog { background: #07060d; }"))
        self.list = QLabel()
        self.list.setTextFormat(Qt.RichText)
        self.list.setWordWrap(True)
        self.list.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.list.setStyleSheet(themed(f"background: #0a0816; border: 1px solid #2a2350; border-left: 3px solid {C_MAGENTA};"
                                       " padding: 10px;"))
        self.cmd_label = QLabel()
        self.cmd_label.setTextFormat(Qt.RichText)
        self.cmd = QPlainTextEdit()
        self.cmd.setReadOnly(True)
        self.cmd.setMaximumHeight(110)
        self.cmd.setFont(small_font(11, True))
        self.cmd.setStyleSheet(themed(f"QPlainTextEdit {{ background: #000000; color: {C_GREEN}; "
                                      f"border: 1px solid {C_CYAN}; padding: 6px; }}"))
        self.notes = QLabel()
        self.notes.setWordWrap(True)
        self.notes.setStyleSheet(themed("color: #6b6890;"))
        self.copy_btn = QPushButton(_("📋 KOPIUJ POLECENIA"))
        self.copy_btn.clicked.connect(self.copy)
        again = QPushButton(_("⟳ SPRAWDŹ PONOWNIE"))
        again.clicked.connect(self.refresh)
        close = QPushButton(_("ZAMKNIJ"))
        close.clicked.connect(self.accept)
        self.quiet = QCheckBox(_("Nie pokazuj przy starcie, gdy brakuje tylko opcjonalnych dodatków"))
        settings = QSettings("radar-wifi", "radar-wifi")
        self.quiet.setChecked(settings.value("deps_quiet", "false") in (True, "true"))
        self.quiet.toggled.connect(lambda v: QSettings("radar-wifi", "radar-wifi").setValue(
            "deps_quiet", "true" if v else "false"))
        title = QLabel(f"<span style='color:{C_MAGENTA}; font-size:18px; font-weight:bold'>// "
                       f"{_('DIAGNOSTYKA SYSTEMU')}</span>")
        btns = QHBoxLayout()
        btns.addWidget(self.copy_btn)
        btns.addWidget(again)
        btns.addStretch(1)
        btns.addWidget(close)
        lay = QVBoxLayout(self)
        lay.addWidget(title)
        lay.addWidget(self.list, 1)
        lay.addWidget(self.cmd_label)
        lay.addWidget(self.cmd)
        lay.addWidget(self.notes)
        lay.addWidget(self.quiet)
        lay.addLayout(btns)
        self.refresh()

    def refresh(self):
        self.items = check_dependencies(self.demo, SOUNDS is not None and SOUNDS.available, font_available())
        rows = []
        for i in self.items:
            if i["ok"]:
                icon, col = "✔", H_GREEN
            elif i["required"]:
                icon, col = "✕", H_MAGENTA
            else:
                icon, col = "○", H_YELLOW
            kind = _("WYMAGANE") if i["required"] else _("OPCJONALNE")
            rows.append(f"<tr><td style='color:{col}; font-weight:bold'>{icon}</td>"
                        f"<td style='color:{col if not i['ok'] else H_TXT}; font-weight:bold'>{i['name']}</td>"
                        f"<td style='color:{H_DIM}'>{kind}</td><td>{i['what']}</td></tr>")
        self.list.setText(themed(f"<table cellspacing='0' cellpadding='4'>{''.join(rows)}</table>"))
        cmds, notes = install_commands(self.items)
        if cmds:
            self.cmd_label.setText(f"<span style='color:{C_CYAN}; font-weight:bold'>"
                                   f"{_('Skopiuj i wklej w terminalu:')}</span>")
            self.cmd.setPlainText("\n".join(cmds))
            self.cmd.show()
            self.copy_btn.setEnabled(True)
        else:
            self.cmd_label.setText(f"<span style='color:{H_GREEN}; font-weight:bold'>✔ "
                                   f"{_('Wszystko na miejscu – nic nie trzeba instalować.')}</span>")
            self.cmd.hide()
            self.copy_btn.setEnabled(False)
        self.notes.setText("\n".join(notes))
        self.notes.setVisible(bool(notes))

    def copy(self):
        QApplication.clipboard().setText(self.cmd.toPlainText())
        self.copy_btn.setText(_("✔ SKOPIOWANO"))
        QTimer.singleShot(1500, lambda: self.copy_btn.setText(_("📋 KOPIUJ POLECENIA")))

    @staticmethod
    def should_show(demo):
        items = check_dependencies(demo, SOUNDS is not None and SOUNDS.available, font_available())
        if any(i["required"] and not i["ok"] for i in items):
            return True
        quiet = QSettings("radar-wifi", "radar-wifi").value("deps_quiet", "false") in (True, "true")
        return not quiet and any(not i["ok"] for i in items)


# --- ekran startowy -------------------------------------------------------------

class BootOverlay(QWidget):
    done = Signal()

    def __init__(self, parent, lines):
        super().__init__(parent)
        self.text = "\n".join(lines)
        self.pos = 0
        self.fade = 255
        self.phase = "type"
        self.hold = 0
        self.setFocusPolicy(Qt.StrongFocus)
        self.setGeometry(parent.rect())
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._step)
        self.timer.start(16)
        self.show()
        self.raise_()
        self.setFocus()

    def _step(self):
        if self.phase == "type":
            for _i in range(2):
                if self.pos < len(self.text):
                    ch = self.text[self.pos]
                    self.pos += 1
                    if ch not in " .\n" and self.pos % 3 == 0:
                        sound("key")
            if self.pos >= len(self.text):
                self.phase = "hold"
                sound("boot")
        elif self.phase == "hold":
            self.hold += 1
            if self.hold > 40:
                self.phase = "fade"
        else:
            self.fade -= 18
            if self.fade <= 0:
                self.timer.stop()
                self.hide()
                self.done.emit()
                self.deleteLater()
                return
        self.update()

    def skip(self):
        if self.phase != "fade":
            self.pos = len(self.text)
            self.phase = "fade"

    def mousePressEvent(self, _e):
        self.skip()

    def keyPressEvent(self, _e):
        self.skip()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setOpacity(self.fade / 255)
        paint_background(p, QRectF(self.rect()))
        shade = QColor(BG)                  # tło bieżącego motywu, lekko prześwitujące
        shade.setAlpha(230)
        p.fillRect(self.rect(), shade)
        visible = self.text[:self.pos].split("\n")
        p.setFont(small_font(13))
        fh = p.fontMetrics().height() + 4
        x = max(40, self.width() / 2 - 330)
        y = max(40, self.height() / 2 - len(self.text.split("\n")) * fh / 2)
        for i, line in enumerate(visible):
            if i == 0:
                p.setFont(small_font(15, True))
                p.setPen(alpha(MAGENTA, 90))
                p.drawText(QPointF(x, y + 2), line)
                p.setPen(MAGENTA)
                p.drawText(QPointF(x, y), line)
                p.setFont(small_font(13))
            else:
                status = re.search(r"\.{2,} (\S.*)$", line)
                if status and line.endswith(status.group(1)):
                    head = line[:status.start(1)]
                    p.setPen(TXT)
                    p.drawText(QPointF(x, y), head)
                    w = p.fontMetrics().horizontalAdvance(head)
                    ok = status.group(1) in ("OK", "100%")
                    p.setPen(QColor(H_GREEN if ok else H_YELLOW))
                    p.drawText(QPointF(x + w, y), status.group(1))
                else:
                    p.setPen(CYAN)
                    p.drawText(QPointF(x, y), line)
            y += fh
        if self.phase == "type" or int(time.monotonic() * 2) % 2:
            last = visible[-1] if visible else ""
            w = p.fontMetrics().horizontalAdvance(last)
            p.fillRect(QRectF(x + w + 3, y - fh - p.fontMetrics().ascent() + 6, 9, p.fontMetrics().ascent()), CYAN)
        paint_scanlines(p, QRectF(self.rect()))
        p.setFont(small_font(9))
        p.setPen(AXIS_TXT)
        p.drawText(QRectF(0, self.height() - 34, self.width(), 20), Qt.AlignCenter,
                   _("[ kliknij lub naciśnij klawisz, aby pominąć ]"))


# --- okno główne -------------------------------------------------------------

class SqueezeTabBar(QTabBar):
    """Pasek zakładek, który przy wąskim oknie zmniejsza tylko poziome odstępy wokół tekstu zakładek
    (z PAD do MIN_PAD z każdej strony) – nie przycina tekstu i nie przewija się.
    Poziomy odstęp nie pochodzi z QSS (tam jest 0), tylko z tabSizeHint(); tekst jest rysowany na środku zakładki,
    więc przy wolnym miejscu zakładki wyglądają dokładnie jak przy dawnym „padding: 8px 20px”."""
    PAD, MIN_PAD = 20, 8

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("QTabBar::tab { padding-left: 0px; padding-right: 0px; }")

    def tabSizeHint(self, index):
        s = super().tabSizeHint(index)
        return QSize(s.width() + 2 * self.PAD, s.height())

    def minimumTabSizeHint(self, index):
        s = super().tabSizeHint(index)
        return QSize(s.width() + 2 * self.MIN_PAD, s.height())

    def minimumSizeHint(self):
        return QSize(sum(self.minimumTabSizeHint(i).width() for i in range(self.count())),
                     self.sizeHint().height())


class ElideLabel(QLabel):
    """Jednowierszowa etykieta, która nie wyznacza szerokości okna: gdy brakuje miejsca, tekst jest
    przycinany z wielokropkiem (…), a pełny tekst widać w podpowiedzi. Przy wolnym miejscu wygląda jak zwykły QLabel."""

    def __init__(self, min_width=90, parent=None):
        super().__init__(parent)
        self._full = ""
        self._color = None
        self._min_width = min_width
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)

    def set_full_text(self, text, color):
        self._full = text
        self._color = color
        self.setToolTip(text)
        self.updateGeometry()
        self.update()

    def full_text(self):
        return self._full

    def sizeHint(self):
        m = self.contentsMargins()
        return QSize(self.fontMetrics().horizontalAdvance(self._full) + m.left() + m.right() + 2,
                     super().sizeHint().height())

    def minimumSizeHint(self):
        return QSize(self._min_width, super().minimumSizeHint().height())

    def paintEvent(self, e):
        p = QPainter(self)
        r = self.contentsRect()
        if self._color:
            p.setPen(QColor(self._color))
        p.drawText(r, Qt.AlignVCenter | Qt.AlignLeft,
                   self.fontMetrics().elidedText(self._full, Qt.ElideRight, r.width()))


class MainWindow(QMainWindow):
    language_changed = Signal(str)
    theme_changed = Signal(str)

    def __init__(self, demo=False, state=None):
        super().__init__()
        self.demo = demo
        self.setWindowTitle("RADAR//WIFI" + (" – DEMO" if demo else ""))
        self.resize(1240, 860)
        self.selected = ""
        self.aps = []
        if state:                            # przebudowa po zmianie języka – przejmij działający skaner
            self.scanner = state["scanner"]
            self.scanner.setParent(self)
        else:
            self.scanner = DemoScanner(self) if demo else NmcliScanner(self)
        self.scanner.result.connect(self.on_result)
        self.scanner.error.connect(self.on_error)
        # obiekty żyjące dłużej niż okno (przechodzą do nowego okna przy zmianie języka)
        if state:
            self.sigsrc, self.ping, self.wf = state["sigsrc"], state["ping"], state["wf"]
            self.sigsrc.setParent(self)
            self.ping.setParent(self)
        else:
            self.sigsrc = SignalSource(demo, self)
            self.ping = PingMonitor(self)
            self.wf = WaterfallData()
        self.had_link = False

        self.tabs = QTabWidget()
        self.tabs.setTabBar(SqueezeTabBar())
        self.tabs.setUsesScrollButtons(False)   # pasek zakładek nigdy się nie przewija – wlicza się do min. szerokości okna
        self.tabs.setElideMode(Qt.ElideNone)
        self.diag = DiagnosisTab()
        self.tabs.addTab(self.diag, _("▣ DIAGNOZA"))
        self.band_tabs = {}
        for b in ("2.4", "5", "6"):
            t = BandTab(b)
            t.selected.connect(self.on_select)
            self.band_tabs[b] = t
            self.tabs.addTab(t, BANDS[b]["title"].upper())
        self.waterfall = WaterfallTab(self.wf)
        self.tabs.addTab(self.waterfall, _("≋ WODOSPAD"))
        self.sonar = SonarTab()
        self.sonar.selected.connect(self.on_select)
        self.tabs.addTab(self.sonar, _("◉ SONAR"))
        self.hunter = HunterTab(self.sigsrc)
        self.tabs.addTab(self.hunter, _("◎ ŁOWCA"))
        self.pingtab = PingTab(self.ping)
        self.tabs.addTab(self.pingtab, "⇄ PING")
        self.speed = SpeedTab(self.current_signal)
        self.tabs.addTab(self.speed, _("⚡ PRĘDKOŚĆ"))
        self.history = HistoryTab()
        self.tabs.addTab(self.history, _("HISTORIA"))

        self.interval = QSpinBox()
        self.interval.setRange(2, 120)
        self.interval.setValue(5)
        self.interval.setSuffix(" s")
        self.interval.valueChanged.connect(lambda v: self.timer.setInterval(v * 1000))
        self.btn = QPushButton(_("▶ SKANUJ"))
        self.btn.clicked.connect(self.scan)
        self.pause = QCheckBox(_("PAUZA"))
        self.rescan = QCheckBox(_("AKTYWNY SKAN"))
        self.rescan.setChecked(True)
        self.rescan.setToolTip(_("Wymusza nowe skanowanie przy każdym odświeżeniu.\n"
                                 "Wyłącz, by tylko odczytywać wyniki, które NetworkManager zbiera sam."))
        self.rescan.toggled.connect(lambda v: setattr(self.scanner, "rescan", v))
        self.status = ElideLabel()
        self.set_status(_("INICJALIZACJA SKANERA…"), H_YELLOW)

        title = QLabel(f"<span style='color:{C_MAGENTA}'>▚▞</span> "
                       f"<span style='color:{C_CYAN}'>RADAR</span><span style='color:{C_MAGENTA}'>//</span>"
                       f"<span style='color:{C_YELLOW}'>WIFI</span>")
        title.setStyleSheet(themed("font-size: 22px; font-weight: bold;"))
        sub = QLabel("NETRUNNER SPECTRUM ANALYZER · v2.077" + ("  [DEMO]" if demo else ""))
        sub.setStyleSheet(themed("color: #6b6890; font-size: 10px;"))
        tbox = QVBoxLayout()
        tbox.setSpacing(0)
        tbox.addWidget(title)
        tbox.addWidget(sub)

        bar = QHBoxLayout()
        bar.addLayout(tbox)
        bar.addSpacing(30)
        lbl = QLabel(_("CYKL"))
        lbl.setStyleSheet(themed("color: #6b6890;"))
        bar.addWidget(lbl)
        bar.addWidget(self.interval)
        bar.addWidget(self.btn)
        bar.addSpacing(8)
        bar.addWidget(self.pause)
        bar.addWidget(self.rescan)
        bar.addStretch(1)
        bar.addWidget(self.status)
        bar.addSpacing(12)
        self.lang_btn = QPushButton(_("🌐 JĘZYKI"))
        menu = QMenu(self.lang_btn)
        group = QActionGroup(menu)
        group.setExclusive(True)
        for code, name in LANGUAGES:
            act = menu.addAction(name)
            act.setCheckable(True)
            act.setChecked(code == LANG)
            act.setData(code)
            group.addAction(act)
        group.triggered.connect(lambda act: self.language_changed.emit(act.data()))
        self.lang_btn.setMenu(menu)
        bar.addWidget(self.lang_btn)

        self.opt_btn = QPushButton(_("⚙ OPCJE"))
        om = QMenu(self.opt_btn)
        settings = QSettings("radar-wifi", "radar-wifi")
        self.act_sound = om.addAction(_("🔊 DŹWIĘKI"))
        self.act_sound.setCheckable(True)
        if SOUNDS and SOUNDS.available:
            self.act_sound.setChecked(SOUNDS.enabled)
        else:
            self.act_sound.setEnabled(False)
            self.act_sound.setText(themed(_("🔇 DŹWIĘKI (brak qt6-multimedia)")))
        self.act_sound.toggled.connect(self.toggle_sound)
        self.act_boot = om.addAction(_("▶ ANIMACJA STARTOWA"))
        self.act_boot.setCheckable(True)
        self.act_boot.setChecked(settings.value("boot", "true") in (True, "true"))
        self.act_boot.toggled.connect(lambda v: QSettings("radar-wifi", "radar-wifi").setValue("boot", "true" if v else "false"))
        self.act_crt = om.addAction(_("📺 EFEKT CRT"))
        self.act_crt.setCheckable(True)
        self.act_crt.setChecked(settings.value("crt", "true") in (True, "true"))
        self.act_glitch = om.addAction(_("⚡ GLITCH PRZY ALARMACH"))
        self.act_glitch.setCheckable(True)
        self.act_glitch.setChecked(settings.value("glitch", "true") in (True, "true"))
        tm = om.addMenu(_("🎨 MOTYW"))
        tg = QActionGroup(tm)
        tg.setExclusive(True)
        for key, th in THEMES.items():
            act = tm.addAction(th["name"])
            act.setCheckable(True)
            act.setChecked(key == THEME)
            act.setData(key)
            tg.addAction(act)
        tg.triggered.connect(lambda act: self.theme_changed.emit(act.data()))
        om.addSeparator()
        om.addAction(_("🧩 SPRAWDŹ ZALEŻNOŚCI")).triggered.connect(self.show_deps)
        self.opt_btn.setMenu(om)
        bar.addWidget(self.opt_btn)

        line = QWidget()                     # neonowa linia pod nagłówkiem
        line.setFixedHeight(2)
        line.setStyleSheet(themed(f"background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {C_MAGENTA},"
                           f" stop:0.5 {C_CYAN}, stop:1 {css_rgba(C_CYAN, 0)});"))

        central = QWidget()
        lay = QVBoxLayout(central)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.addLayout(bar)
        lay.addWidget(line)
        lay.addSpacing(6)
        lay.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

        self.timer = QTimer(self)
        self.timer.setInterval(self.interval.value() * 1000)
        self.timer.timeout.connect(lambda: None if self.pause.isChecked() else self.scan())
        self.timer.start()
        self.hist_timer = QTimer(self)      # płynne przesuwanie wykresu historii
        self.hist_timer.timeout.connect(self.history.view.update)
        self.hist_timer.start(1000)
        self.anim = QTimer(self)            # wiązka radaru (tylko widoczna zakładka)
        self.anim.timeout.connect(self.animate)
        self.anim.start(33)
        self.crt = CrtOverlay(self)
        self.crt.crt = self.act_crt.isChecked()
        self.crt.glitch_on = self.act_glitch.isChecked()
        self.act_crt.toggled.connect(self.toggle_crt)
        self.act_glitch.toggled.connect(self.toggle_glitch)
        ALERT_HOOKS.append(self.crt.glitch)
        if state:
            self.restore_state(state)
        else:
            QTimer.singleShot(0, self.scan)
            if self.act_boot.isChecked():
                self.boot = BootOverlay(self, boot_lines(shutil.which("nmcli") is not None, demo))
                self.boot.done.connect(self.after_boot)
            else:
                QTimer.singleShot(400, self.after_boot)

    def after_boot(self):
        self.crt.raise_()
        if DependencyDialog.should_show(self.demo):
            self.show_deps()

    def show_deps(self):
        DependencyDialog(self.demo, self).exec()

    def closeEvent(self, e):
        self.speed.shutdown()
        super().closeEvent(e)

    def toggle_crt(self, on):
        self.crt.crt = on
        self.crt.update()
        QSettings("radar-wifi", "radar-wifi").setValue("crt", "true" if on else "false")

    def toggle_glitch(self, on):
        self.crt.glitch_on = on
        QSettings("radar-wifi", "radar-wifi").setValue("glitch", "true" if on else "false")
        if on:
            self.crt.glitch(0.7)

    def current_signal(self):
        s = self.hunter.recent(5)
        if s:
            return sum(s) / len(s)
        cur = [a for a in self.aps if a.in_use]
        return cur[0].dbm if cur else None

    def resizeEvent(self, e):
        super().resizeEvent(e)
        crt = getattr(self, "crt", None)
        if crt is not None:
            crt.setGeometry(self.rect())
        boot = getattr(self, "boot", None)
        if boot is not None:
            try:
                boot.setGeometry(self.rect())
            except RuntimeError:            # już usunięty
                self.boot = None

    def toggle_sound(self, on):
        if SOUNDS:
            SOUNDS.enabled = on
            QSettings("radar-wifi", "radar-wifi").setValue("sound", "true" if on else "false")
            if on:
                sound("blip")

    def export_state(self):
        self.timer.stop()
        self.anim.stop()
        self.hist_timer.stop()
        self.scanner.result.disconnect(self.on_result)
        self.scanner.error.disconnect(self.on_error)
        self.hunter.detach()
        self.pingtab.detach()
        self.speed.shutdown()
        if self.crt.glitch in ALERT_HOOKS:
            ALERT_HOOKS.remove(self.crt.glitch)
        return dict(scanner=self.scanner, sigsrc=self.sigsrc, ping=self.ping, wf=self.wf,
                    hunter=(self.hunter.samples, self.hunter.peak, self.hunter.peak_t, self.hunter.link),
                    wfband=self.waterfall.band.currentIndex(), had_link=self.had_link,
                    aps=self.aps, selected=self.selected,
                    hist=self.history.view.hist, meta=self.history.view.meta, ema=self.diag.ema,
                    interval=self.interval.value(), pause=self.pause.isChecked(),
                    rescan=self.rescan.isChecked(), tab=self.tabs.currentIndex(),
                    hband=self.history.band.currentIndex(), hwin=self.history.win.currentIndex(),
                    empty=self.diag.show_empty.isChecked(), geometry=self.window_geometry())

    def window_geometry(self):
        """Rozmiar, pozycja i stan okna – do przeniesienia 1:1 do nowego okna (zmiana języka / motywu).
        Nie używamy saveGeometry()/restoreGeometry(): restoreGeometry() „dopasowuje” okno większe niż ekran
        (zmniejsza je do dostępnego obszaru), a wtedy nowe okno dostaje rozmiar minimalny."""
        st = self.windowState()
        normal = self.normalGeometry() if st & (Qt.WindowMaximized | Qt.WindowFullScreen) else self.geometry()
        return dict(rect=QRect(normal), state=st & (Qt.WindowMaximized | Qt.WindowFullScreen))

    def restore_state(self, st):
        self.interval.setValue(st["interval"])
        self.pause.setChecked(st["pause"])
        self.rescan.setChecked(st["rescan"])
        self.history.band.setCurrentIndex(st["hband"])
        self.history.win.setCurrentIndex(st["hwin"])
        self.diag.show_empty.setChecked(st["empty"])
        self.history.view.hist = st["hist"]
        self.history.view.meta = st["meta"]
        self.diag.ema = st["ema"]
        self.selected = st["selected"]
        samples, self.hunter.peak, self.hunter.peak_t, self.hunter.link = st["hunter"]
        self.hunter.samples.extend(samples)
        self.waterfall.band.setCurrentIndex(st["wfband"])
        self.had_link = st["had_link"]
        g = st["geometry"]                   # przed show(): stan okna zadziała przy pokazaniu
        if g["rect"].isValid():
            self.setGeometry(g["rect"])
        self.setWindowState(g["state"])
        if st["aps"]:
            self.aps = st["aps"]
            self.diag.set_data(self.aps)
            self.refresh()
            self.set_status(_("LINK OK · {t} · {n} WĘZŁÓW", t=time.strftime('%H:%M:%S'), n=len(self.aps)))
        else:
            QTimer.singleShot(0, self.scan)
        self.tabs.setCurrentIndex(st["tab"])

    def animate(self):
        w = self.tabs.currentWidget()
        if self.pause.isChecked():
            return
        if isinstance(w, BandTab):
            w.spectrum.update()
        elif w is self.sonar:
            w.view.update()

    def set_status(self, text, color=H_GREEN):
        self.status.set_full_text("> " + text, color)

    def scan(self):
        if not self.scanner.busy():
            self.set_status(_("SKANOWANIE ETERU…"), H_YELLOW)
            self.scanner.scan()

    def on_error(self, msg):
        self.set_status("ERR: " + msg, H_MAGENTA)
        self.status.setToolTip(msg)

    def on_result(self, aps):
        self.aps = aps
        now = time.monotonic()
        self.history.view.add(aps, now)
        self.wf.add(aps, now)
        self.diag.set_data(aps)
        self.refresh()
        link = any(a.in_use for a in aps)
        if self.had_link and not link and not self.demo:
            alert()                              # Twoja sieć zniknęła / rozłączono
        else:
            sound("blip")
        self.had_link = link
        self.set_status(_("LINK OK · {t} · {n} WĘZŁÓW", t=time.strftime('%H:%M:%S'), n=len(aps)))

    def refresh(self):
        for b, tab in self.band_tabs.items():
            sub = [a for a in self.aps if a.band == b]
            tab.set_data(sub, self.selected)
            self.tabs.setTabText(self.tabs.indexOf(tab), f"{BANDS[b]['title'].upper()} [{len(sub):02d}]")
        self.history.view.selected = self.selected
        self.history.view.update()
        own = find_own(self.aps, self.diag.manual or None)
        self.waterfall.refresh(own)
        self.sonar.refresh(self.aps, self.selected)
        cur = [a for a in self.aps if a.in_use]
        self.hunter.set_network(cur[0] if cur else (own[0] if own else None))

    def on_select(self, bssid):
        self.selected = bssid
        self.refresh()


def css_rgba(color, alpha):
    """Kolor motywu (np. C_CYAN) z przezroczystością, do QSS: css_rgba(C_CYAN, 40) → 'rgba(0, 240, 255, 40)'."""
    c = QColor(color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {alpha})"


def build_qss():
    return themed(f"""
* {{ font-family: "JetBrains Mono", "Fira Code", "Hack", "Source Code Pro", "DejaVu Sans Mono", monospace; }}
QMainWindow, QWidget {{ background: #07060d; color: #d6d4f0; font-size: 12px; }}
QLabel {{ background: transparent; }}
QTabWidget::pane {{ border: 1px solid #2a2350; border-top: 1px solid {C_MAGENTA}; top: -1px; }}
QTabBar::tab {{ background: transparent; color: #6b6890; padding: 8px 20px; margin-right: 4px;
               border: 1px solid #1f1a3a; border-bottom: none; font-weight: bold; }}
QTabBar::tab:selected {{ color: {C_CYAN}; background: #0d0a1c; border: 1px solid {C_CYAN}; border-bottom: none; }}
QTabBar::tab:hover:!selected {{ color: {C_MAGENTA}; border-color: {C_MAGENTA}; }}
QPushButton {{ color: {C_CYAN}; background: transparent; border: 1px solid {C_CYAN}; padding: 6px 16px;
               font-weight: bold; }}
QPushButton:hover {{ background: {css_rgba(C_CYAN, 40)}; }}
QPushButton:pressed, QPushButton:checked {{ background: {C_CYAN}; color: #07060d; }}
QPushButton:disabled {{ color: #3a3560; border-color: #2a2350; }}
QLineEdit {{ background: #0d0a1c; color: {C_YELLOW}; border: 1px solid #2a2350; padding: 4px 6px; }}
QLineEdit:focus {{ border-color: {C_YELLOW}; }}
QSpinBox, QComboBox {{ background: #0d0a1c; color: {C_YELLOW}; border: 1px solid #2a2350; padding: 4px 6px; }}
QSpinBox:focus, QComboBox:focus, QSpinBox:hover, QComboBox:hover {{ border-color: {C_YELLOW}; }}
QComboBox QAbstractItemView {{ background: #0d0a1c; color: #d6d4f0; border: 1px solid {C_MAGENTA};
                               selection-background-color: {C_MAGENTA}; selection-color: #07060d; }}
QCheckBox {{ color: #d6d4f0; spacing: 6px; }}
QCheckBox::indicator {{ width: 12px; height: 12px; border: 1px solid {C_MAGENTA}; background: transparent; }}
QCheckBox::indicator:checked {{ background: {C_MAGENTA}; }}
QTableWidget {{ background: #0a0816; alternate-background-color: #0e0b1e; border: 1px solid #2a2350;
                selection-background-color: {css_rgba(C_MAGENTA, 70)}; selection-color: #ffffff; outline: 0; }}
QTableWidget::item {{ padding: 2px 6px; border-bottom: 1px solid #141029; }}
QTableWidget::item:selected {{ background: {css_rgba(C_MAGENTA, 70)}; color: #ffffff; }}
QHeaderView::section {{ background: #110d24; color: {C_CYAN}; border: none; border-bottom: 1px solid {C_MAGENTA};
                        padding: 6px; font-weight: bold; }}
QSplitter::handle {{ background: #2a2350; }}
QSplitter::handle:hover {{ background: {C_MAGENTA}; }}
QScrollBar:vertical {{ background: #0a0816; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: #2a2350; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {C_MAGENTA}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QScrollBar:horizontal {{ background: #0a0816; height: 10px; }}
QScrollBar::handle:horizontal {{ background: #2a2350; min-width: 24px; }}
QToolTip {{ background: #0d0a1c; color: {C_CYAN}; border: 1px solid {C_CYAN}; padding: 5px; }}
QPushButton::menu-indicator {{ width: 0; }}
QMenu {{ background: #0d0a1c; color: #d6d4f0; border: 1px solid {C_CYAN}; padding: 4px; }}
QMenu::item {{ padding: 6px 24px 6px 26px; }}
QMenu::item:selected {{ background: {C_MAGENTA}; color: #07060d; }}
QMenu::indicator {{ width: 10px; height: 10px; left: 8px; border: 1px solid {C_MAGENTA}; }}
QMenu::indicator:checked {{ background: {C_MAGENTA}; }}
""")


def cyber_theme(app):
    app.setStyle("Fusion")
    pal = QPalette()
    for role, c in [(QPalette.Window, "#07060d"), (QPalette.WindowText, "#d6d4f0"),
                    (QPalette.Base, "#0a0816"), (QPalette.AlternateBase, "#0e0b1e"),
                    (QPalette.Text, "#d6d4f0"), (QPalette.Button, "#0d0a1c"),
                    (QPalette.ButtonText, C_CYAN), (QPalette.Highlight, C_MAGENTA),
                    (QPalette.HighlightedText, "#ffffff"), (QPalette.ToolTipBase, "#0d0a1c"),
                    (QPalette.ToolTipText, C_CYAN), (QPalette.PlaceholderText, "#6b6890")]:
        pal.setColor(role, QColor(themed(c)))
    app.setPalette(pal)
    app.setFont(small_font(10))
    app.setStyleSheet(build_qss())


def main():
    ap = argparse.ArgumentParser(description="Radar Wi-Fi – analizator okolicznych sieci")
    ap.add_argument("--demo", action="store_true", help="pokaż przykładowe dane zamiast skanowania")
    ap.add_argument("--screenshot", help=argparse.SUPPRESS)
    args = ap.parse_args()
    global LANG
    LANG = console_lang()
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.environ.get("QT_QPA_PLATFORM")):
        print(_("Brak środowiska graficznego (DISPLAY / WAYLAND_DISPLAY). Uruchom program z pulpitu."),
              file=sys.stderr)
        sys.exit(1)
    app = QApplication(sys.argv)
    app.setApplicationName("Radar Wi-Fi")
    settings = QSettings("radar-wifi", "radar-wifi")
    default = lang_from_locale(QLocale.system().name())
    LANG = str(settings.value("lang", default))
    if LANG not in dict(LANGUAGES):
        LANG = "en"
    apply_theme(str(settings.value("theme", "cyberpunk")))
    cyber_theme(app)
    global SOUNDS
    SOUNDS = SoundBank()
    SOUNDS.enabled = settings.value("sound", "true") in (True, "true")
    items = check_dependencies(args.demo, SOUNDS.available, font_available())
    console_report(items, *install_commands(items))
    holder = {}

    def open_window(state=None):
        w = MainWindow(demo=args.demo, state=state)
        w.language_changed.connect(switch_language)
        w.theme_changed.connect(switch_theme)
        holder["w"] = w
        w.show()
        return w

    def rebuild():
        old = holder["w"]
        state = old.export_state()
        open_window(state)
        old.close()
        old.deleteLater()

    def switch_language(code):
        global LANG
        if code == LANG:
            return
        LANG = code
        settings.setValue("lang", code)
        rebuild()

    def switch_theme(key):
        if key == THEME:
            return
        apply_theme(key)
        settings.setValue("theme", key)
        cyber_theme(app)
        rebuild()

    w = open_window()
    if args.screenshot:
        def shot():
            holder["w"].grab().save(args.screenshot)
            app.quit()
        QTimer.singleShot(1500, shot)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
