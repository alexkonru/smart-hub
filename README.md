<div align="center">

# SmartHub

**Локальный хаб умного дома на Rust: Tuya, eWeLink и камеры — из одной панели, с доступом откуда угодно.**

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Axum](https://img.shields.io/badge/Axum-0.7-blue)](https://github.com/tokio-rs/axum)
[![Tauri](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)](https://tauri.app/)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?logo=android&logoColor=white)](https://developer.android.com/)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## Содержание

- [О проекте](#о-проекте)
- [Возможности](#возможности)
- [Архитектура](#архитектура)
- [Технологический стек](#технологический-стек)
- [Требования](#требования)
- [Быстрый старт](#быстрый-старт)
- [Запуск в продакшене](#запуск-в-продакшене)
- [Конфигурация](#конфигурация)
- [API](#api)
- [Маршруты мобильного клиента](#маршруты-мобильного-клиента)
- [Структура проекта](#структура-проекта)
- [Безопасность](#безопасность)
- [Диагностика](#диагностика)
- [Ограничения](#ограничения)
- [Лицензия](#лицензия)

---

## О проекте

**SmartHub** — это self-hosted решение для управления умным домом без зависимости от облака производителя. Сервер на Rust находит устройства Tuya и eWeLink в локальной сети, управляет ими напрямую по локальным протоколам, ведёт телеметрию в SQLite, показывает веб-интерфейс, поддерживает камеры с детекцией движения, автоматизации и профили помещений.

Для доступа вне дома предусмотрены собственный VPS-релей, UDP hole punching (P2P) и Android-приложение на Tauri 2 с автоматическим выбором маршрута **LAN → P2P → VPS**.

Проект состоит из трёх независимых компонентов:

| Компонент | Каталог | Назначение |
|---|---|---|
| **SmartHub Hub** | `src/` | Основной сервер: веб-интерфейс, API, обнаружение и управление устройствами, SQLite, автоматизации, камеры |
| **SmartHub VPS Relay** | `vps-relay/` | Ретранслятор удалённого доступа: HTTP-прокси, UDP-rendezvous, P2P и прокси к облачным API |
| **SmartHub Mobile** | `mobile-client/src-tauri/` | Android-приложение на Tauri 2, использующее общий веб-интерфейс из `static/index.html` |

--- 

## Возможности

### Устройства

- **Tuya LAN**: автообнаружение через UDP broadcast на портах `6666`, `6667`, `7000`; протоколы `3.3` (AES-ECB + CRC32), `3.4` и `3.5` (AES-GCM/HMAC); локальное управление по TCP без облака.
- **eWeLink / Sonoff**: обнаружение через mDNS, облачная синхронизация аккаунта, локальное управление по HTTP с AES-шифрованием.
- **Tuya OpenAPI**: синхронизация списка устройств, DP-карт и локальных ключей по `access_id` / `access_secret`; регионы EU, WE, CN, US.
- **Камеры**: ONVIF/RTSP (iCSee/XMEye, V380, Tapo/Dahua, произвольный URL), снимки через HTTP или `ffmpeg`, детекция движения по яркостной сетке 64×36, маскирование паролей в журналах.

### Интерфейс и логика

- **Веб-интерфейс**: плиточная сетка устройств и групп, графики телеметрии, мобильная вёрстка, тёмная и светлая темы.
- **Профили** (например, «Дом» и «Дача»): отдельные наборы устройств, настроек, телеметрии и правил.
- **Автоматизации**: правила по порогу датчиков (температура, влажность, мощность, движение) и по расписанию, защита от повторных срабатываний и учёт текущего состояния устройства.
- **Телеметрия**: история метрик в SQLite с автоматической очисткой записей старше 30 дней.

### Удалённый доступ

- VPS-релей на TCP/UDP `4000`: HTTP-прокси, UDP-rendezvous и прокси к облачным API.
- STUN и определение внешнего адреса, P2P через UDP hole punching, fallback на HTTP-релей.
- Пароль доступа к панели и API, push-уведомления Android о движении камер.

---

## Архитектура

```text
┌──────────────────────┐        LAN / P2P / VPS        ┌───────────────────────┐
│  Браузер / Android   │ ────────────────────────────▶ │       SmartHub        │
│  static/index.html   │                               │ axum + tokio + SQLite │
└──────────────────────┘                               └───────────┬───────────┘
                                                                   │
                     ┌─────────────────────────────────────────────┼───────────────────────────┐
                     │                    │                        │                           │
                     ▼                    ▼                        ▼                           ▼
             Tuya LAN UDP/TCP     eWeLink mDNS/HTTP      Tuya OpenAPI / eWeLink        RTSP / HTTP камеры
              6666/6667/7000         5353 / 8081                облачные API           ffmpeg + снимки
                                                                   │
                                                                   ▼
                                                         ┌───────────────────────┐
                                                         │  SmartHub VPS Relay   │
                                                         │   TCP + UDP :4000     │
                                                         └───────────────────────┘
```

Внутри хаба работают фоновые задачи: обнаружение устройств, локальный и облачный опросы, снимки камер и детекция движения, движок автоматизаций, адаптивная сеть (STUN/P2P/VPS) и обслуживание БД.

---

## Технологический стек

| Слой | Технологии |
|---|---|
| Бэкенд | Rust 2024, Tokio, Axum 0.7, SQLite (`rusqlite` bundled) |
| Протоколы | Tuya LAN 3.3/3.4/3.5, Tuya OpenAPI, eWeLink Cloud/LAN, ONVIF/RTSP, mDNS, STUN, UDP hole punching |
| Криптография | AES-ECB/CBC/GCM, HMAC, SHA-256, MD5, CRC32 |
| Интерфейс | Встроенный SPA (`static/index.html`), без сборщика и внешних зависимостей |
| Мобильный клиент | Tauri 2, Rust, `tauri-plugin-notification` |
| VPS-релей | Axum + Tokio, TCP и UDP на одном порту |

---

## Требования

### Бэкенд

- Rust `1.85+` (edition 2024).
- Linux (часть диагностики Wi-Fi канала и ARP-сканирования ориентирована на Linux).
- `ffmpeg` — для RTSP-снимков и детекции движения (опционально; без него доступны HTTP-снимки).
- `NetworkManager` (`nmcli`) — опционально, для анализа Wi-Fi канала.

### VPS-релей

- Rust `1.85+`.
- Открытые порты `4000/tcp` и `4000/udp`.

### Android-приложение

Проверенная конфигурация сборки:

| Компонент | Версия |
|---|---|
| Rust | `1.100.0` |
| Tauri CLI | `2.11.4` |
| Android SDK Platform | `34` |
| Android Build Tools | `34.0.0` |
| Android NDK | `26.1.10909125` |
| JDK | `17` |
| Gradle | `8.14.3` (скачивается wrapper-ом) |

Rust-таргеты:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
```

Переменные окружения:

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_SDK_ROOT="$HOME/Android/Sdk"
export NDK_HOME="$HOME/Android/Sdk/ndk/26.1.10909125"
export JAVA_HOME="/usr/lib/jvm/java-17-openjdk"
```

---

## Быстрый старт

### Хаб

1. Создайте `.env` в корне проекта:

```bash
cp src/.env.example .env
```

2. Минимально заполните `HUB_PORT`, `DB_FILE` и `AUTH_SALT`:

```dotenv
HUB_PORT=3000
DB_FILE=smart_hub.db
AUTH_SALT=change-me-to-a-random-string
DEFAULT_STUN_SERVER=stun.cloudflare.com:3478
```

3. Запустите сервер:

```bash
cargo run --release
```

4. Откройте <http://127.0.0.1:3000>.

При первом запуске создаются SQLite-база `smart_hub.db` и профиль `home` («Основной дом»). Устройства в локальной сети появляются после UDP broadcast; кнопка сканирования в интерфейсе запускает дополнительный проход по подсети.

> `.env` читается из текущего рабочего каталога. Запускайте сервер из корня проекта, где лежит `.env`.

Пароль панели, адрес VPS и `RELAY_SECRET` также задаются из интерфейса: вкладка **«Сеть» → «Настройки VPS и пароля доступа»**. После установки пароля защищённые маршруты требуют заголовок `Authorization: Bearer <пароль-или-токен>`.

### VPS-релей

```bash
cd vps-relay
RELAY_SECRET='long-random-secret' PORT=4000 cargo run --release
```

Релей слушает одновременно TCP и UDP на одном порту: UDP используется для STUN/rendezvous и P2P, TCP — для HTTP-релея и прокси к облачным API.

На хабе укажите в `.env`:

```dotenv
DEFAULT_VPS_URL=http://<vps-ip>:4000
RELAY_SECRET=long-random-secret
```

Для публичного использования поставьте релей за TLS reverse-proxy (Caddy/Nginx) и ограничьте доступ файрволом. Порт `4000/udp` должен быть открыт напрямую.

### Android APK

Все команды выполняются из `mobile-client/src-tauri`.

1. Установите Android-таргеты и переменные окружения (см. [Требования](#требования)).
2. Сгенерируйте Android-проект:

```bash
cd mobile-client/src-tauri
cargo tauri android init --ci
```

3. Соберите release APK:

```bash
cargo tauri android build --apk
```

Результат:

```text
mobile-client/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk
```

4. Подпишите APK:

```bash
UNSIGNED=mobile-client/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk
ALIGNED=/tmp/SmartHub-aligned.apk
OUT=dist/SmartHub-0.1.0-universal-release.apk

mkdir -p dist
"$ANDROID_HOME/build-tools/34.0.0/zipalign" -p -f 4 "$UNSIGNED" "$ALIGNED"
"$ANDROID_HOME/build-tools/34.0.0/apksigner" sign \
  --ks "$HOME/.android/smarthub-release.jks" \
  --ks-key-alias smarthub \
  --out "$OUT" "$ALIGNED"
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify --verbose "$OUT"
```

Если keystore ещё нет:

```bash
keytool -genkeypair \
  -keystore "$HOME/.android/smarthub-release.jks" \
  -alias smarthub \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -dname "CN=SmartHub Mobile, OU=Mobile, O=SmartHub, C=RU"
```

> Храните keystore и пароль **вне репозитория** и сделайте резервную копию: без него нельзя выпускать обновления поверх установленного APK. Каталоги `gen/android/`, `dist/`, `*.apk`, `*.jks`, `*.keystore` уже исключены из Git.

Готовый подписанный APK после сборки лежит в `dist/SmartHub-0.1.0-universal-release.apk`.

#### Встроенный адрес VPS

Мобильный клиент берёт `DEFAULT_VPS_URL` на этапе компиляции:

```bash
DEFAULT_VPS_URL="https://smart-hub.example.com" cargo tauri android build --apk
```

Без этого адрес задаётся вручную в приложении. Не встраивайте в APK приватные ключи и пароли.

#### Другие платформы

- Desktop-сборка Tauri: `cargo tauri build` из `mobile-client/src-tauri` (нужны WebKitGTK и системные зависимости).
- iOS-проект не настроен и не проверялся.

---

## Запуск в продакшене

### Systemd-юнит хаба

```ini
# /etc/systemd/system/smarthub.service
[Unit]
Description=SmartHub Home Hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=smarthub
WorkingDirectory=/opt/smarthub
ExecStart=/opt/smarthub/smart-hub
Restart=on-failure
RestartSec=3
# .env читается из WorkingDirectory

[Install]
WantedBy=multi-user.target
```

### Systemd-юнит VPS-релея

```ini
# /etc/systemd/system/smarthub-relay.service
[Unit]
Description=SmartHub VPS Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
Environment=PORT=4000
EnvironmentFile=/etc/smarthub-relay.env
ExecStart=/usr/local/bin/smart-hub-vps
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Файл `/etc/smarthub-relay.env` (права `600`):

```dotenv
RELAY_SECRET=replace-with-a-long-random-secret
```

Активация:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now smarthub.service smarthub-relay.service
```

### Публикация хаба

Порт `3000` не рассчитан на прямой выход в интернет: используйте VPN, SSH-туннель или reverse-proxy с HTTPS. Для удалённого доступа мобильного клиента достаточно VPS-релея на `4000/tcp` и `4000/udp`.

---

## Конфигурация

### Переменные окружения хаба

| Переменная | По умолчанию | Описание |
|---|---|---|
| `HUB_PORT` | `3000` | TCP-порт веб-интерфейса и API |
| `DB_FILE` | `smart_hub.db` | Путь к SQLite-базе |
| `DEFAULT_VPS_URL` | пусто | Адрес VPS-релея по умолчанию |
| `RELAY_SECRET` | пусто | Общий секрет для заголовка `X-Relay-Secret` |
| `AUTH_SALT` | `smarthub-salt` | Соль для хеширования пароля доступа; обязательно задайте своё значение |
| `DEFAULT_STUN_SERVER` | `stun.cloudflare.com:3478` | STUN-сервер |
| `HIDDEN_DEVICE_IDS` | пусто | ID скрытых устройств через запятую |
| `EWELINK_APP_ID` | пусто | App ID для eWeLink |
| `EWELINK_APP_SECRET` | пусто | App Secret для eWeLink |

`EWELINK_APP_ID` и `EWELINK_APP_SECRET` нужны только для облачной авторизации eWeLink. Не коммитьте реальные значения.

### Переменные окружения VPS-релея

| Переменная | По умолчанию | Описание |
|---|---|---|
| `PORT` | `4000` | TCP/UDP-порт релея |
| `RELAY_SECRET` | пусто | Общий секрет; при пустом значении проверка отключена |

---

## API

Все ответы — JSON. Если пароль не задан, защищённые маршруты открыты; если задан — требуется `Authorization: Bearer <пароль-или-токен>`.

| Метод | Маршрут | Назначение |
|---|---|---|
| `GET` | `/` | Веб-интерфейс |
| `GET` | `/api/ping` | Проверка хаба, профиль, статус сети |
| `POST` | `/api/auth/login` | Получение токена по паролю |
| `GET` | `/api/remote/config` | Настройки удалённого доступа |
| `POST` | `/api/remote/config` | Сохранение VPS, секрета, пароля, STUN |
| `GET` | `/api/devices` | Список устройств |
| `GET` | `/api/devices/:id/history` | История телеметрии |
| `POST` | `/api/scan/lan` | Запуск сканирования LAN |
| `POST` | `/api/sync/openapi` | Синхронизация Tuya OpenAPI |
| `POST` | `/api/sync/ewelink` | Синхронизация eWeLink |
| `DELETE` | `/api/devices/:id` | Удаление/скрытие устройства |
| `POST` | `/api/devices/:id/key` | Установка локального ключа |
| `GET` | `/api/devices/:id/status` | Опрос состояния |
| `POST` | `/api/devices/:id/control` | Отправка команды |
| `POST` | `/api/cameras/add` | Добавление камеры |
| `POST` | `/api/cameras/:id/config` | Настройка камеры |
| `GET/POST` | `/api/cameras/:id/snapshot` | Снимок и детекция движения |
| `GET/POST` | `/api/profiles` | Список и создание профилей |
| `POST` | `/api/profiles/switch` | Переключение профиля |
| `PUT/DELETE` | `/api/profiles/:id` | Переименование и удаление профиля |
| `GET/POST` | `/api/automations` | Список и сохранение правил |
| `POST` | `/api/automations/:id/toggle` | Включение/выключение правила |
| `DELETE` | `/api/automations/:id` | Удаление правила |
| `POST` | `/api/db/reset` | Очистка телеметрии / профиля / БД |

Публичные маршруты без авторизации: `/`, `/api/ping`, `/api/auth/login`.

### Служебные маршруты VPS-релея

| Метод | Маршрут | Назначение |
|---|---|---|
| `POST` | `/api/relay/heartbeat` | Регистрация хаба и его адресов |
| `POST` | `/api/relay/reply` | Ответ хаба на отложенный запрос |
| `POST` | `/api/relay/punch` | Запрос P2P-знакомства |
| `POST` | `/api/relay/cloud_proxy` | Прокси облачных запросов |
| `*` | `/`, `/api/*` | Прокси запросов мобильного клиента к хабу |

---

## Маршруты мобильного клиента

1. **LAN** — клиент проверяет локальный адрес хаба (`/api/ping`).
2. **P2P** — UDP hole punching через VPS-rendezvous, запросы идут напрямую.
3. **VPS** — HTTP-запросы проходят через релей на VPS.

Маршрут выбирается автоматически и перепроверяется при сетевых ошибках (проверка раз в ~20 секунд).

---

## Структура проекта

```text
.
├── Cargo.toml                  # бэкенд SmartHub
├── src/
│   ├── main.rs                 # HTTP-сервер, маршруты, профили, синхронизация
│   ├── state.rs                # состояние устройств и профилей
│   ├── discovery.rs            # UDP/mDNS/ONVIF/ARP-обнаружение
│   ├── tuya.rs                 # локальный протокол Tuya 3.3/3.4/3.5
│   ├── ewelink.rs              # eWeLink: логин, облако, локальный HTTP
│   ├── cloud_sync.rs           # Tuya OpenAPI
│   ├── cameras.rs              # RTSP/HTTP-снимки и детекция движения
│   ├── automation.rs           # движок правил
│   ├── remote.rs               # STUN, P2P, VPS, авторизация
│   ├── db.rs                   # SQLite: настройки, телеметрия, правила
│   └── .env.example            # шаблон конфигурации
├── static/index.html           # единый веб-интерфейс (браузер и APK)
├── vps-relay/                  # VPS-релей
└── mobile-client/src-tauri/    # Tauri 2 Android-клиент
```

Локальные данные, создаваемые при работе:

- `smart_hub.db` — настройки, профили, телеметрия, автоматизации;
- `devices_cache_<profile>.json` — кэш устройств и облачных сессий;
- `.env` — конфигурация и секреты.

Все они исключены из Git. Не добавляйте их принудительно (`git add -f`).

---

## Безопасность

- Пароль панели хранится как SHA-256 от `AUTH_SALT + ":" + пароль`. Задайте уникальный `AUTH_SALT`.
- `RELAY_SECRET` передаётся в заголовке `X-Relay-Secret`; при пустом значении проверка отключена. Используйте длинный случайный секрет.
- По умолчанию хаб не использует TLS. Не публикуйте порт `3000` напрямую в интернет: используйте VPN, SSH-туннель или reverse-proxy с HTTPS.
- CORS настроен как `Access-Control-Allow-Origin: *` для работы клиентов в локальной сети. Ограничьте доступ на уровне сети.
- Локальные ключи Tuya, `access_secret` и пароли камер лежат в SQLite/кэше в открытом виде (так требует протокол). Защитите файлы ОС и каталог проекта.
- В журналах пароли RTSP/HTTP маскируются, но сторонние библиотеки и `ffmpeg` могут писать свои сообщения.
- Приватный ключ подписи APK и keystore не должны попадать в Git.

---

## Диагностика

| Проблема | Что проверить |
|---|---|
| Устройства не находятся | Хаб и устройства в одной подсети; UDP `6666/6667/7000` не блокируются; для eWeLink — mDNS `5353` |
| Устройство онлайн, но не управляется | Правильный `local_key`; Tuya `3.3/3.4/3.5`; устройство не занято облаком |
| Камера не отдаёт кадр | Включены RTSP/ONVIF в приложении камеры; пароль `admin`; установлен `ffmpeg`; порт `554` доступен |
| Нет движения с камеры | `ffmpeg` установлен; чувствительность в настройках камеры; первый кадр используется как эталон |
| Удалённый доступ не работает | На VPS открыты `4000/tcp` и `4000/udp`; совпадает `RELAY_SECRET`; VPS-адрес указан с `http://` или `https://` |
| P2P не поднимается | Симметричный NAT/CGNAT: используется fallback через VPS — это нормально |
| Android-сборка падает | Заданы `ANDROID_HOME`, `NDK_HOME`, `JAVA_HOME`; приняты лицензии SDK (`sdkmanager --licenses`); установлен NDK `26.1.10909125` |
| APK не устанавливается | APK подписан (`apksigner verify`); версия Android ≥ минимальной из манифеста; удалена предыдущая сборка с другим ключом |

Проверка подписи:

```bash
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify --verbose --print-certs \
  dist/SmartHub-0.1.0-universal-release.apk
```

Проверка сборки бэкенда:

```bash
cargo check
cargo build --release
```

---

## Ограничения

- Локальное управление Tuya/eWeLink рассчитано на устройства в той же сети.
- Некоторые устройства требуют облачной привязки; локальный ключ может меняться после перепривязки.
- Детекция движения — эвристика по яркости без ML-моделей; возможны ложные срабатывания при изменении освещения.
- Android-клиент не содержит собственного локального сервера: он обращается к уже запущенному хабу.
- Релей не выполняет роль полноценного VPN и не шифрует трафик сам по себе.

---

## Лицензия

Распространяется под лицензией [MIT](LICENSE).
