# Лето 0.9.4
Windows x64, Rust stable 1.100.1 x86_64-pc-windows-gnu, w64devkit 2.12.1 в PATH.
Из каталога Leto09 в PowerShell:

    $env:RUSTFLAGS="-C link-self-contained=yes"
    cargo build --locked --release -j 2
    cargo clippy --locked --all-targets --all-features -- -D warnings
    cargo test --locked

Скопируйте target/release/leto.exe в отдельную папку с ядрами, DLL и rules из поставки.
Для локальных интеграционных тестов: Git Bash, OpenSSL, свободный порт 20808.
Задайте LETO_CORE и LETO_XRAY абсолютными путями к sing-box.exe и xray.exe.
В Git Bash: MSYS2_ARG_CONV_EXCL='*' bash tools/test-tls.sh C:/Temp/leto-test-tls
В PowerShell:

    $env:LETO_TLS="C:\Temp\leto-test-tls"
    cargo test --locked -- --include-ignored --test-threads=1
    cargo build --locked --example ui_smoke
    .\target\debug\examples\ui_smoke.exe C:\Temp\stage\Leto.exe
    .\tools\ui-lab.ps1 -Stage C:\Temp\stage

Последняя команда — отдельная тестовая сборка и локальный HTTPS, не публичные узлы.
LETO_SHOTS — необязательный путь к существующему каталогу для снимков.

Положительный UI-тест также моделирует сохранённую подписку и вход Windows
на локальном SOCKS5 + HTTPS. Он не меняет реестр, системное доверие, TUN
и не подтверждает UAC. Для запуска тестов графики нужна интерактивная сессия.
Не запускайте старую и новую версии для одного и того же TUN одновременно.

Сборка установщика в NSIS с поддержкой Target amd64-unicode (из w64devkit):

    makensis /WX /INPUTCHARSET UTF8 "/DSRC=C:\Temp\stage" "/DOUT=C:\Temp\Leto-0.9.4-Setup.exe" installer\leto.nsi

В stage должны находиться все файлы дистрибутива, включая SHA256SUMS.txt.
Установщик: /S /ISOLATED /D=C:\Temp\stage-install — тестовая отдельная папка, без ярлыков и записи в реестр;
обычная установка — в %LOCALAPPDATA%\Programs\Leto. /NOICONS отключает ярлыки.

При обновлении зарегистрированного клиента используется InstallLocation из HKCU,
даже если в командной строке передан другой /D. Повторный запуск той же версии
восстанавливает файлы. Установщик не запускает старый деинсталлятор.
Для диагностики /S /CHECKUPDATE только читает версию: 10 — обновление,
11 — та же версия, 12 — версия не найдена, 13 — установлена более новая.
Коды ошибок установки: 4 — занят файл, 5 — ошибка подготовки или замены,
6 — ошибка регистрации, 7 — недопустимая папка для изоляции, 8 — другая
установка, 9 — существующий EXE без версии, 13 — запрещено понижение версии,
15 — не удалось вернуть все файлы. Резерв в этом случае не удаляется.

### Только по явному запросу пользователя

Отдельная диагностика профиля Windows отсутствует в Leto.exe. Тест ниже
читает зашифрованные настройки и активную подписку текущего пользователя,
проверяет восстановление профиля без внешних запросов и без записи в реестр.
Не запускается общим набором тестов и не выводит адреса, ключи или имена серверов.
Выполняйте только для собственной учётной записи.

    $env:LETO_STAGE="C:\Temp\stage"
    $env:LETO_PREFLIGHT="read"
    cargo test --locked --features ui-lab -- --ignored --exact win::preflight::saved_profile --nocapture --test-threads=1

Параметр ping вместо read отправляет HTTPS-запросы к app.notion.com через
максимум три доступных профиля активной подписки (сначала выбранный).
compare дополнительно делает прямые замеры до тех же серверов. Запускается
только проверенное временное ядро на loopback без установки TUN или прокси.
Не используйте сетевые режимы без согласия на такую диагностику.

### Быстрые исключения 0.9.4

Для релизной папки нужны оригинальные sing-box-1.14.9-windows-amd64.zip
и Xray-windows-64.zip из релизов, указанных в README.txt. Из первого архива
возьмите sing-box.exe, libcronet.dll и LICENSE. Из второго возьмите xray.exe
и переименуйте LICENSE в LICENSE-Xray.txt. Скопируйте лицензию проекта как
GPL-3.txt, каталог rules, README.txt и THIRD-PARTY.txt. Сверьте пять сумм
в src/win/engine.rs. Файл SHA256SUMS.txt содержит SHA-256 всех остальных
файлов полезной нагрузки до упаковки. В исходники ядра не включены.

Выполняйте интеграционные тесты из папки с rules. Тест
personal_domain_routes_include_only_its_subdomains запускает sing-box с локальными
слушателями и статическим DNS. Проверяет www., поддомены, соседние и родительские
домены, приоритет личного списка над подпиской и удаление записи.
verify_desktop_modes проверяет шесть конфигураций через sing-box check без запуска TUN:

    cargo test --locked -- --ignored --exact tests::verify_desktop_modes

В TUN проверьте reverse_mapping и таймаут sniff: 300 мс с доменными правилами,
100 мс для одного DNS. Добавьте www.app.example.org: перед правилами RU должны
стоять пустой NOERROR для AAAA/HTTPS и локальный DNS для остальных запросов
по domain_suffix app.example.org. Проверьте этот домен и cdn.app.example.org,
затем example.org и other.example.org как контроль. После отключения личного
списка его маршруты и оба DNS-правила должны исчезнуть.

Тест native_menu_never_offers_blind_edits
создаёт и уничтожает 1000 нативных меню с разными состояниями списка.

При проверке UI Automation в отдельной Windows 10/11 используйте тестовый
профиль. Поочерёдно проверьте оба меню с открытой вкладкой, с другой программой
на переднем плане, при редактировании адреса и при зависшем браузере.
Ни один недостоверный результат не должен предлагать добавление.
Проверяйте переподключение на том же сервере и отмену при ошибке HTTPS.
