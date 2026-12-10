# Задачи

- [x] T00 (R0) Подтвердить IP в SNI, TLS 1.2 и проверку имени сертификата. Сценарий воспроизведён на прежней реализации и проходит через `make -C telegram test-client`.
- [x] T01 (R1) Воспроизвести частичный успех и пройти цикл точечного повтора. Прошли `scripts/test-instagram-dns.sh` и `scripts/test-instagram-dns-scheduler.sh`.
- [x] T02 (R2, R3) Проверить обнаружение имени, допуск на VPS и локальное закрепление. Прошли `make -C core test-diagnostics-runtime`, `make -C relay-enroll test` и сценарий закрепления в `scripts/test-instagram-dns.sh`.
- [x] T03 Проверить сборку `d2kc`, `datapath check`, `detect check`, набор Telegram с OpenSSL 3 и стенд локальной установки.
- [ ] T04 Полный `core check` на macOS остановлен на `test_compose`: тест ждал событие от локального `ctlprobe`. Целевой тест и сборка контроллера прошли.
- [ ] T05 Проверить на Keenetic с обновлённым D2K-резолвером VPS. Базовая ревизия кандидата `2662a60c`. Для этого этапа сервер и роутер не обновлялись.
