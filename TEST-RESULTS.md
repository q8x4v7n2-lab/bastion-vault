# Результаты RC1

30 успешных проверок Node.js, Web Crypto и SHA-384, включая изолированные функции с имитацией DOM/Storage API. Не являются полноценным аудитом.

- PASS: valid encrypted envelope
- PASS: no plaintext in encrypted export
- PASS: round trip
- PASS: wrong master rejected
- PASS: tampered ciphertext rejected
- PASS: fresh random IV on save
- PASS: envelope equality
- PASS: unknown backup fields removed
- PASS: unverified status
- PASS: exact backup status
- PASS: changed envelope invalidates backup proof
- PASS: lock invalidates backup proof
- PASS: storage eviction warning
- PASS: 128-character password generator
- PASS: password generator includes groups
- PASS: SW integrity index.html
- PASS: SW integrity styles.css
- PASS: SW integrity qr-clean.js
- PASS: SW integrity qr-encode.js
- PASS: SW integrity locales.js
- PASS: SW integrity app.js
- PASS: SW integrity manifest.webmanifest
- PASS: SW integrity icon-192.png
- PASS: SW integrity icon-512.png
- PASS: SW integrity shield.svg
- PASS: HTML integrity styles.css
- PASS: HTML integrity qr-clean.js
- PASS: HTML integrity qr-encode.js
- PASS: HTML integrity locales.js
- PASS: HTML integrity app.js

Полный Chromium-тест не выполнен: навигация на локальный HTTP-сервер заблокирована политикой среды (ERR_BLOCKED_BY_ADMINISTRATOR). Face ID, IndexedDB-транзакции, обновление на iPhone и офлайн-перезапуск в RC не проверены.
