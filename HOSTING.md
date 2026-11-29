# HTTPS и заголовки сервера (рекомендации)
Устанавливать на отдельном origin, только после проверки совместимости. CSP meta уже есть в приложении; frame-ancestors действует только как HTTP-заголовок. Для GitHub Pages возможность установить произвольные заголовки не предполагается; нужен подходящий хостинг или обратный прокси. Не считать наличие этого файла настройкой сервера.

```
Content-Security-Policy: default-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-attr 'none'; img-src 'self'; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'self'; manifest-src 'self'; media-src 'self' blob:
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: microphone=(), geolocation=(), payment=(), camera=(self)
Strict-Transport-Security: max-age=31536000
```
Не блокировать камеру приложения, если используется считывание QR. Для sw.js и index.html рекомендуются Cache-Control: no-cache и корректные MIME-типы. Проверить действующие заголовки в сети, работу QR и WebAuthn; если хостинг требует других разрешений, сначала проверить их влияние. Не подключать сторонние рекламные и аналитические скрипты. SRI и хеши service worker защищают от частичной подмены/смешения файлов, но не от полного компрометирования самого хостинга. Хеши должны обновляться при изменении файлов.
