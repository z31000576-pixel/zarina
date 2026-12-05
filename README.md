# Luxury — вход и регистрация

Node.js + Express. Данные хранятся локально в папке `data/` (JSON-файлы).

## Запуск

```bash
npm install
npm start
```

Откройте http://localhost:3000

Порт можно поменять: `PORT=8080 npm start`.
В продакшене запускайте с `NODE_ENV=production` (cookie станет `Secure`, нужен HTTPS).

## API

| Метод | URL | Тело | Описание |
|-------|-----|------|----------|
| POST | /api/register | `{email, password}` | Создать аккаунт и войти |
| POST | /api/login | `{email, password}` | Войти |
| POST | /api/logout | `{}` | Выйти |
| GET | /api/me | — | Текущий пользователь |

## Хранение

- `data/users.json` — пользователи (пароли только в виде scrypt-хеша с солью)
- `data/sessions.json` — сессии (хранится sha256 токена, не сам токен)
