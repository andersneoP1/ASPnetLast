# Практическая работа №12. Версионирование REST API

Обе версии каталога реализованы в существующем `ProductsApiController` на ASP.NET Core 8.0. Версия передаётся параметром `api-version`. В ответах каталога заголовок `api-supported-versions` содержит `1.0, 2.0`.

| Запрос | Результат |
|---|---|
| `GET /api/products/1?api-version=1.0` | `200 OK`, плоский объект с полями `id`, `productName`, `productPrice`, `categoryId` и другими |
| `GET /api/products/1?api-version=2.0` | `200 OK`, блоки `product` с вложенной `category`, `pricing` с валютой `RUB` и `availability` с остатком |
| `GET /api/products/1` | `400 Bad Request`, версия не указана |
| `GET /api/products/1?api-version=9.0` | `400 Bad Request`, версия не поддерживается |

`GET /api/products` и операции `POST`, `PUT`, `PATCH`, `DELETE` каталога доступны в обеих версиях и используют общие реализации. После `POST` заголовок `Location` включает версию запроса. Для записи требуется JWT администратора. Регистрация и вход доступны по `/api/auth/register` и `/api/auth/login` без параметра версии.

Запустите проект командой `dotnet run --project DevShop/DevShop.csproj` и откройте [Swagger UI](http://localhost:5214/swagger/index.html). Выберите **DevShop API 1.0** или **DevShop API 2.0** в **Select a definition**, затем откройте **ProductsApi → GET /api/products/{id}**, нажмите **Try it out**, введите `id = 1` и нажмите **Execute**. Поле `api-version` заполняется из выбранного документа. ApiExplorer распределяет две реализации GET по разным документам Swagger, сохраняя проверку конфликтов внутри каждого документа.

## Практическая работа №11. Аутентификация и авторизация

Полноценное веб-приложение интернет-магазина оборудования разработчика **DevHub Gear** на платформе **ASP.NET Core 8.0** со слоистой архитектурой (*Controllers / Services / Repositories / AutoMapper / EF Core*), расширенное комплексной системой безопасности: **JWT Bearer аутентификацией**, **Role-Based** и **Resource-Based политиками авторизации**, **CORS**, защитой от перебора через **Rate Limiting**, селективной документацией **Swagger/OpenAPI**, набором из 26 тестов на **xUnit** и отдельным клиентским приложением на **React (Vite + TypeScript)**.

Интерфейс серверных Razor-представлений выполнен в аутентичной эстетике **GitHub Primer Dark** (slate canvas, crisp borders, monospace badges, octicons style).

---

## 🚀 Основной стек технологий
* **Платформа:** .NET 8.0 (C# 12)
* **Веб-фреймворк:** ASP.NET Core 8.0 (Web API + MVC / Razor Views)
* **База данных:** MS SQL Server (LocalDB / Express) с поддержкой автоматического fallback на SQLite (`devshop.db`)
* **ORM:** Entity Framework Core 8.0 (`Microsoft.EntityFrameworkCore.SqlServer`, `Sqlite`, `Tools`, `Design`)
* **Слой доступа к данным:** Generic Repository (`IRepository<T>`) + специализированный `OrderRepository`
* **Слой бизнес-логики:** Сервисы `ProductService`, `CategoryService`, `OrderService`, `AuthService`, `JwtTokenService` с унифицированными результатами `ServiceResult<T>` и `PagedResult<T>`
* **Маппинг DTO:** `AutoMapper` 16.2.0 (`MappingProfile`) для всех доменных сущностей
* **Аутентификация:** `Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.0 (по умолчанию для API), Cookie Authentication (для Razor Views)
* **Хеширование паролей:** `Microsoft.AspNetCore.Identity.PasswordHasher<User>`
* **Ограничение запросов (Rate Limiting):** `Microsoft.AspNetCore.RateLimiting` (.NET 8 built-in)
* **Документация API:** Swagger / OpenAPI (`Swashbuckle.AspNetCore` 10.2.3) с фильтром `AuthorizeCheckOperationFilter`
* **Тестирование:** xUnit 2.9, `Microsoft.AspNetCore.Mvc.Testing` 8.0 (26 тестов: маппинг, авторизация, интеграция API)
* **Клиентский фронтенд:** React 18, TypeScript, Vite 5 (Origin: `http://localhost:5173`)

---

## ⚙️ Реализованный функционал

### 1. Архитектурное разделение и сервисный слой
* **Паттерн Репозиторий:** `IRepository<T>` инкапсулирует базовые CRUD операции, `IOrderRepository` предоставляет методы для подгрузки связанных данных позиций заказов и пользователей.
* **Сервисный слой:** Контроллеры API освобождены от прямой работы с БД и оперируют интерфейсами сервисов (`IProductService`, `ICategoryService`, `IOrderService`, `IAuthService`, `IJwtTokenService`).
* **AutoMapper:** Конфигурация в `MappingProfile.cs` обеспечивает автоматическое сопоставление сущностей и DTO (включая условное частичное обновление полей Patch DTO через `opt.Condition`).

### 2. Безопасность и хранение учетных записей (`PasswordHasher<T>`)
* В модель `User` добавлено поле активности `public bool IsActive { get; set; } = true;` с маппингом на колонку `is_active` в БД.
* Хеширование паролей реализовано через стандартный `Microsoft.AspNetCore.Identity.PasswordHasher<User>`.
* В окружении `Development` отсутствующие демонстрационные учётные записи создаются с хешами `PasswordHasher<User>`. Существующие роли, пароли и флаги активности сохраняются. Хеши BCrypt прежней версии обновляются после успешного входа.

### 3. JWT Bearer аутентификация и разделение схем
* Подключен `AddJwtBearer` со строгой валидацией токена (`Issuer`, `Audience`, `Lifetime`, `IssuerSigningKey`, `ClockSkew = TimeSpan.Zero`).
* В `Development` без настройки `Jwt:Key` используется случайный ключ до перезапуска API. Чтобы сохранить токены между перезапусками, задайте собственный ключ через переменную окружения `Jwt__Key`. В остальных окружениях ключ длиной от 32 байт обязателен.
* Схема `JwtBearerDefaults.AuthenticationScheme` установлена схемой по умолчанию для API.
* При неавторизованном доступе к API возвращается строго статус `401 Unauthorized` с JSON-ответом (без редиректа 302 на страницу логина).
* В `AuthApiController` (`/api/auth`) реализованы методы:
  * `POST /api/auth/register` — регистрация нового пользователя (роль `User`, `IsActive = true`, возврат токена);
  * `POST /api/auth/login` — вход по логину/паролю (под защитой Rate Limiter, возврат токена);
  * `GET /api/auth/me` — получение профиля текущего пользователя по JWT-токену.

### 4. Policy-Based авторизация (Role-based & Resource-based)
* **Проверка активности**: При обработке JWT роль и активность сверяются с базой. Деактивация учётной записи или смена роли лишает ранее выданный токен доступа к защищённым операциям (`403 Forbidden`).
* **Role-Based Policy (`RequireAdminRole`)**: Административные операции каталога, список пользователей, управление ролями и прямые операции с позициями заказов и корзин доступны роли `Admin`.
* **Resource-Based Policy (`OwnerOrAdminPolicy`)**:
  * Требование `SameOwnerOrAdminRequirement` проверяют обработчики для заказов, корзин и профилей пользователей.
  * Пользователь работает со своими заказами, корзиной и профилем. За доступ к чужому ресурсу API возвращает `403 Forbidden`. Менять роль и статус учётной записи может администратор.

### 5. CORS и экспонирование заголовков
* Политика `FrontendCorsPolicy` берёт разрешённые origin из `Cors:AllowedOrigins`. В конфигурации проекта указан React-клиент на `http://localhost:5173`.
* Экспонирован заголовок пагинации `X-Total-Count` (`WithExposedHeaders("X-Total-Count")`), позволяющий клиентам читать общее количество записей.

### 6. Rate Limiting на эндпоинте входа
* Политика `"login-limiter"` с лимитом **5 запросов в минуту** с партиционированием по IP (`RemoteIpAddress`).
* При превышении возвращается код `429 Too Many Requests` с информативным JSON-ответом.
* Строгий порядок Middleware:
  ```csharp
  app.UseCors("FrontendCorsPolicy"); // Размещен ДО UseRateLimiter, чтобы 429 содержал CORS-заголовки
  app.UseRateLimiter();
  app.UseAuthentication();
  app.UseAuthorization();
  ```

### 7. Swagger UI с динамическими замками
* В **Authorize** вставьте сам JWT, полученный из `POST /api/auth/login`. Swagger добавит префикс `Bearer`.
* `AuthorizeCheckOperationFilter` отмечает операции по метаданным авторизации. Например, у чтения категорий замка нет, у создания категории есть.

### 8. Отдельный клиентский React-фронтенд (`client-app`)
* React сохраняет токен в браузере и сразу после входа делает запрос к защищённому `GET /api/auth/me`. Журнал показывает оба ответа. В тестовом пульте доступны шесть сценариев:
  1. **Тест 1 (200 OK — свой ресурс)**: Запрос `GET /api/auth/me`.
  2. **Тест 2 (Resource-Based Policy)**: Войдите как `admin` и запомните ID из ответа `/api/auth/me`. Переключитесь на `user` и оставьте ID администратора в поле проверки профиля. Запрос вернёт 403. Подставьте ID текущего пользователя, чтобы получить 200.
  3. **Тест 3 (403 Forbidden — Role-based policy)**: Запрос `GET /api/users` (403 для `user`, 200 для `admin`).
  4. **Тест 4 (401 Unauthorized)**: Запрос к защищенному эндпоинту без токена.
  5. **Тест 5 (429 Too Many Requests)**: Серия из 6 запросов на вход для демонстрации Rate Limiter.
  6. **Тест 6 (CORS + Exposed Header)**: На `http://localhost:5173` запрос к каталогу вернёт 200 и заголовок `X-Total-Count`. Откройте ссылку «Открыть origin для проверки отказа» и повторите проверку. На `http://127.0.0.1:5173` браузер заблокирует ответ. В журнале появится «CORS / сеть» без HTTP-статуса. В DevTools причина видна во вкладке Console.

---

## 🧪 Автоматизированное тестирование (`DevShop.Tests`)

Проект содержит **26 автоматизированных тестов** на xUnit:
1. `MappingProfileTests` (10 тестов): тестирование всех проекций AutoMapper.
2. `AuthAndPolicyTests` (6 тестов): модульные тесты хеширования, клеймов токена и политик доступа.
3. `ApiEndpointIntegrationTests` (10 тестов): интеграционные проверки `WebApplicationFactory<Program>` с отдельной SQLite-базой.

Запуск тестов:
```powershell
dotnet test pr11ASP_Af.sln
```

---

## 🚀 Инструкция по запуску

### Запуск серверной части (Web API & MVC)
```powershell
dotnet run --project DevShop/DevShop.csproj
```
- Витрина магазина: `http://localhost:5214/`
- Документация Swagger UI: `http://localhost:5214/swagger`

### Запуск клиентского приложения React (Sandbox)
```powershell
cd client-app
npm ci
npm run dev
```
- Клиентский пульт: `http://localhost:5173/`

### Тестовые учетные записи:
* **Администратор:** логин `admin`, пароль `admin123`
* **Пользователь:** логин `user`, пароль `user123`
