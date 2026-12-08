using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Asp.Versioning;
using Asp.Versioning.ApiExplorer;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;

using DevShop.Authorization;
using DevShop.Mapping;
using DevShop.Models;
using DevShop.Repositories;
using DevShop.Services;
using DevShop.Swagger;

var builder = WebApplication.CreateBuilder(args);

// 1. Подключение сервисов MVC и Razor
builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages();

// 2. Версионирование REST API и отдельные документы OpenAPI для каждой версии
builder.Services.AddProblemDetails();
builder.Services
    .AddApiVersioning(options =>
    {
        options.DefaultApiVersion = new ApiVersion(1, 0);
        options.AssumeDefaultVersionWhenUnspecified = false;
        options.ReportApiVersions = true;
        options.ApiVersionReader = new QueryStringApiVersionReader("api-version");
    })
    .AddMvc()
    .AddApiExplorer(options => options.GroupNameFormat = "'v'VVV");

builder.Services.AddEndpointsApiExplorer();
builder.Services.ConfigureOptions<ConfigureVersionedSwagger>();
builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Description = "Вставьте JWT access-токен, полученный при входе.",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT"
    });

    // Динамический замочек только для [Authorize] методов
    options.OperationFilter<AuthorizeCheckOperationFilter>();
    options.OperationFilter<ApiVersionDropdownOperationFilter>();
});

// 3. AutoMapper
builder.Services.AddAutoMapper(cfg => cfg.AddProfile<MappingProfile>());

// 4. Слой репозиториев (Scoped)
builder.Services.AddScoped(typeof(IRepository<>), typeof(Repository<>));
builder.Services.AddScoped<IOrderRepository, OrderRepository>();

// 5. Слой сервисов (Scoped)
builder.Services.AddScoped<IProductService, ProductService>();
builder.Services.AddScoped<ICategoryService, CategoryService>();
builder.Services.AddScoped<IOrderService, OrderService>();
builder.Services.AddScoped<IJwtTokenService, JwtTokenService>();
builder.Services.AddScoped<IAuthService, AuthService>();

// 6. Хеширование паролей PasswordHasher<User>
builder.Services.AddScoped<IPasswordHasher<User>, ShopPasswordHasher>();

// 7. Resource-Based Authorization Handlers
builder.Services.AddSingleton<IAuthorizationHandler, OrderAuthorizationHandler>();
builder.Services.AddSingleton<IAuthorizationHandler, CartAuthorizationHandler>();
builder.Services.AddSingleton<IAuthorizationHandler, UserAuthorizationHandler>();

// 8. Настройка контекста Entity Framework Core с поддержкой MS SQL Server и автоматическим SQLite-fallback
var sqlServerConnection = builder.Configuration.GetConnectionString("DefaultConnection");
bool useSqlServer = false;

if (!string.IsNullOrWhiteSpace(sqlServerConnection) && 
    !sqlServerConnection.Contains(".db") && 
    !sqlServerConnection.Contains(".sqlite"))
{
    try
    {
        using var testConn = new Microsoft.Data.SqlClient.SqlConnection(sqlServerConnection);
        testConn.Open();
        useSqlServer = true;
    }
    catch
    {
        useSqlServer = false;
    }
}

if (useSqlServer)
{
    builder.Services.AddDbContext<ShopDbContext>(options =>
        options.UseSqlServer(sqlServerConnection));
}
else
{
    builder.Services.AddDbContext<ShopDbContext>(options =>
        options.UseSqlite("Data Source=devshop.db"));
}

// 9. CORS: Чтение списка разрешенных origin фронтенда из appsettings.json
var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() 
                     ?? Array.Empty<string>();

builder.Services.AddCors(options =>
{
    options.AddPolicy("FrontendCorsPolicy", policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .AllowAnyHeader()
              .AllowAnyMethod()
              .WithExposedHeaders("X-Total-Count");
    });
});

// 10. Rate Limiting с партиционированием по IP-адресу клиента на эндпоинте входа (5 запросов в минуту)
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.ContentType = "application/json";
        await context.HttpContext.Response.WriteAsync(
            "{\"message\":\"Превышен лимит запросов на вход (Rate Limit: 5 запросов в минуту). Повторите попытку позже.\",\"statusCode\":429}",
            cancellationToken: token);
    };

    options.AddPolicy("login-limiter", httpContext =>
    {
        var clientIp = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: clientIp,
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(1),
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0
            });
    });
});

// 11. Аутентификация: JWT Bearer (по умолчанию для API) + Cookie (для MVC)
var jwtKey = builder.Configuration["Jwt:Key"];
if (string.IsNullOrWhiteSpace(jwtKey) && builder.Environment.IsDevelopment())
{
    jwtKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    builder.Configuration["Jwt:Key"] = jwtKey;
}
if (string.IsNullOrWhiteSpace(jwtKey) || Encoding.UTF8.GetByteCount(jwtKey) < 32)
{
    throw new InvalidOperationException("Configure Jwt:Key with at least 32 bytes (environment variable Jwt__Key).");
}
var jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "DevShopApiServer";
var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "DevShopApiClient";

const string HybridAuthScheme = "HYBRID_AUTH";

builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = HybridAuthScheme;
    options.DefaultAuthenticateScheme = HybridAuthScheme;
    options.DefaultChallengeScheme = HybridAuthScheme;
})
.AddPolicyScheme(HybridAuthScheme, HybridAuthScheme, options =>
{
    options.ForwardDefaultSelector = context => context.Request.Path.StartsWithSegments("/api")
        ? JwtBearerDefaults.AuthenticationScheme
        : CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options =>
{
    options.RequireHttpsMetadata = false;
    options.SaveToken = true;
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = jwtIssuer,
        ValidateAudience = true,
        ValidAudience = jwtAudience,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
        ClockSkew = TimeSpan.Zero
    };

    // Строго возвращаем JSON со статусами 401 и 403 (без 302 Redirect)
    options.Events = new JwtBearerEvents
    {
        OnTokenValidated = async context =>
        {
            if (context.Principal?.Identity is not ClaimsIdentity identity ||
                !int.TryParse(identity.FindFirst(ClaimTypes.NameIdentifier)?.Value, out var userId) || userId <= 0)
            {
                context.Fail("Missing or invalid user ID.");
                return;
            }

            var db = context.HttpContext.RequestServices.GetRequiredService<ShopDbContext>();
            var account = await db.Users.AsNoTracking()
                .Where(user => user.IdUsers == userId)
                .Select(user => new { user.IsActive, user.Role.RoleName })
                .SingleOrDefaultAsync(context.HttpContext.RequestAborted);
            if (account?.IsActive != true || account.RoleName != identity.FindFirst(ClaimTypes.Role)?.Value)
            {
                foreach (var claim in identity.FindAll("isActive").ToArray())
                    identity.RemoveClaim(claim);
                identity.AddClaim(new Claim("isActive", "false"));
            }
        },
        OnChallenge = context =>
        {
            context.HandleResponse();
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.ContentType = "application/json";
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return context.Response.WriteAsync("{\"message\":\"Требуется валидный JWT access-токен (401 Unauthorized)\",\"statusCode\":401}");
        },
        OnForbidden = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            return context.Response.WriteAsync("{\"message\":\"Недостаточно прав для доступа к ресурсу (403 Forbidden)\",\"statusCode\":403}");
        }
    };
})
.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
{
    options.LoginPath = "/Account/Login";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.ExpireTimeSpan = TimeSpan.FromDays(7);
    options.SlidingExpiration = true;
});

// 12. Политики авторизации (Role-Based и Resource-Based)
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("RequireActiveUser", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.RequireAssertion(ctx =>
        {
            var isActiveClaim = ctx.User.FindFirst("isActive")?.Value;
            return string.Equals(isActiveClaim, "true", StringComparison.OrdinalIgnoreCase);
        });
    });

    options.AddPolicy("RequireAdminRole", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.RequireRole("Admin");
        policy.RequireAssertion(ctx =>
        {
            var isActiveClaim = ctx.User.FindFirst("isActive")?.Value;
            return string.Equals(isActiveClaim, "true", StringComparison.OrdinalIgnoreCase);
        });
    });

    options.AddPolicy("OwnerOrAdminPolicy", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.Requirements.Add(new SameOwnerOrAdminRequirement());
    });
});

// 13. Кэширование и сессии
builder.Services.AddDistributedMemoryCache();
builder.Services.AddMemoryCache();
builder.Services.AddSession(options =>
{
    options.Cookie.IsEssential = true;
    options.IdleTimeout = TimeSpan.FromMinutes(30);
});

// UTF-8 для Razor
builder.Services.AddSingleton(System.Text.Encodings.Web.HtmlEncoder.Create(System.Text.Unicode.UnicodeRanges.All));

var app = builder.Build();

// 14. Инициализация базы данных, миграция структуры и сидинг пользователей
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<ShopDbContext>();
    var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();

    try
    {
        context.Database.EnsureCreated();

        if (context.Database.IsSqlServer())
        {
            try
            {
                context.Database.ExecuteSqlRaw("IF COL_LENGTH('Users', 'is_active') IS NULL ALTER TABLE Users ADD is_active bit NOT NULL DEFAULT 1");
            }
            catch { }
        }

        // Гарантируем роли "User" и "Admin"
        if (!context.Roles.Any(r => r.RoleName == "User"))
        {
            context.Roles.Add(new Role { RoleName = "User" });
            context.SaveChanges();
        }

        if (!context.Roles.Any(r => r.RoleName == "Admin"))
        {
            context.Roles.Add(new Role { RoleName = "Admin" });
            context.SaveChanges();
        }

        if (app.Environment.IsDevelopment())
        {
            var adminRole = context.Roles.First(r => r.RoleName == "Admin");
            var userRole = context.Roles.First(r => r.RoleName == "User");
            var demoAccounts = new[]
            {
                (Login: "admin", Password: "admin123", RoleId: adminRole.IdRoles),
                (Login: "user", Password: "user123", RoleId: userRole.IdRoles),
                (Login: "developer", Password: "dev123", RoleId: userRole.IdRoles)
            };

            foreach (var account in demoAccounts)
            {
                if (context.Users.Any(user => user.UserLogin == account.Login))
                    continue;

                var user = new User
                {
                    UserLogin = account.Login,
                    RoleId = account.RoleId,
                    IsActive = true,
                    UserCreatedAt = DateTime.UtcNow
                };
                user.UserPasswordHash = passwordHasher.HashPassword(user, account.Password);
                context.Users.Add(user);
            }
            context.SaveChanges();
        }

        // Сидирование каталога (категории и товары), если БД пуста
        if (!context.Categories.Any())
        {
            var catKeyboards = new Category { CategoryName = "Механические клавиатуры", CategoryDescription = "Кастомные и беспроводные механические клавиатуры с переключателями для разработчиков." };
            var catMice = new Category { CategoryName = "Эргономичные мыши и трекболы", CategoryDescription = "Вертикальные мыши и высокоточные манипуляторы для снижения усталости кисти." };
            var catMonitors = new Category { CategoryName = "Мониторы и кронштейны", CategoryDescription = "4K и Ultrawide мониторы с высокой плотностью пикселей и кронштейны с газлифтом." };
            var catAudio = new Category { CategoryName = "Аудио и гарнитуры", CategoryDescription = "Беспроводные наушники с активным шумоподавлением и микрофоны для созвонов." };
            var catDesk = new Category { CategoryName = "Организация рабочего места", CategoryDescription = "Умные лампы на монитор, док-станции Thunderbolt и эргономичные аксессуары." };

            context.Categories.AddRange(catKeyboards, catMice, catMonitors, catAudio, catDesk);
            context.SaveChanges();

            if (!context.Products.Any())
            {
                context.Products.AddRange(
                    new Product
                    {
                        ProductName = "Keychron Q1 Pro Wireless Custom",
                        ProductDescription = "Беспроводная кастомная клавиатура формата 75% в алюминиевом корпусе с поддержкой QMK/VIA и свитчами Banana.",
                        ProductPrice = 18990.00m,
                        ProductStockQuantity = 15,
                        CategoryId = catKeyboards.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1595225476474-87563907a212?w=800"
                    },
                    new Product
                    {
                        ProductName = "HHKB Professional HYBRID Type-S",
                        ProductDescription = "Легендарная клавиатура для программистов с переключателями Topre 45g и компактной раскладкой без лишних клавиш.",
                        ProductPrice = 34500.00m,
                        ProductStockQuantity = 8,
                        CategoryId = catKeyboards.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1587829741301-dc798b83add3?w=800"
                    },
                    new Product
                    {
                        ProductName = "NuPhy Air75 V2 Low-Profile",
                        ProductDescription = "Ультратонкая механическая клавиатура с переключателями Cowberry и частотой опроса 1000 Гц в беспроводном режиме.",
                        ProductPrice = 13490.00m,
                        ProductStockQuantity = 20,
                        CategoryId = catKeyboards.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1618384887929-16ec33fab9ef?w=800"
                    },
                    new Product
                    {
                        ProductName = "Logitech MX Master 3S",
                        ProductDescription = "Флагманская эргономичная мышь с электромагнитным колесом MagSpeed, тихими кликами и сенсором 8000 DPI.",
                        ProductPrice = 11990.00m,
                        ProductStockQuantity = 35,
                        CategoryId = catMice.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1615663245857-ac93bb7c39e7?w=800"
                    },
                    new Product
                    {
                        ProductName = "Logitech MX Vertical Ergonomic",
                        ProductDescription = "Вертикальная беспроводная мышь с углом наклона 57 градусов для естественного положения кисти и предотвращения усталости.",
                        ProductPrice = 10490.00m,
                        ProductStockQuantity = 18,
                        CategoryId = catMice.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1527864550417-7fd91fc51a46?w=800"
                    },
                    new Product
                    {
                        ProductName = "Dell UltraSharp 32 4K USB-C Hub (U3223QE)",
                        ProductDescription = "Профессиональный монитор 32 дюйма 4K с панелью IPS Black, встроенным KVM-переключателем и 90W зарядкой по USB-C.",
                        ProductPrice = 74900.00m,
                        ProductStockQuantity = 9,
                        CategoryId = catMonitors.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1527443224154-c4a3942d3acf?w=800"
                    },
                    new Product
                    {
                        ProductName = "Кронштейн Ergotron LX Dual Desk Arm",
                        ProductDescription = "Премиальный алюминиевый газлифтный кронштейн для двух мониторов до 32 дюймов со скрытым кабель-каналом.",
                        ProductPrice = 38900.00m,
                        ProductStockQuantity = 12,
                        CategoryId = catMonitors.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1593062096033-9a26b09da705?w=800"
                    },
                    new Product
                    {
                        ProductName = "Sony WH-1000XM5 Noise-Canceling",
                        ProductDescription = "Беспроводные наушники с флагманским активным шумоподавлением, 30 часами автономности и чистым звучанием.",
                        ProductPrice = 32900.00m,
                        ProductStockQuantity = 22,
                        CategoryId = catAudio.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=800"
                    },
                    new Product
                    {
                        ProductName = "Shure MV7X XLR Podcast Microphone",
                        ProductDescription = "Динамический кардиоидный микрофон с технологией изоляции голоса для идеального звука на дейли-митингах и подкастах.",
                        ProductPrice = 17800.00m,
                        ProductStockQuantity = 16,
                        CategoryId = catAudio.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1590658268037-6bf12165a8df?w=800"
                    },
                    new Product
                    {
                        ProductName = "BenQ ScreenBar Pro Monitor Light",
                        ProductDescription = "Умная светодиодная лампа на монитор с датчиком присутствия, защитой от бликов и авторегулировкой яркости.",
                        ProductPrice = 15990.00m,
                        ProductStockQuantity = 25,
                        CategoryId = catDesk.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1507473885765-e6ed057f782c?w=800"
                    },
                    new Product
                    {
                        ProductName = "CalDigit TS4 Thunderbolt 4 Dock",
                        ProductDescription = "Универсальная док-станция с 18 портами, поддержкой двух дисплеев 6K, 2.5GbE сетью и питанием ноутбука 98W.",
                        ProductPrice = 46500.00m,
                        ProductStockQuantity = 7,
                        CategoryId = catDesk.IdCategories,
                        ProductImageUrl = "https://images.unsplash.com/photo-1544716278-ca5e3f4abd8c?w=800"
                    }
                );
                context.SaveChanges();
            }
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[DevShop Init Error]: {ex.Message}");
    }
}

// 15. Middleware конвейер
app.Use((context, next) => 
{ 
    if (!context.Request.Path.StartsWithSegments("/api") && !context.Request.Path.StartsWithSegments("/swagger"))
    {
        context.Response.Headers.ContentType = "text/html; charset=utf-8"; 
    }
    return next(); 
});

// Swagger UI
app.UseSwagger();
app.UseSwaggerUI(c =>
{
    var versions = app.Services.GetRequiredService<IApiVersionDescriptionProvider>();
    foreach (var version in versions.ApiVersionDescriptions)
    {
        c.SwaggerEndpoint($"{version.GroupName}/swagger.json", $"DevShop API {version.ApiVersion}");
    }

    c.EnableDeepLinking();
    c.RoutePrefix = "swagger";
});

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

// СТРОГИЙ ПОРЯДОК MIDDLEWARE: CORS ДО UseRateLimiter, UseAuthentication и UseAuthorization
app.UseCors("FrontendCorsPolicy");
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseSession();

app.MapControllers();

app.MapControllerRoute(
    name: "admin",
    pattern: "{area:exists}/{controller=Home}/{action=Index}/{id?}");

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Products}/{action=Index}/{id?}");

app.MapRazorPages();

app.Run();

public partial class Program { }
