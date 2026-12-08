using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DevShop.DTOs;
using DevShop.Models;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace DevShop.Tests
{
    public class ApiEndpointIntegrationTests : IClassFixture<ApiTestApplication>
    {
        private readonly ApiTestApplication _factory;
        private readonly HttpClient _client;
        private const string FrontendOrigin = "http://localhost:5173";

        public ApiEndpointIntegrationTests(ApiTestApplication factory)
        {
            _factory = factory;
            _client = _factory.CreateClient();
        }

        [Fact]
        public async Task GetPublicProducts_Returns200AndExposedXTotalCountHeader()
        {
            // Act
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/products?api-version=1.0&page=1&pageSize=5");
            request.Headers.Add("Origin", FrontendOrigin);
            using var response = await _client.SendAsync(request);

            // Assert
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Single(response.Headers.GetValues("X-Total-Count"));
            Assert.Contains("X-Total-Count", response.Headers.GetValues("Access-Control-Expose-Headers"));
        }

        [Theory]
        [InlineData("1.0")]
        [InlineData("2.0")]
        public async Task GetProductById_ReturnsContractForRequestedVersion(string version)
        {
            using var response = await _client.GetAsync($"/api/products/1?api-version={version}");
            response.EnsureSuccessStatusCode();
            Assert.Equal("1.0, 2.0", Assert.Single(response.Headers.GetValues("api-supported-versions")));
            using var product = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var root = product.RootElement;

            if (version == "1.0")
            {
                Assert.Equal(1, root.GetProperty("id").GetInt32());
                Assert.True(root.TryGetProperty("productPrice", out _));
                Assert.False(root.TryGetProperty("pricing", out _));
            }
            else
            {
                Assert.Equal(1, root.GetProperty("product").GetProperty("id").GetInt32());
                Assert.True(root.GetProperty("product").GetProperty("category").TryGetProperty("name", out _));
                Assert.Equal("RUB", root.GetProperty("pricing").GetProperty("currency").GetString());
                Assert.True(root.GetProperty("availability").GetProperty("inStock").GetBoolean());
                Assert.False(root.TryGetProperty("productPrice", out _));
            }
        }

        [Theory]
        [InlineData("", "#unspecified")]
        [InlineData("?api-version=9.0", "#unsupported")]
        public async Task GetProductById_RejectsMissingOrUnsupportedVersion(string query, string problemType)
        {
            using var response = await _client.GetAsync($"/api/products/1{query}");
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.EndsWith(problemType, problem.RootElement.GetProperty("type").GetString());
        }

        [Theory]
        [InlineData("v1", "1.0", "ProductReadDto")]
        [InlineData("v2", "2.0", "ProductDetailsV2Dto")]
        public async Task Swagger_DocumentsProductContractAndVersionDropdown(string group, string version, string schemaName)
        {
            using var swagger = JsonDocument.Parse(await _client.GetStringAsync($"/swagger/{group}/swagger.json"));
            var paths = swagger.RootElement.GetProperty("paths");
            var operation = paths.GetProperty("/api/products/{id}").GetProperty("get");
            var versionParameter = Assert.Single(operation.GetProperty("parameters").EnumerateArray(),
                parameter => parameter.GetProperty("name").GetString() == "api-version");
            Assert.True(versionParameter.GetProperty("required").GetBoolean());
            Assert.Equal(version, Assert.Single(versionParameter.GetProperty("schema").GetProperty("enum").EnumerateArray()).GetString());
            Assert.Equal($"#/components/schemas/{schemaName}", operation.GetProperty("responses").GetProperty("200")
                .GetProperty("content").GetProperty("application/json").GetProperty("schema").GetProperty("$ref").GetString());
            Assert.False(paths.GetProperty("/api/auth/login").GetProperty("post").TryGetProperty("parameters", out _));
        }

        [Theory]
        [InlineData("price_asc")]
        [InlineData("price_desc")]
        public async Task GetCatalog_SortingByPrice_Returns200(string sortBy)
        {
            var response = await _client.GetAsync($"/?sortBy={sortBy}");

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task GetProtectedMe_WithoutToken_Returns401Unauthorized_NotRedirect302()
        {
            // Act: обращение к защищенному эндпоинту без передачи JWT токена
            var response = await _client.GetAsync("/api/auth/me");

            // Assert: строго 401 Unauthorized, а не 302 Redirect!
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);

            var body = await response.Content.ReadAsStringAsync();
            Assert.Contains("401", body);
        }

        [Fact]
        public async Task PostLogin_InvalidCredentials_Returns401Unauthorized()
        {
            // Arrange
            var loginPayload = new { login = "non_existent_user_999", password = "wrong_password" };
            var content = new StringContent(JsonSerializer.Serialize(loginPayload), Encoding.UTF8, "application/json");

            // Act
            var response = await _client.PostAsync("/api/auth/login", content);

            // Assert
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        [Theory]
        [InlineData(FrontendOrigin, true)]
        [InlineData("http://127.0.0.1:5173", false)]
        public async Task CorsPreflight_OnlyAllowsConfiguredOrigin(string origin, bool isAllowed)
        {
            // Arrange: симулируем браузерный Preflight OPTIONS запрос с React фронтенда
            using var request = new HttpRequestMessage(HttpMethod.Options, "/api/auth/me");
            request.Headers.Add("Origin", origin);
            request.Headers.Add("Access-Control-Request-Method", "GET");
            request.Headers.Add("Access-Control-Request-Headers", "authorization,content-type");

            // Act
            using var response = await _client.SendAsync(request);

            // Assert: CORS заголовки разрешают фронтенд origin
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            if (isAllowed)
            {
                Assert.Equal(origin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
                Assert.Contains("authorization", string.Join(",", response.Headers.GetValues("Access-Control-Allow-Headers")), StringComparison.OrdinalIgnoreCase);
            }
            else
            {
                Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
            }
        }

        [Fact]
        public async Task RegisteredUser_CanLoginAndReadOwnProfile_WhileRoleAndOwnershipAreEnforced()
        {
            var credentials = new { login = $"user_{Guid.NewGuid():N}", password = "TestPassword!123" };
            using var registration = await _client.PostAsJsonAsync("/api/auth/register", credentials);
            Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
            var registered = Assert.IsType<AuthResponseDto>(await registration.Content.ReadFromJsonAsync<AuthResponseDto>());
            Assert.Equal("User", registered.Role);
            using var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
            {
                Content = JsonContent.Create(credentials)
            };
            loginRequest.Headers.Add("Origin", FrontendOrigin);
            using var login = await _client.SendAsync(loginRequest);
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            Assert.Equal(FrontendOrigin, Assert.Single(login.Headers.GetValues("Access-Control-Allow-Origin")));
            var signedIn = Assert.IsType<AuthResponseDto>(await login.Content.ReadFromJsonAsync<AuthResponseDto>());

            using var adminLogin = await _client.PostAsJsonAsync("/api/auth/login", new { login = "admin", password = "admin123" });
            adminLogin.EnsureSuccessStatusCode();
            var admin = Assert.IsType<AuthResponseDto>(await adminLogin.Content.ReadFromJsonAsync<AuthResponseDto>());

            using var me = await GetWithTokenAsync("/api/auth/me", signedIn.Token);
            Assert.Equal(HttpStatusCode.OK, me.StatusCode);
            Assert.Equal(FrontendOrigin, Assert.Single(me.Headers.GetValues("Access-Control-Allow-Origin")));
            using var meBody = JsonDocument.Parse(await me.Content.ReadAsStreamAsync());
            Assert.Equal(registered.UserId, meBody.RootElement.GetProperty("userId").GetInt32());
            Assert.Equal("User", meBody.RootElement.GetProperty("role").GetString());

            using var self = await GetWithTokenAsync($"/api/users/{registered.UserId}", signedIn.Token);
            using var other = await GetWithTokenAsync($"/api/users/{admin.UserId}", signedIn.Token);
            using var adminList = await GetWithTokenAsync("/api/users", admin.Token);
            using var userList = await GetWithTokenAsync("/api/users", signedIn.Token);
            using var adminAccess = await GetWithTokenAsync($"/api/users/{registered.UserId}", admin.Token);
            Assert.Equal(HttpStatusCode.OK, self.StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode);
            Assert.Equal(HttpStatusCode.OK, adminList.StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, userList.StatusCode);
            Assert.Equal(HttpStatusCode.OK, adminAccess.StatusCode);

            using var deactivate = new HttpRequestMessage(HttpMethod.Patch, $"/api/users/{registered.UserId}")
            {
                Content = JsonContent.Create(new { isActive = false })
            };
            deactivate.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin.Token);
            using var deactivated = await _client.SendAsync(deactivate);
            Assert.Equal(HttpStatusCode.NoContent, deactivated.StatusCode);
            using var staleToken = await GetWithTokenAsync("/api/auth/me", signedIn.Token);
            Assert.Equal(HttpStatusCode.Forbidden, staleToken.StatusCode);
        }

        [Fact]
        public async Task Swagger_UsesBearerAndMarksOnlyProtectedOperations()
        {
            using var swagger = JsonDocument.Parse(await _client.GetStringAsync("/swagger/v1/swagger.json"));
            var root = swagger.RootElement;
            var scheme = root.GetProperty("components").GetProperty("securitySchemes").GetProperty("Bearer");
            Assert.Equal("http", scheme.GetProperty("type").GetString());
            Assert.Equal("bearer", scheme.GetProperty("scheme").GetString());
            var paths = root.GetProperty("paths");
            Assert.False(paths.GetProperty("/api/auth/login").GetProperty("post").TryGetProperty("security", out _));
            Assert.False(paths.GetProperty("/api/categories").GetProperty("get").TryGetProperty("security", out _));
            Assert.True(paths.GetProperty("/api/auth/me").GetProperty("get").GetProperty("security")[0].TryGetProperty("Bearer", out _));
            Assert.True(paths.GetProperty("/api/categories").GetProperty("post").GetProperty("security")[0].TryGetProperty("Bearer", out _));
        }

        [Fact]
        public async Task PostLogin_RateLimiter_Returns429TooManyRequests_OnBurst()
        {
            using var isolatedApp = _factory.WithWebHostBuilder(_ => { });
            using var client = isolatedApp.CreateClient();
            for (int i = 1; i <= 6; i++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
                {
                    Content = JsonContent.Create(new { login = "rate_limit_test", password = "some_password" })
                };
                request.Headers.Add("Origin", FrontendOrigin);
                using var response = await client.SendAsync(request);
                Assert.Equal(i <= 5 ? HttpStatusCode.Unauthorized : HttpStatusCode.TooManyRequests, response.StatusCode);
                Assert.Equal(FrontendOrigin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
            }
        }

        private async Task<HttpResponseMessage> GetWithTokenAsync(string url, string token)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Add("Origin", FrontendOrigin);
            return await _client.SendAsync(request);
        }
    }

    public sealed class ApiTestApplication : WebApplicationFactory<Program>
    {
        private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"devshop-tests-{Guid.NewGuid():N}.db");

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureServices(services =>
            {
                var options = new DbContextOptionsBuilder<ShopDbContext>()
                    .UseSqlite($"Data Source={_dbPath};Pooling=False").Options;
                services.RemoveAll<ShopDbContext>();
                services.AddScoped(_ => new ShopDbContext(options));
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                File.Delete(_dbPath);
            }
        }
    }
}

