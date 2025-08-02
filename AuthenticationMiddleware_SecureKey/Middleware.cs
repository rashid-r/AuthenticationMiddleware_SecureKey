using System.Configuration;
using System.Security.Claims;

namespace AuthenticationMiddleware_SecureKey
{
    public class Apikey
    {
        public string key { get; set; }
        public string owner { get; set; }
        public string role { get; set; }
    }
    public class Middleware
    {
        private readonly RequestDelegate _requestDelegate;
        private readonly List<Apikey> _apiKeys;

        public Middleware(RequestDelegate requestDelegate, IConfiguration configuration)
        {
            requestDelegate = _requestDelegate;
            _apiKeys = configuration.GetSection("Apikey").Get<List<Apikey>>();
        }

        public async Task InvokeAsync(HttpContext context)
        {
            if(!context.Request.Headers.TryGetValue("X-API-KEY", out var extractedkey))
            {
                context.Response.StatusCode = 401;
                await context.Response.WriteAsync("Api key is missing.");
                return;
            }

            var matchekey = _apiKeys.FirstOrDefault(k => k.key == extractedkey);
            if(matchekey == null)
            {
                context.Response.StatusCode = 403;
                await context.Response.WriteAsync("Unauthorized Api key.");
                return;
            }

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name, matchekey.owner),
                new Claim(ClaimTypes.Role, matchekey.role)
            };

            var identity = new ClaimsIdentity(claims, "Apikey");
            context.User = new ClaimsPrincipal(identity);

            await _requestDelegate(context);
        }
    }
}
