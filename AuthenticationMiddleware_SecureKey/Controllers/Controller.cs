using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace AuthenticationMiddleware_SecureKey.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class Controller : ControllerBase
    {
        [HttpGet]
        [Authorize(Policy = "readonly")]
        public IActionResult GetData()
        {
            return Ok("GET: Read-only data");
        }

        [HttpPost]
        [Authorize(Policy = "writeronly")]
        public IActionResult PostData()
        {
            return Ok("POST: Data written");
        }

        [HttpDelete]
        [Authorize(Policy = "adminonly")]
        public IActionResult DeleteData()
        {
            return Ok("DELETE: Admin only");
        }
    }
}
