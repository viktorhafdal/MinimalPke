using Microsoft.AspNetCore.Mvc;
using MinimalPke.Server.Services.Interfaces;
using System.Text.Json;

namespace MinimalPke.Server.Controllers
{
  [Route("api/.well-known")]
  [ApiController]
  public class PublicKeyController : ControllerBase
  {
    private readonly IApiEncryptionService _encryptionService;

    public PublicKeyController(IApiEncryptionService encryptionService)
    {
       _encryptionService = encryptionService;
    }

    [HttpGet("MakeRsa")]
    public IActionResult MakeRsa()
    {
      _encryptionService.GenerateAndSaveRsa("./Keys/rsakey.pem");

      return Ok();
    }

    [HttpGet("Jwks")]
    public IActionResult GetJwks()
    {
      var jwk = _encryptionService.ExportPublicJwk(
        _encryptionService.LoadRsaFromFile("./Keys/rsakey.pem"),
        "2025-10"
      );

      return Content(jwk, "application/json");
    }

    [HttpPost("register-license")]
    public IActionResult PostRegisterLicense([FromBody] JsonElement envelope)
    {
      string envelopeJson = envelope.GetRawText();
      _encryptionService.DecryptEnvelope(_encryptionService.LoadRsaFromFile("./Keys/rsakey.pem"), envelopeJson);

      return Ok(new { message = "Okay, mate" });
    }
  }
}
