using MinimalPke.Server.Services.Interfaces;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MinimalPke.Server.Services
{
  public class ApiEncryptionService : IApiEncryptionService
  {
    public static string Base64UrlEncode(byte[] input)
    {
      return Convert.ToBase64String(input)
        .TrimEnd('=')
        .Replace('+', '-')
        .Replace('/', '_');
    }

    // Saving to file as PoC first
    // This should save to db
    public RSA GenerateAndSaveRsa(string pathToPrivateKey)
    {
      RSA rsa = RSA.Create(4096);
      var pkcs8 = rsa.ExportPkcs8PrivateKey();
      System.IO.File.WriteAllBytes(pathToPrivateKey, pkcs8);
      return rsa;
    }

    public RSA LoadRsaFromFile(string pathToPrivateKey)
    {
      var pkcs8 = System.IO.File.ReadAllBytes(pathToPrivateKey);
      RSA rsa = RSA.Create();
      rsa.ImportPkcs8PrivateKey(pkcs8, out _);
      return rsa;
    }

    // Going from DER to PEM
    public string ExportPublicKeyPem(RSA rsa)
    {
      byte[] publicKeyDer = rsa.ExportSubjectPublicKeyInfo();
      string base64 = Convert.ToBase64String(publicKeyDer);
      var sb = new StringBuilder();
      sb.AppendLine("-----BEGIN PUBLIC KEY-----");
      for (int i = 0; i < base64.Length; i += 64)
        sb.AppendLine(base64.Substring(i, Math.Min(64, base64.Length - i))); // returns i in Math.Min, if length of the base64 is more than i's value
      sb.AppendLine("-----END PUBLIC KEY-----");
      return sb.ToString();
    }

    // Exporting as JSON Web Key
    // kid refers to KeyId, used for cycling keys (e.g. '2025-10')
    public string ExportPublicJwk(RSA rsa, string kid)
    {
      var parameters = rsa.ExportParameters(false);
      var jwk = new
      {
        keys = new[]
        {
          new
          {
            kty = "RSA",
            use = "enc",
            alg = "RSA-OAEP-256",
            kid = kid,
            n = Base64UrlEncode(parameters.Modulus),
            e = Base64UrlEncode(parameters.Exponent),
          }
        }
      };

      return JsonSerializer.Serialize(jwk, new JsonSerializerOptions { WriteIndented = true });
    }
  }
}
