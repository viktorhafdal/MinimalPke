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

    public string DecryptEnvelope(RSA rsaPrivate, string envelopeJson)
    {
      var envelope = JsonSerializer.Deserialize<JsonElement>(envelopeJson);

      string encryptedKeyBase64 = envelope.GetProperty("encryptedKey").GetString();
      string ciphertextBase64 = envelope.GetProperty("ciphertext").GetString();
      string tagBase64 = envelope.GetProperty("tag").GetString();

      byte[] encryptedKey = Convert.FromBase64String(encryptedKeyBase64);
      byte[] cipherText = Convert.FromBase64String(ciphertextBase64);
      byte[] tag = Convert.FromBase64String(tagBase64);

      byte[] keyMaterialBytes = rsaPrivate.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
      string keyMaterialJson = Encoding.UTF8.GetString(keyMaterialBytes);
      var keyMaterial = JsonSerializer.Deserialize<JsonElement>(keyMaterialJson);

      string algo = keyMaterial.GetProperty("alg").GetString();
      if (algo != "AES-256-GCM")
        throw new InvalidOperationException($"Unsupported alg: {algo}");

      byte[] aesKey = Convert.FromBase64String(keyMaterial.GetProperty("key").GetString());
      byte[] nonce = Convert.FromBase64String(keyMaterial.GetProperty("nonce").GetString());

      byte[] plaintext = new byte[cipherText.Length];
      using (var aesgcm = new AesGcm(aesKey))
      {
        aesgcm.Decrypt(nonce, cipherText, tag, plaintext);
      }

      Console.WriteLine(Encoding.UTF8.GetString(plaintext));
      return Encoding.UTF8.GetString(plaintext);
    }
  }
}
