using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MinimalPke.Client.Services
{
  public class LicenseEncryptionService
  {
    private byte[] Base64UrlDecode(string input)
    {
      string padded = input.Replace('-', '+').Replace('_', '/');
      switch (padded.Length % 4)
      {
        case 2: padded += "=="; break;
        case 3: padded += "="; break;
      }
      return Convert.FromBase64String(padded);
    }

    private RSA CreateRsaFromPemPublicKey(string pem)
    {
      string header = "-----BEGIN PUBLIC KEY-----";
      string footer = "-----END PUBLIC KEY-----";
      int start = pem.IndexOf(header) + header.Length;
      int end = pem.IndexOf(footer, start);
      string base64 = pem
        .Substring(start, end - start)
        .Replace("\n", "")
        .Replace("\r", "")
        .Trim();
      byte[] publicKeyDer = Convert.FromBase64String(base64);
      RSA rsa = RSA.Create();
      rsa.ImportSubjectPublicKeyInfo(publicKeyDer, out _);
      return rsa;
    }

    private RSA CreateRsaFromJwk(string jwksJson, string kid)
    {
      var jwks = JsonSerializer.Deserialize<JsonElement>(jwksJson);
      foreach (var key in jwks.GetProperty("keys").EnumerateArray())
      {
        if (key.GetProperty("kid").GetString() == kid)
        {
          var n = key.GetProperty("n").GetString();
          var e = key.GetProperty("e").GetString();

          byte[] modulus = Base64UrlDecode(n);
          byte[] exponent = Base64UrlDecode(e);

          RSA rsa = RSA.Create();
          rsa.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = exponent });
          return rsa;
        }
      }

      throw new Exception($"Key {kid} not found");
    }

    public async Task<string> BuildEncryptedEnvelope (string serverPublicKeyPem, string kid, string plaintextJson)
    {
      using RSA rsa = CreateRsaFromJwk(serverPublicKeyPem, kid);

      byte[] aesKey = RandomNumberGenerator.GetBytes(32);
      byte[] nonce = RandomNumberGenerator.GetBytes(12);

      byte[] plaintext = Encoding.UTF8.GetBytes(plaintextJson);
      byte[] ciphertext = new byte[plaintext.Length];
      byte[] tag = new byte[16];
      using (var aesgcm = new AesGcm(aesKey))
      {
        aesgcm.Encrypt(nonce, plaintext, ciphertext, tag);
      }

      var keyMaterialObj = new
      {
        alg = "AES-256-GCM",
        key = Convert.ToBase64String(aesKey),
        nonce = Convert.ToBase64String(nonce)
      };
      string keyMaterialJson = JsonSerializer.Serialize(keyMaterialObj);
      byte[] keyMaterialBytes = Encoding.UTF8.GetBytes(keyMaterialJson);
      byte[] encryptedKeyMaterial = rsa.Encrypt(keyMaterialBytes, RSAEncryptionPadding.OaepSHA256);

      var envelope = new
      {
        kid = kid,
        encryptedKey = Convert.ToBase64String(encryptedKeyMaterial),
        ciphertext = Convert.ToBase64String(ciphertext),
        tag = Convert.ToBase64String(tag)
      };

      return JsonSerializer.Serialize(envelope);
    }
  }
}
