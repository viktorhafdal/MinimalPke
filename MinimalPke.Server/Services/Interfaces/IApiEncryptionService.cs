using System.Security.Cryptography;

namespace MinimalPke.Server.Services.Interfaces
{
  public interface IApiEncryptionService
  {
    RSA GenerateAndSaveRsa(string pathToPrivateKey);
    RSA LoadRsaFromFile(string pathToPrivateKey);
    string ExportPublicKeyPem(RSA rsa);
    string ExportPublicJwk(RSA rsa, string kid);
    string DecryptEnvelope(RSA rsaPrivate, string envelopeJson);
  }
}
