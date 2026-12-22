using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using VerifyBlind.Core.Models;

namespace VerifyBlind.Enclave.Services;

public class AwsKmsService : IKmsService, IDisposable
{
    /// <summary>
    /// Sırları saran anahtar. Koda gömülü (PCR0'a dahil) ve tam ARN olmalı: relay'den ya da ortamdan
    /// gelseydi, ele geçirilmiş sunucu kendi anahtarıyla sardığı sahte sırrı enclave'e açtırabilirdi.
    /// </summary>
    internal const string WrapKeyArn =
        "arn:aws:kms:eu-central-1:075820825383:key/f7ad3e3c-fc8c-404f-8a82-0c84fc2c4c15";

    private readonly AmazonKeyManagementServiceClient _client;
    private readonly IConfiguration _configuration;

    public AwsKmsService(IConfiguration configuration)
    {
        _configuration = configuration;

        var kmsConfig = new AmazonKeyManagementServiceConfig
        {
            RegionEndpoint = RegionEndpoint.GetBySystemName(
                configuration["KMS:Region"] ?? "eu-central-1")
        };

        var endpoint = configuration["KMS:Endpoint"];
        if (!string.IsNullOrEmpty(endpoint))
        {
            var region = configuration["KMS:Region"] ?? "eu-central-1";
            kmsConfig.ServiceURL = endpoint;
            // When ServiceURL is set, SDK loses region context for request signing
            kmsConfig.AuthenticationRegion = region;
            // vsock-proxy: bağlantı 127.0.0.1'e gider ama TLS uçtan uca enclave↔KMS'tir
            // (proxy yalnızca şifreli byte taşır). Sertifikayı gerçek KMS host'una karşı
            // doğrula → parent ele geçirilip proxy kötü endpoint'e yönlendirilse bile MITM olmaz.
            kmsConfig.HttpClientFactory = new VsockProxyHttpClientFactory($"kms.{region}.amazonaws.com");
        }

        _client = new AmazonKeyManagementServiceClient(kmsConfig);
    }

    /// <summary>
    /// vsock-proxy üzerinden KMS'e bağlanırken TLS doğrulamasını DOĞRU yapar:
    /// bağlantı 127.0.0.1'e gittiği için hostname uyuşmazlığı BEKLENİR ve tolere edilir,
    /// ancak (1) sertifika zinciri güvenilir bir köke çıkmalı, (2) sertifika gerçekten
    /// kms.&lt;region&gt;.amazonaws.com için olmalıdır. Böylece parent ele geçirilip vsock-proxy
    /// kötü bir endpoint'e yönlendirilse dahi, sahte sunucu geçerli KMS sertifikası sunamaz
    /// → TLS handshake başarısız → TCKN/ticket sızmaz (yalnızca DoS mümkün).
    /// Tek bir SocketsHttpHandler ile connection pooling sağlar.
    /// </summary>
    private sealed class VsockProxyHttpClientFactory : Amazon.Runtime.HttpClientFactory
    {
        private readonly HttpClient _cached;

        public VsockProxyHttpClientFactory(string expectedKmsHost)
        {
            var handler = new SocketsHttpHandler
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, certificate, _, sslPolicyErrors) =>
                    {
                        // 127.0.0.1'e bağlandığımız için YALNIZCA hostname-mismatch beklenir; onu tolere et.
                        // Zincir hatası (güvenilmeyen kök) veya sertifika yokluğu = olası MITM → REDDET.
                        const SslPolicyErrors tolerated = SslPolicyErrors.RemoteCertificateNameMismatch;
                        if ((sslPolicyErrors & ~tolerated) != SslPolicyErrors.None)
                            return false;
                        // Sunulan sertifika gerçekten KMS host'u için mi? (RFC 6125 SAN eşleşmesi)
                        return certificate is X509Certificate2 cert2 && cert2.MatchesHostname(expectedKmsHost);
                    }
                },
                PooledConnectionLifetime = TimeSpan.FromMinutes(10),
                MaxConnectionsPerServer = 20,
                EnableMultipleHttp2Connections = true
            };
            _cached = new HttpClient(handler);
        }

        public override HttpClient CreateHttpClient(IClientConfig clientConfig)
        {
            return _cached;
        }
    }

    // NOT: ComputeHmacAsync (kms:GenerateMac) KASITLI OLARAK KALDIRILDI.
    // Sebep: KMS'in attestation parametresi (Recipient) MAC işlemlerinde desteklenmiyor → izin
    // EC2 instance-role'üne verilmek zorundaydı ve sunucuya erişen herkes bir TCKN için user_id
    // hesaplatabiliyordu. Takma ad türetme artık enclave içinde yapılıyor (IdentityHmacService),
    // sır attestation koşullu Decrypt ile geliyor. Bu metodu GERİ EKLEME — eklendiği anda
    // "VerifyBlind takma adı kimliğe geri çeviremez" iddiası tekrar çöker.

    internal static DecryptRequest BuildDecryptRequest(byte[] ciphertext, byte[] attestationDocument, string purpose)
    {
        // EncryptionContext (AAD) — bootstrap'taki kms:Encrypt ile BİREBİR aynı olmalı (§4.1 bütünlük).
        // purpose: hangi sırrın açılacağını belirler (bkz. KmsPurpose). Yanlış değer → KMS reddeder.
        return new DecryptRequest
        {
            // Zarf başka bir anahtarla sarılmışsa KMS IncorrectKeyException döner.
            KeyId = WrapKeyArn,
            CiphertextBlob = new MemoryStream(ciphertext),
            EncryptionContext = new Dictionary<string, string>
            {
                ["purpose"] = purpose,
                ["app"] = "verifyblind"
            },
            Recipient = new RecipientInfo
            {
                KeyEncryptionAlgorithm = KeyEncryptionMechanism.RSAES_OAEP_SHA_256,
                AttestationDocument = new MemoryStream(attestationDocument)
            }
        };
    }

    public async Task<byte[]> DecryptWithAttestationAsync(byte[] ciphertext, byte[] attestationDocument, string purpose)
    {
        var response = await _client.DecryptAsync(BuildDecryptRequest(ciphertext, attestationDocument, purpose));
        // Recipient set olduğunda Plaintext BOŞ döner; sır CiphertextForRecipient (CMS) içindedir.
        if (response.CiphertextForRecipient == null)
            throw new InvalidOperationException("KMS Decrypt CiphertextForRecipient döndürmedi (Recipient/attestation desteği?).");
        return response.CiphertextForRecipient.ToArray();
    }

    public void Dispose() => _client.Dispose();
}