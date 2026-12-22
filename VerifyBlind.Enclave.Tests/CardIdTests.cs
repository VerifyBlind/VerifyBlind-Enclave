using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Moq;
using VerifyBlind.Core.Crypto;
using VerifyBlind.Core.Models;
using VerifyBlind.Enclave.Services;
using VerifyBlind.Enclave.Services.Liveness;
using Xunit;
using static VerifyBlind.Enclave.Tests.ChipTestFixtures;

namespace VerifyBlind.Enclave.Tests;

/// <summary>
/// card_id SOD'un yalnız İMZALI içeriğinden türemeli: imzasız alanları değiştirmek aynı karta yeni
/// card_id kazandırmamalı. Yüzsüz kart ekleme uçtan sona çalışır; kart ve sertifikalar uydurma.
/// </summary>
public class CardIdTests
{
    private static readonly RSA ChipKey = RSA.Create(2048);
    private static X509Certificate2 Ca = null!;
    private static readonly X509Certificate2 DocumentSigner = CreateTrustChain();
    internal static readonly byte[] Dg2 = Dg2TestFixtures.ValidDg2;
    internal static readonly byte[] CardDg15 = Dg15(ChipKey.ExportSubjectPublicKeyInfo());
    private static readonly byte[] CardA = CardDg1("123456789");
    private static readonly byte[] CardB = CardDg1("987654321");

    private static byte[] CardDg1(string docNo) => Dg1(FixCheckDigits(
        $"I<TUR{docNo}012345678901<<<<" +
        "9001010M3512310TUR<<<<<<<<<<<0" +
        "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<"));

    private static X509Certificate2 CreateTrustChain()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CSCA CardId", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var from = DateTimeOffset.UtcNow.AddDays(-1);
        var ca = Ca = caReq.CreateSelfSigned(from, from.AddYears(1));

        // Kayıt yalnız TUR kabul eder. Sahte kök diske yazılmaz, yalnız bu test sürecinin önbelleğine girer.
        var cache = (ConcurrentDictionary<string, X509Certificate2Collection>)typeof(PassiveAuth)
            .GetField("_countryCertsCache", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        cache["TUR"] = new X509Certificate2Collection(ca);

        var dsKey = RSA.Create(2048);
        var dsReq = new CertificateRequest("CN=Test DS CardId", dsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return dsReq.Create(ca, from, from.AddMonths(6), RandomNumberGenerator.GetBytes(12)).CopyWithPrivateKey(dsKey);
    }

    /// <summary>Aynı sahte köke bağlı ikinci bir belge imzacısı (RSA ya da ECDSA).</summary>
    internal static X509Certificate2 IssueSigner(AsymmetricAlgorithm key)
    {
        var name = new X500DistinguishedName("CN=Test DS Cesit");
        var req = key is ECDsa ec
            ? new CertificateRequest(name, ec, HashAlgorithmName.SHA256)
            : new CertificateRequest(name, (RSA)key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var gen = X509SignatureGenerator.CreateForRSA(Ca.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
        var cert = req.Create(Ca.SubjectName, gen, Ca.NotBefore, Ca.NotBefore.AddMonths(6), RandomNumberGenerator.GetBytes(12));
        return key is ECDsa e ? cert.CopyWithPrivateKey(e) : cert.CopyWithPrivateKey((RSA)key);
    }

    private static SignedCms Sign(byte[] dg1)
    {
        var cms = new SignedCms(new ContentInfo(new Oid("2.23.136.1.1.1"), Lds((1, dg1), (2, Dg2), (15, CardDg15))));
        cms.ComputeSignature(new CmsSigner(DocumentSigner) { IncludeOption = X509IncludeOption.EndCertOnly });
        return cms;
    }

    private static byte[] Sod(SignedCms cms) => Tlv(new byte[] { 0x77 }, cms.Encode());

    internal static async Task<string> RegisterCardId(byte[] dg1, byte[] sod)
    {
        const string nonce = "test-nonce";
        var challenge = SHA256.HashData(Encoding.UTF8.GetBytes(nonce))[..8];
        var (_, userPubKey) = CryptoUtils.GenerateRsaKeyPair();
        var (blob, aesKey, _) = CryptoUtils.AesEncrypt(JsonSerializer.Serialize(new SecurePayload
        {
            Nonce = nonce,
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            NonceSignature = "sig",
            SOD = Convert.ToBase64String(sod),
            DG1 = Convert.ToBase64String(dg1),
            DG2 = Convert.ToBase64String(Dg2),
            DG15 = Convert.ToBase64String(CardDg15),
            AAChallenge = Convert.ToBase64String(challenge),
            ActiveSig = Convert.ToBase64String(ChipKey.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
            UserPubKey = userPubKey,
            CardOnly = true
        }));

        var keys = new Mock<IEnclaveKeyService>();
        keys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>())).Returns(aesKey);
        keys.Setup(k => k.VerifyEnclaveSignature(It.IsAny<string>(), It.IsAny<string>())).Returns(true);
        var hmac = new Mock<IIdentityHmacService>();
        hmac.Setup(h => h.ComputeHmac(It.IsAny<string>()))
            .Returns((string s) => Convert.ToBase64String(HMACSHA256.HashData(new byte[32], Encoding.UTF8.GetBytes(s))));
        var mac = new Mock<ITicketMacService>();
        mac.Setup(m => m.ComputeMac(It.IsAny<TicketPayload>())).Returns("mac");
        var service = new EnclaveService(keys.Object, Mock.Of<IBiometricService>(), mac.Object, hmac.Object,
            Mock.Of<IAntiSpoofService>(), new FlowEmbeddingCache(), Mock.Of<IChoreographyVerifier>());

        var result = await service.RegisterAsync(
            new RegistrationRequest { EncryptedKey = "enc", AesBlob = blob, Nonce = nonce, CountryIsoCode = "TUR" }, new DiagLog());
        return result.Item3;
    }

    [Fact]
    public async Task UnsignedAttributeAdded_SameCardId()
    {
        var cms = Sign(CardA);
        var original = Sod(cms);
        cms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData("1.2.3.4.5", new byte[] { 0x04, 0x01, 0x2A }));
        var altered = Sod(cms);
        Assert.NotEqual(original, altered);

        Assert.Equal(await RegisterCardId(CardA, original), await RegisterCardId(CardA, altered));
    }

    [Fact]
    public async Task ExtraCertificateAdded_SameCardId()
    {
        var cms = Sign(CardA);
        var original = Sod(cms);
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=Ek", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        cms.AddCertificate(req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1)));
        var altered = Sod(cms);
        Assert.NotEqual(original, altered);

        Assert.Equal(await RegisterCardId(CardA, original), await RegisterCardId(CardA, altered));
    }

    [Fact]
    public async Task DifferentCards_DifferentCardId()
    {
        var a = await RegisterCardId(CardA, Sod(Sign(CardA)));
        Assert.Matches("^[0-9a-f]{64}$", a);
        Assert.NotEqual(a, await RegisterCardId(CardB, Sod(Sign(CardB))));
    }
}
