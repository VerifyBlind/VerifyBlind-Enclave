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
/// RegisterAsync, uydurma ülke (XQZ) ve test içinde üretilen sahte sertifika zinciriyle. Belge
/// politikası yalnız TUR kabul ettiği için geçerli sahte kart ERR_UNSUPPORTED_COUNTRY'de durur:
/// o noktaya varması pasif ve aktif doğrulamayı geçtiğini gösterir.
/// </summary>
public class RegisterVerifiedChipTests
{
    private const string Country = "XQZ";
    private static readonly RSA ChipKey = RSA.Create(2048);
    private static readonly X509Certificate2 DocumentSigner = CreateTrustChain();

    private static readonly byte[] CardDg1 = Dg1(FixCheckDigits(
        $"I<{Country}123456789012345678901<<<<" +
        $"9001010M3512310{Country}<<<<<<<<<<<0" +
        "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<"));
    private static readonly byte[] CardDg15 = Dg15(ChipKey.ExportSubjectPublicKeyInfo());

    private static X509Certificate2 CreateTrustChain()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CSCA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var from = DateTimeOffset.UtcNow.AddDays(-1);
        using var ca = caReq.CreateSelfSigned(from, from.AddYears(1));

        var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Certificates", "CSCA", Country);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "test.crt"), ca.ExportCertificatePem());

        var dsKey = RSA.Create(2048);
        var dsReq = new CertificateRequest("CN=Test DS", dsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return dsReq.Create(ca, from, from.AddMonths(6), new byte[] { 1 }).CopyWithPrivateKey(dsKey);
    }

    private static byte[] Sod(params (int, byte[])[] groups)
    {
        var cms = new SignedCms(new ContentInfo(new Oid("2.23.136.1.1.1"), Lds(groups)));
        cms.ComputeSignature(new CmsSigner(DocumentSigner) { IncludeOption = X509IncludeOption.EndCertOnly });
        return Tlv(new byte[] { 0x77 }, cms.Encode());
    }

    private static async Task<RegistrationException> Register(byte[] dg1, byte[] dg15, bool withSignature = true)
    {
        const string nonce = "test-nonce";
        var challenge = SHA256.HashData(Encoding.UTF8.GetBytes(nonce))[..8];
        var dg2 = Dg2TestFixtures.ValidDg2;
        var sod = dg15.Length > 0 ? Sod((1, CardDg1), (2, dg2), (15, CardDg15)) : Sod((1, CardDg1), (2, dg2));
        var payload = new SecurePayload
        {
            Nonce = nonce,
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            NonceSignature = "sig",
            SOD = Convert.ToBase64String(sod),
            DG1 = Convert.ToBase64String(dg1),
            DG2 = Convert.ToBase64String(dg2),
            DG15 = Convert.ToBase64String(dg15),
            AAChallenge = Convert.ToBase64String(challenge),
            ActiveSig = withSignature
                ? Convert.ToBase64String(ChipKey.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                : ""
        };
        var (blob, aesKey, _) = CryptoUtils.AesEncrypt(JsonSerializer.Serialize(payload));

        var keys = new Mock<IEnclaveKeyService>();
        keys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>())).Returns(aesKey);
        keys.Setup(k => k.VerifyEnclaveSignature(It.IsAny<string>(), It.IsAny<string>())).Returns(true);
        var service = new EnclaveService(keys.Object, Mock.Of<IBiometricService>(), Mock.Of<ITicketMacService>(),
            Mock.Of<IIdentityHmacService>(), Mock.Of<IAntiSpoofService>(), new FlowEmbeddingCache(),
            Mock.Of<IChoreographyVerifier>());

        return await Assert.ThrowsAsync<RegistrationException>(() => service.RegisterAsync(
            new RegistrationRequest { EncryptedKey = "enc", AesBlob = blob, Nonce = nonce }, new DiagLog()));
    }

    [Fact]
    public async Task GenuineBytes_PassChipChecks()
    {
        var ex = await Register(CardDg1, CardDg15);
        Assert.Equal("ERR_UNSUPPORTED_COUNTRY", ex.ErrorCode);
        Assert.Equal(Country, ex.IssuingCountry);
    }

    [Fact]
    public async Task Dg1WithExtraByte_RejectedAtPassiveAuth()
    {
        var ex = await Register(CardDg1.Append((byte)0).ToArray(), CardDg15);
        Assert.Equal("ERR_PASSIVE_AUTH", ex.ErrorCode);
        Assert.StartsWith("pa:dg1-unreadable,tlv:length", ex.Diagnostic);
    }

    [Fact]
    public async Task Dg15WithExtraByte_RejectedBeforeItsKeyIsUsed()
    {
        var ex = await Register(CardDg1, CardDg15.Append((byte)0).ToArray());
        Assert.Equal("ERR_PASSIVE_AUTH", ex.ErrorCode);
        Assert.StartsWith("pa:dg-hash,dg:15", ex.Diagnostic);
    }

    [Fact]
    public async Task Dg15PresentButActiveSignatureMissing_ThrowsActiveAuth()
    {
        var ex = await Register(CardDg1, CardDg15, withSignature: false);
        Assert.Equal(RegistrationStep.ActiveAuthentication, ex.Step);
    }

    [Fact]
    public async Task NoDg15AndNoActiveSig_ThrowsActiveAuth()
    {
        var ex = await Register(CardDg1, Array.Empty<byte>(), withSignature: false);
        Assert.Equal(RegistrationStep.ActiveAuthentication, ex.Step);
    }
}
