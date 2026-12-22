using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using VerifyBlind.Enclave.Services;
using Xunit;
using static VerifyBlind.Enclave.Tests.ChipTestFixtures;

namespace VerifyBlind.Enclave.Tests;

/// <summary>
/// card_id SOD baytlarının özetinden türediği için aynı kartın SOD'u tek bir dış biçimde kabul
/// edilmeli. Uydurma ülke (XQY) ve test içinde üretilen sertifika zinciri; gerçek kart verisi YOK.
/// </summary>
public class SodFormTests
{
    private const string Country = "XQY"; // sertifika önbelleği statik: diğer testlerin ülkesinden farklı olmalı
    private static readonly X509Certificate2 DocumentSigner = CreateTrustChain();

    private static readonly byte[] CardDg1 = Dg1(FixCheckDigits(
        $"I<{Country}123456789012345678901<<<<" +
        $"9001010M3512310{Country}<<<<<<<<<<<0" +
        "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<"));
    private static readonly byte[] CardDg2 = Dg2TestFixtures.ValidDg2;
    private static readonly byte[] Cms = SignedLds();
    private static readonly byte[] Genuine = Wrap(Cms);

    private static X509Certificate2 CreateTrustChain()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CSCA SOD", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var from = DateTimeOffset.UtcNow.AddDays(-1);
        using var ca = caReq.CreateSelfSigned(from, from.AddYears(1));

        var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Certificates", "CSCA", Country);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "test.crt"), ca.ExportCertificatePem());

        var dsKey = RSA.Create(2048);
        var dsReq = new CertificateRequest("CN=Test DS SOD", dsKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return dsReq.Create(ca, from, from.AddMonths(6), new byte[] { 2 }).CopyWithPrivateKey(dsKey);
    }

    private static byte[] SignedLds()
    {
        var cms = new SignedCms(new ContentInfo(new Oid("2.23.136.1.1.1"), Lds((1, CardDg1), (2, CardDg2))));
        cms.ComputeSignature(new CmsSigner(DocumentSigner) { IncludeOption = X509IncludeOption.EndCertOnly });
        return cms.Encode();
    }

    private static byte[] Wrap(byte[] content, int lengthBytes = 0) => Tlv(new byte[] { 0x77 }, content, lengthBytes);
    private static byte[] WithExtraByte(byte[] data) => data.Append((byte)0).ToArray();

    private static void Verify(byte[] sod) => PassiveAuth.Verify(Convert.ToBase64String(sod),
        Convert.ToBase64String(CardDg1), Convert.ToBase64String(CardDg2), "");

    private static void AssertRejected(byte[] sod, string profile)
    {
        var ex = Assert.Throws<PassiveAuthException>(() => Verify(sod));
        Assert.StartsWith(profile, ex.Profile);
    }

    [Fact]
    public void GenuineSod_Accepted()
    {
        Assert.Equal(0x82, Genuine[1]);
        Verify(Genuine);
    }

    [Fact]
    public void ByteAfterWrapper_Rejected() =>
        AssertRejected(WithExtraByte(Genuine), "pa:sod-tlv,tlv:length,tag:77");

    [Fact]
    public void MissingWrapper_Rejected() =>
        AssertRejected(Cms, "pa:sod-tlv,tlv:tag,want:77");

    [Fact]
    public void MissingWrapperWithExtraByte_Rejected() =>
        AssertRejected(WithExtraByte(Cms), "pa:sod-tlv,tlv:tag,want:77");

    [Fact]
    public void ByteInsideWrapperAfterContentInfo_Rejected() =>
        AssertRejected(Wrap(WithExtraByte(Cms)), "pa:sod-tlv,tlv:length,tag:30");

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    public void PaddedWrapperLength_Rejected(int lengthBytes) =>
        AssertRejected(Wrap(Cms, lengthBytes), "pa:sod-tlv,tlv:lenform,tag:77");

    [Fact]
    public void IndefiniteWrapperLength_Rejected() =>
        AssertRejected(new byte[] { 0x77, 0x80 }.Concat(Cms).Concat(new byte[2]).ToArray(),
            "pa:sod-tlv,tlv:lenform,tag:77");

    [Fact]
    public void EmptySod_Rejected() =>
        AssertRejected(Array.Empty<byte>(), "pa:sod-tlv,tlv:tag,want:77");
}
