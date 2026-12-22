using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using VerifyBlind.Enclave.Services;
using Xunit;
using static VerifyBlind.Enclave.Tests.ChipTestFixtures;

namespace VerifyBlind.Enclave.Tests;

/// <summary>
/// Geçerli kart çeşitleri: standarda uyan farklı basımlar kayıtta REDDEDİLMEMELİ. Kartlar uydurma;
/// yüzsüz kart ekleme uçtan sona çalışır.
/// </summary>
public class CardVariantTests
{
    private static string Mrz(string docNo = "A12B34567", string optional = "12345678901<<<<", string code = "I<",
        string dob = "900101", char sex = 'M', string expiry = "351231", string opt2 = "<<<<<<<<<<<",
        string name = "YILMAZ<<AHMET<CAN") =>
        FixCheckDigits($"{code}TUR{docNo}0{optional}{dob}0{sex}{expiry}0TUR{opt2}0{name.PadRight(30, '<')}");

    private static byte[] LdsContent(byte[] dg1, string digest = "SHA256", int version = 0, bool nullParams = false)
    {
        var (oid, hash) = digest switch
        {
            "SHA1" => ("1.3.14.3.2.26", (Func<byte[], byte[]>)SHA1.HashData),
            "SHA384" => ("2.16.840.1.101.3.4.2.2", SHA384.HashData),
            "SHA512" => ("2.16.840.1.101.3.4.2.3", SHA512.HashData),
            _ => ("2.16.840.1.101.3.4.2.1", SHA256.HashData)
        };
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(version);
            using (w.PushSequence()) { w.WriteObjectIdentifier(oid); if (nullParams) w.WriteNull(); }
            using (w.PushSequence())
                foreach (var (n, b) in new[] { (1, dg1), (2, CardIdTests.Dg2), (15, CardIdTests.CardDg15) })
                    using (w.PushSequence()) { w.WriteInteger(n); w.WriteOctetString(hash(b)); }
            if (version == 1)
                using (w.PushSequence())
                {
                    w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.PrintableString, "0108");
                    w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.PrintableString, "040000");
                }
        }
        return w.Encode();
    }

    private static readonly X509Certificate2 Rsa2048 = CardIdTests.IssueSigner(RSA.Create(2048));

    private static byte[] Cms(byte[] lds, X509Certificate2? signer = null, string cmsDigest = "2.16.840.1.101.3.4.2.1",
        bool signingTime = false, bool pss = false)
    {
        var cms = new SignedCms(new ContentInfo(new Oid("2.23.136.1.1.1"), lds));
        var s = new CmsSigner(signer ?? Rsa2048) { IncludeOption = X509IncludeOption.EndCertOnly, DigestAlgorithm = new Oid(cmsDigest) };
        if (pss) s.SignaturePadding = RSASignaturePadding.Pss;
        if (signingTime) s.SignedAttributes.Add(new Pkcs9SigningTime());
        cms.ComputeSignature(s);
        return cms.Encode();
    }

    private static byte[] Wrap(byte[] cms) => Tlv(new byte[] { 0x77 }, cms);

    // Dıştaki ContentInfo belirsiz uzunlukla (30 80 .. 00 00): DER değil, yalnız iPhone'dan ham gelebilir.
    private static byte[] Indefinite(byte[] cms)
    {
        int header = cms[1] < 0x80 ? 2 : 2 + (cms[1] & 0x7F);
        return new byte[] { 0x30, 0x80 }.Concat(cms[header..]).Concat(new byte[2]).ToArray();
    }

    private static readonly Dictionary<string, Func<(byte[] Dg1, byte[] Sod)>> Cases = new()
    {
        ["temel"] = () => Card(Mrz()),
        ["belge-kodu-ID"] = () => Card(Mrz(code: "ID")),
        ["belge-no-yalniz-rakam"] = () => Card(Mrz(docNo: "123456789")),
        ["belge-no-yalniz-harf"] = () => Card(Mrz(docNo: "ZZZZZZZZZ")),
        ["belge-no-kisa"] = () => Card(Mrz(docNo: "A1234567<")),
        ["opsiyonel-alan-dolu"] = () => Card(Mrz(optional: "12345678901<ABC")),
        ["tckn-yok"] = () => Card(Mrz(optional: "<<<<<<<<<<<<<<<")),
        ["ikinci-opsiyonel-dolu"] = () => Card(Mrz(opt2: "ABC12345678")),
        ["cinsiyet-bos"] = () => Card(Mrz(sex: '<')),
        ["cinsiyet-F-1940"] = () => Card(Mrz(dob: "400229", sex: 'F')),
        ["2008-dogumlu"] = () => Card(Mrz(dob: "080601")),
        ["uzun-kesilmis-ad"] = () => Card(Mrz(name: "KARAOSMANOGLU<<ABDURRAHMANMEHM")),
        ["tek-ad"] = () => Card(Mrz(name: "YILMAZ")),
        ["dg1-uzun-uzunluk-81"] = () => Card(Mrz(), lengthBytes: 1),
        ["dg1-uzun-uzunluk-82"] = () => Card(Mrz(), lengthBytes: 2),
        ["lds-sha1"] = () => Card(Mrz(), "SHA1"),
        ["lds-sha384"] = () => Card(Mrz(), "SHA384"),
        ["lds-sha512"] = () => Card(Mrz(), "SHA512"),
        ["lds-null-parametre"] = () => Built(d => Wrap(Cms(LdsContent(d, nullParams: true)))),
        ["lds-surum-1"] = () => Built(d => Wrap(Cms(LdsContent(d, version: 1)))),
        ["imza-rsa3072"] = () => Built(d => Wrap(Cms(LdsContent(d), CardIdTests.IssueSigner(RSA.Create(3072))))),
        ["imza-sha384"] = () => Built(d => Wrap(Cms(LdsContent(d), cmsDigest: "2.16.840.1.101.3.4.2.2"))),
        ["imza-sha512"] = () => Built(d => Wrap(Cms(LdsContent(d), cmsDigest: "2.16.840.1.101.3.4.2.3"))),
        ["imza-rsa-pss"] = () => Built(d => Wrap(Cms(LdsContent(d), pss: true))),
        ["imza-ecdsa-p256"] = () => Built(d => Wrap(Cms(LdsContent(d), CardIdTests.IssueSigner(ECDsa.Create(ECCurve.NamedCurves.nistP256))))),
        ["imza-ecdsa-p384"] = () => Built(d => Wrap(Cms(LdsContent(d), CardIdTests.IssueSigner(ECDsa.Create(ECCurve.NamedCurves.nistP384))))),
        ["sod-uzun-zarf-uzunlugu"] = () => Built(d => Tlv(new byte[] { 0x77 }, Cms(LdsContent(d)), 3)),
        ["birlesik-hane-standart-disi"] = () => Card(BreakComposite(Mrz())),
        ["imza-zamani-var"] = () => Built(d => Wrap(Cms(LdsContent(d), signingTime: true))),
        ["sod-belirsiz-uzunluk"] = () => Built(d => Wrap(Indefinite(Cms(LdsContent(d))))),
    };

    private static string BreakComposite(string mrz) =>
        mrz[..59] + (char)('0' + (mrz[59] - '0' + 1) % 10) + mrz[60..];

    private static (byte[], byte[]) Card(string mrz, string digest = "SHA256", int lengthBytes = 0)
    {
        var dg1 = Dg1(mrz, lengthBytes);
        return (dg1, Wrap(Cms(LdsContent(dg1, digest))));
    }

    private static (byte[], byte[]) Built(Func<byte[], byte[]> sod)
    {
        var dg1 = Dg1(Mrz());
        return (dg1, sod(dg1));
    }

    public static IEnumerable<object[]> Names => Cases.Keys.Select(k => new object[] { k });

    [Theory]
    [MemberData(nameof(Names))]
    public async Task GenuineVariant_Registers(string name)
    {
        var (dg1, sod) = Cases[name]();
        Assert.Matches("^[0-9a-f]{64}$", await CardIdTests.RegisterCardId(dg1, sod));
    }
}
