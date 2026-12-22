using System.Text;
using VerifyBlind.Enclave.Services;
using Xunit;
using static VerifyBlind.Enclave.Tests.ChipTestFixtures;

namespace VerifyBlind.Enclave.Tests;

/// <summary>
/// Kural: özeti doğrulanan baytlar ile kimlik bilgisinin okunduğu baytlar AYNI olmalı.
/// </summary>
public class VerifiedDataGroupTests
{
    private static readonly string SignedMrz = FixCheckDigits(
        "I<TUR123456789012345678901<<<<" +
        "9001010M3012310TUR<<<<<<<<<<<0" +
        "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<");

    private static readonly string UnsignedMrz = FixCheckDigits(
        "I<TUR987654321098765432109<<<<" +
        "8001010F3512310TUR<<<<<<<<<<<0" +
        "BASKA<<BIRI<<<<<<<<<<<<<<<<<<<");

    private static readonly byte[] Dg1Signed = Dg1(SignedMrz);
    private static readonly byte[] Dg2Signed = Dg2TestFixtures.ValidDg2;
    private static readonly byte[] Dg15Signed = Dg15(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x05 });

    private static string B64(byte[] b) => Convert.ToBase64String(b);

    private static byte[] WithUnsignedPrefix(byte[] signed, byte[] unsigned) =>
        new[] { signed[0], (byte)(0x80 | unsigned.Length) }.Concat(unsigned).Concat(signed).ToArray();

    private static void Verify(byte[] sod, byte[] dg1, byte[] dg2, byte[] dg15) =>
        PassiveAuth.VerifyDGHashes(sod, B64(dg1), B64(dg2), B64(dg15));

    private static readonly byte[] Sod = Lds((1, Dg1Signed), (2, Dg2Signed), (15, Dg15Signed));

    [Fact]
    public void Dg1_TicketNeverCarriesUnsignedIdentity()
    {
        var sent = WithUnsignedPrefix(Dg1Signed, Encoding.ASCII.GetBytes(UnsignedMrz.PadRight(126, ' ')));

        try { Verify(Sod, sent, Dg2Signed, Dg15Signed); }
        catch (PassiveAuthException) { return; } // red: kural korunuyor

        var ticket = MrzParser.ParseDG1ToTicket(B64(sent), "pk", "TUR");
        Assert.Equal("12345678901", ticket.TCKN);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(15)]
    public void UnsignedBytesBeforeSignedContent_Rejected(int dg)
    {
        byte[] Sent(int n, byte[] signed) => n == dg ? WithUnsignedPrefix(signed, new byte[10]) : signed;

        var ex = Assert.Throws<PassiveAuthException>(() =>
            Verify(Sod, Sent(1, Dg1Signed), Sent(2, Dg2Signed), Sent(15, Dg15Signed)));

        Assert.Contains($"dg:{dg},", ex.Profile);
    }

    /// <summary>Özet tutsa bile içerik uzunluğu bildirilen uzunluğa eşit değilse red.</summary>
    [Theory]
    [InlineData(1, true)]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(2, false)]
    [InlineData(15, true)]
    [InlineData(15, false)]
    public void ContentLengthDiffersFromDeclared_Rejected(int dg, bool extraByte)
    {
        byte[] Sent(int n, byte[] ef) =>
            n != dg ? ef : extraByte ? ef.Append((byte)0).ToArray() : ef[..^1];
        byte[] d1 = Sent(1, Dg1Signed), d2 = Sent(2, Dg2Signed), d15 = Sent(15, Dg15Signed);

        var ex = Assert.Throws<PassiveAuthException>(() =>
            Verify(Lds((1, d1), (2, d2), (15, d15)), d1, d2, d15));

        Assert.StartsWith($"pa:dg-tlv,dg:{dg},", ex.Profile);
    }

    [Fact]
    public void ExtractMrz_WithoutTlv_Rejected() =>
        Assert.ThrowsAny<Exception>(() => MrzParser.ExtractMrzFromDG1(Encoding.ASCII.GetBytes(SignedMrz)));

    [Fact]
    public void ExtractMrz_TrailingBytes_Rejected() =>
        Assert.ThrowsAny<Exception>(() => MrzParser.ExtractMrzFromDG1(Dg1Signed.Append((byte)0).ToArray()));

    // Geçerli kart: uzunluk kısa (5D) ya da uzun biçimde (81 5D, 82 00 5D) yazılmış olabilir.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void ShortAndLongLengthForms_Accepted(int lengthBytes)
    {
        var dg1 = Dg1(SignedMrz, lengthBytes);
        Verify(Lds((1, dg1), (2, Dg2Signed), (15, Dg15Signed)), dg1, Dg2Signed, Dg15Signed);
        Assert.Equal("12345678901", MrzParser.ParseDG1ToTicket(B64(dg1), "pk", "TUR").TCKN);
    }

    [Fact]
    public void Dg2_LongFormTwoByteLength_Accepted()
    {
        var jpeg = new byte[] { 0xFF, 0xD8, 0xFF }.Concat(new byte[15000]).Concat(new byte[] { 0xFF, 0xD9 }).ToArray();
        var dg2 = Dg2TestFixtures.BuildDg2(jpeg);
        Assert.Equal(0x82, dg2[1]);

        Verify(Lds((1, Dg1Signed), (2, dg2), (15, Dg15Signed)), Dg1Signed, dg2, Dg15Signed);
        Assert.Equal(jpeg, Dg2FaceExtractor.ExtractFaceImage(dg2));
    }

    // Konumlar: belge no 14, doğum 36, son geçerlilik 44, birleşik 59.
    [Theory]
    [InlineData(14)]
    [InlineData(36)]
    [InlineData(44)]
    [InlineData(59)]
    public void WrongCheckDigit_Rejected(int position)
    {
        var c = SignedMrz.ToCharArray();
        c[position] = c[position] == '9' ? '0' : (char)(c[position] + 1);
        Assert.ThrowsAny<Exception>(() => MrzParser.ParseDG1ToTicket(B64(Dg1(new string(c))), "pk", "TUR"));
    }

    [Fact]
    public void Verify_ReturnsExactlyTheSignedBytes()
    {
        var v = PassiveAuth.VerifyDGHashes(Sod, B64(Dg1Signed), B64(Dg2Signed), B64(Dg15Signed));
        Assert.Equal(Dg1Signed, v.Dg1);
        Assert.Equal(Dg2Signed, v.Dg2);
        Assert.Equal(Dg15Signed, v.Dg15);
        Assert.Equal("DG1:LDS DG2:LDS DG15:LDS", v.Summary);
    }

    [Fact]
    public void HashOverContentOnly_RejectedButVisibleInProfile()
    {
        var ex = Assert.Throws<PassiveAuthException>(() =>
            Verify(Lds((1, Dg1Signed[2..]), (2, Dg2Signed), (15, Dg15Signed)), Dg1Signed, Dg2Signed, Dg15Signed));
        Assert.EndsWith("tlv:ok,inner:match", ex.Profile);
    }

    /// <summary>ICAO 9303-5 örnek kartı (Utopia) — kontrol hanesi hesabının bağımsız dayanağı.</summary>
    [Fact]
    public void CheckDigits_IcaoSpecimen_Accepted() =>
        MrzParser.ValidateCheckDigits(
            "I<UTOD231458907<<<<<<<<<<<<<<<" +
            "7408122F1204159UTO<<<<<<<<<<<6" +
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<");

    [Fact]
    public void CheckDigitRejection_NamesFieldWithoutValues()
    {
        var c = SignedMrz.ToCharArray();
        c[59] = c[59] == '9' ? '0' : (char)(c[59] + 1);
        var ex = Assert.Throws<Dg1ParseException>(() =>
            MrzParser.ParseDG1ToTicket(B64(Dg1(new string(c))), "pk", "TUR"));
        Assert.Equal("mrz:check-digit,bad:comp", ex.Profile);
    }

    [Fact]
    public void NonDigitExpiry_RejectedWithoutLeakingValue()
    {
        var c = SignedMrz.ToCharArray();
        c[38] = 'X';
        var ex = Assert.Throws<Dg1ParseException>(() =>
            MrzParser.ParseDG1ToTicket(B64(Dg1(FixCheckDigits(new string(c)))), "pk", "TUR"));
        Assert.Equal("mrz:check-digit,bad:exp-nondigit", ex.Profile);
        Assert.DoesNotContain("X1231", ex.Message);
    }
}
