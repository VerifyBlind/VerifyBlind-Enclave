using System.Security.Cryptography;
using System.Text;

namespace VerifyBlind.Enclave.Tests;

/// <summary>Uydurma DG1/DG15/SOD içerikleri. Gerçek kart verisi YOK.</summary>
internal static class ChipTestFixtures
{
    internal static byte[] Tlv(byte[] tag, byte[] content, int lengthBytes = 0)
    {
        byte[] len;
        if (lengthBytes == 0 && content.Length < 0x80)
            len = new[] { (byte)content.Length };
        else
        {
            var n = lengthBytes > 0 ? lengthBytes : content.Length < 0x100 ? 1 : 2;
            len = new byte[n + 1];
            len[0] = (byte)(0x80 | n);
            for (int i = 0; i < n; i++) len[n - i] = (byte)(content.Length >> (8 * i));
        }
        return tag.Concat(len).Concat(content).ToArray();
    }

    /// <param name="lengthBytes">0 = en kısa biçim; 1-4 = uzun biçim, o kadar uzunluk baytı.</param>
    internal static byte[] Dg1(string mrz, int lengthBytes = 0) =>
        Tlv(new byte[] { 0x61 },
            Tlv(new byte[] { 0x5F, 0x1F }, Encoding.ASCII.GetBytes(mrz), lengthBytes), lengthBytes);

    internal static byte[] Dg15(byte[] spki) => Tlv(new byte[] { 0x6F }, spki);

    /// <summary>TD1 MRZ'nin dört kontrol hanesini (14, 36, 44, 59) doğru değerle yazar.</summary>
    internal static string FixCheckDigits(string mrz)
    {
        var c = mrz.ToCharArray();
        c[14] = Digit(new string(c, 5, 9));
        c[36] = Digit(new string(c, 30, 6));
        c[44] = Digit(new string(c, 38, 6));
        c[59] = Digit(new string(c, 5, 25) + new string(c, 30, 7) + new string(c, 38, 7) + new string(c, 48, 11));
        return new string(c);
    }

    private static char Digit(string s)
    {
        int sum = 0;
        for (int i = 0; i < s.Length; i++)
        {
            int v = s[i] == '<' ? 0 : char.IsDigit(s[i]) ? s[i] - '0' : s[i] - 'A' + 10;
            sum += v * (i % 3 == 0 ? 7 : i % 3 == 1 ? 3 : 1);
        }
        return (char)('0' + sum % 10);
    }

    /// <summary>SHA-256 özetli LDSSecurityObject (SOD'un imzalı içeriği).</summary>
    internal static byte[] Lds(params (int Number, byte[] Signed)[] groups)
    {
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(0);
            using (w.PushSequence()) w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1");
            using (w.PushSequence())
                foreach (var (number, signed) in groups)
                    using (w.PushSequence())
                    {
                        w.WriteInteger(number);
                        w.WriteOctetString(SHA256.HashData(signed));
                    }
        }
        return w.Encode();
    }
}
