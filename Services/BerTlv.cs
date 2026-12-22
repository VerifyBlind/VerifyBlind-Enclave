namespace VerifyBlind.Enclave.Services;

/// <summary>TLV yapısı beklenenle birebir tutmuyor. Profil yalnız etiket ve uzunluk taşır, içerik taşımaz.</summary>
public class TlvFormatException : Exception
{
    public string Profile { get; }
    public TlvFormatException(string profile) : base($"TLV yapısı geçersiz ({profile}).") => Profile = profile;
}

/// <summary>
/// Tam TLV çözümü: etiket beklenen değer, bildirilen uzunluk kalan baytla birebir aynı olmalı.
/// Uzunluğun kısa (5D) ve uzun (81 5D, 82 00 5D) yazımı kabul edilir; belirsiz uzunluk (80) edilmez.
/// </summary>
internal static class BerTlv
{
    internal static byte[] ReadExact(byte[] data, params byte[] tag)
    {
        var tagHex = Convert.ToHexString(tag);
        if (!data.AsSpan().StartsWith(tag) || data.Length == tag.Length)
            throw new TlvFormatException($"tlv:tag,want:{tagHex},len:{data.Length}B");

        int offset = tag.Length;
        long length = data[offset++];
        if (length >= 0x80)
        {
            int count = (int)length & 0x7F;
            if (count is 0 or > 4 || data.Length - offset < count)
                throw new TlvFormatException($"tlv:lenform,tag:{tagHex},len:{data.Length}B");
            length = 0;
            while (count-- > 0) length = (length << 8) | data[offset++];
        }

        if (length != data.Length - offset)
            throw new TlvFormatException($"tlv:length,tag:{tagHex},decl:{length}B,have:{data.Length - offset}B");
        return data[offset..];
    }
}
