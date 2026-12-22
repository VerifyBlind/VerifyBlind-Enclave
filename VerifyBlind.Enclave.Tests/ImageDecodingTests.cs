using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using VerifyBlind.Enclave.Services;
using Xunit;

namespace VerifyBlind.Enclave.Tests;

public class ImageDecodingTests
{
    private static byte[] Encode(Action<Image<Rgb24>, Stream> save)
    {
        using var img = new Image<Rgb24>(8, 8);
        using var ms = new MemoryStream();
        save(img, ms);
        return ms.ToArray();
    }

    [Fact]
    public void Accepts_png_and_jpeg()
    {
        using var png = Image.Load<Rgb24>(ImageDecoding.Options, Encode((i, s) => i.SaveAsPng(s)));
        using var jpg = Image.Load<Rgb24>(ImageDecoding.Options, Encode((i, s) => i.SaveAsJpeg(s)));
        Assert.Equal(8, png.Width);
        Assert.Equal(8, jpg.Width);
    }

    [Fact]
    public void Rejects_other_formats()
    {
        Assert.Throws<UnknownImageFormatException>(() => Image.Load<Rgb24>(ImageDecoding.Options, Encode((i, s) => i.SaveAsGif(s))));
        Assert.Throws<UnknownImageFormatException>(() => Image.Load<Rgb24>(ImageDecoding.Options, Encode((i, s) => i.SaveAsWebp(s))));
        Assert.Throws<UnknownImageFormatException>(() => Image.Load<Rgb24>(ImageDecoding.Options, Encode((i, s) => i.SaveAsTiff(s))));
    }
}
