using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Formats;
using SixLabors.ImageSharp.Formats.Jpeg;
using SixLabors.ImageSharp.Formats.Png;
using SixLabors.ImageSharp.Memory;

namespace VerifyBlind.Enclave.Services;

/// <summary>İstemciden gelen görüntüler için: yalnız JPEG/PNG çözücüsü ve bellek üst sınırı.</summary>
internal static class ImageDecoding
{
    public static readonly DecoderOptions Options = new()
    {
        MaxFrames = 1,
        Configuration = new Configuration(new JpegConfigurationModule(), new PngConfigurationModule())
        {
            MemoryAllocator = MemoryAllocator.Create(new MemoryAllocatorOptions { AllocationLimitMegabytes = 256 })
        }
    };
}
