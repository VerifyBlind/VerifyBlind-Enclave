using VerifyBlind.Enclave.Services;
using Xunit;

namespace VerifyBlind.Enclave.Tests;

/// <summary>
/// Zarfı relay getirir. Decrypt'te anahtar sabitlenmezse KMS, başka bir hesabın anahtarıyla
/// sarılmış sahte bir sırrı da açar ve enclave onu kendi sırrı sanır.
/// </summary>
public class AwsKmsServiceTests
{
    [Theory]
    [InlineData(KmsPurpose.TicketMac)]
    [InlineData(KmsPurpose.IdentityHmac)]
    public void DecryptRequest_IsPinnedToOurKey(string purpose)
    {
        var request = AwsKmsService.BuildDecryptRequest([1, 2, 3], [4, 5, 6], purpose);

        Assert.Equal(AwsKmsService.WrapKeyArn, request.KeyId);
        Assert.Equal([1, 2, 3], request.CiphertextBlob.ToArray());
        Assert.Equal([4, 5, 6], request.Recipient.AttestationDocument.ToArray());
        Assert.Equal(purpose, request.EncryptionContext["purpose"]);
        Assert.Equal("verifyblind", request.EncryptionContext["app"]);
        Assert.Equal(2, request.EncryptionContext.Count);
    }

    /// <summary>
    /// Tam ARN şart: alias ya da yalın anahtar kimliği, isteği imzalayan hesapta çözülür;
    /// saldırgan kendi AWS bilgisini verirse kendi anahtarına gider.
    /// </summary>
    [Fact]
    public void WrapKeyArn_IsFullKeyArn()
        => Assert.Matches(@"^arn:aws:kms:eu-central-1:\d{12}:key/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
            AwsKmsService.WrapKeyArn);
}
