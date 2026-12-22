using System.Security.Cryptography;
using System.Text;
using VerifyBlind.Core.Models;
using VerifyBlind.Enclave.Services;
using Moq;
using Xunit;
using VerifyBlind.Enclave.Services.Liveness;
using VerifyBlind.Enclave.Services.UniqueCount;

namespace VerifyBlind.Enclave.Tests;

public class EnclaveServiceTests
{
    private readonly Mock<IEnclaveKeyService> _enclaveKeys = new();
    private readonly Mock<IIdentityHmacService> _idHmac = new();
    private readonly Mock<IBiometricService> _biometrics = new();
    private readonly Mock<ITicketMacService> _ticketMac = new();
    private readonly Mock<IAntiSpoofService> _antiSpoof = new();
    private readonly Mock<IChoreographyVerifier> _choreography = new();
    private readonly EnclaveService _service;

    public EnclaveServiceTests()
    {
        // Setup realistic defaults
        _enclaveKeys.Setup(k => k.GetEnclavePublicKey()).Returns("fake-pub-key");
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("fake-sig");
        _enclaveKeys.Setup(k => k.GetAttestationDocument()).Returns("fake-attestation");

        _ticketMac.Setup(m => m.ComputeMac(It.IsAny<TicketPayload>())).Returns("fake-mac");
        _ticketMac.Setup(m => m.VerifyMac(It.IsAny<SignedTicket>())).Returns(true);

        // Anti-spoof: model loaded, always returns live (index 1 = 1.0) in unit tests
        _antiSpoof.Setup(a => a.IsModelLoaded).Returns(true);
        _antiSpoof.Setup(a => a.Predict(It.IsAny<byte[]>())).Returns(new[] { 0f, 1.0f, 0f });

        // Hareket kanıtı zorunlu: varsayılan servis, gelen kanıtı "yapı doğru, kimlik tutuyor" ölçer.
        // Hareket kapısının kendisi ServiceWithChoreography testlerinde sınanır.
        _choreography.Setup(v => v.Measure(It.IsAny<ChoreographyProof>(), It.IsAny<Choreography>(), It.IsAny<byte[]?>()))
                     .Returns(new ChoreographyOutcome { Status = ChoreographyVerifier.StatusMeasured, IdentityMin = 0.6 });

        _service = new EnclaveService(_enclaveKeys.Object, _biometrics.Object, _ticketMac.Object, _idHmac.Object, _antiSpoof.Object, new FlowEmbeddingCache(), _choreography.Object);
    }

    // ── Handshake ─────────────────────────────────────────────────────────────

    [Fact]
    public void Handshake_ReturnsNonceAndChallenges()
    {
        var diag = new DiagLog();
        var response = _service.Handshake(diag);

        Assert.NotNull(response);
        Assert.NotEmpty(response.Nonce);
        Assert.NotEmpty(response.NonceSignature);
        Assert.NotNull(response.Challenges);
        Assert.Equal(5, response.Challenges.Count);
    }

    [Fact]
    public void Handshake_NonceIsUniqueEachCall()
    {
        var diag = new DiagLog();
        var r1 = _service.Handshake(diag);
        var r2 = _service.Handshake(diag);

        Assert.NotEqual(r1.Nonce, r2.Nonce);
    }

    [Fact]
    public void Handshake_SignsNonceWithEnclaveKey()
    {
        var diag = new DiagLog();
        _service.Handshake(diag);

        _enclaveKeys.Verify(k => k.SignDataWithEnclaveKey(It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public void Handshake_FetchesAttestationDocument()
    {
        var diag = new DiagLog();
        var response = _service.Handshake(diag);

        _enclaveKeys.Verify(k => k.GetAttestationDocument(), Times.Once);
        Assert.Equal("fake-attestation", response.AttestationDocument);
    }

    [Fact]
    public void Handshake_ChallengesHaveNoConsecutiveDuplicates()
    {
        var diag = new DiagLog();
        var response = _service.Handshake(diag);

        for (int i = 1; i < response.Challenges.Count; i++)
            Assert.NotEqual(response.Challenges[i - 1], response.Challenges[i]);
    }

    /// <summary>
    /// 🔴 El sıkışmadaki olay dizisi, register'da nonce'tan yeniden türetilenle AYNI olmalı.
    /// Değilse enclave istemcinin kanıtını, istemciye söylediğinden başka bir diziye göre ölçer
    /// ve her meşru kayıt "yapı bozuk" diye düşer.
    /// </summary>
    [Fact]
    public void Handshake_ChoreographyIsDerivedFromNonce()
    {
        var response = _service.Handshake(new DiagLog());

        Assert.NotNull(response.Choreography);
        var rederived = ChoreographyGenerator.FromNonce(response.Nonce);
        Assert.Equal(
            ChoreographyGenerator.Describe(rederived),
            ChoreographyGenerator.Describe(response.Choreography!));
    }

    /// <summary>Alan JSON'da "choreography" adıyla, olaylar SAYI olarak gider — istemci sözleşmesi.</summary>
    [Fact]
    public void Handshake_ChoreographySerializesAsNumbers()
    {
        var response = _service.Handshake(new DiagLog());
        var json = System.Text.Json.JsonSerializer.Serialize(response);

        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var choreography = doc.RootElement.GetProperty("choreography");
        Assert.Equal(ChoreographyGenerator.Version, choreography.GetProperty("version").GetInt32());
        var events = choreography.GetProperty("events");
        Assert.Equal(ChoreographyGenerator.EventCount, events.GetArrayLength());
        Assert.Equal(System.Text.Json.JsonValueKind.Number, events[0].ValueKind);
        Assert.InRange(events[0].GetInt32(), 1, 4);
    }

    // ── Login Handshake ───────────────────────────────────────────────────────

    [Fact]
    public void LoginHandshake_ReturnsAttestationDocument()
    {
        var diag = new DiagLog();
        var response = _service.LoginHandshake(diag);

        Assert.NotNull(response);
        Assert.Equal("fake-attestation", response.AttestationDocument);
        _enclaveKeys.Verify(k => k.GetAttestationDocument(), Times.Once);
    }

    // ── RegisterAsync helpers ─────────────────────────────────────────────────

    /// <summary>Builds an AES-encrypted RegistrationRequest with the given SecurePayload fields.</summary>
    private RegistrationRequest BuildRequest(
        string nonce, long timestamp, string nonceSignature,
        string dg1 = "", string dg15 = "", string activeSig = "",
        string sod = "", string dg2 = "", string userPubKey = "")
    {
        var payload = new VerifyBlind.Core.Models.SecurePayload
        {
            Nonce = nonce,
            Timestamp = timestamp,
            NonceSignature = nonceSignature,
            DG1 = dg1,
            DG15 = dg15,
            ActiveSig = activeSig,
            SOD = sod,
            UserPubKey = userPubKey
        };
        var json = System.Text.Json.JsonSerializer.Serialize(payload);
        var (aesCipher, aesKey, _) = VerifyBlind.Core.Crypto.CryptoUtils.AesEncrypt(json);
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>())).Returns(aesKey);

        // Düz metin nonce kopyası — üretimde istemci gönderir, relay tüketir, enclave şifreli
        // yükteki asılla EŞLEŞTİĞİNİ doğrular (güvenlik denetimi #2b).
        return new RegistrationRequest { EncryptedKey = "enc", AesBlob = aesCipher, Nonce = nonce };
    }

    // ── Düz metin nonce ↔ şifreli nonce tutarlılığı (güvenlik denetimi #2b) ───

    /// <summary>
    /// Relay'in tükettiği nonce ile enclave'in imzasını doğruladığı nonce AYNI olmak zorunda.
    /// Eşleşmezse saldırgan, başkasının rezervasyonunu yakabilir ya da kendi yükünü taze bir
    /// nonce'la tekrar tekrar gönderebilirdi.
    /// </summary>
    [Fact]
    public async Task RegisterAsync_PlainNonceMismatch_Rejected()
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var request = BuildRequest("gercek-nonce", ts, "sig");
        request.Nonce = "baska-bir-nonce";          // düz kopya şifreli asılla uyuşmuyor

        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.NonceVerification, ex.Step);
        Assert.Equal("nonce-plain-mismatch", ex.Diagnostic);
    }

    /// <summary>
    /// Düz kopya hiç yoksa fail-closed. Relay bunu zaten daha önce reddeder; buraya ulaşması
    /// relay'in atlandığı anlamına gelir.
    /// </summary>
    [Fact]
    public async Task RegisterAsync_PlainNonceMissing_Rejected()
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var request = BuildRequest("gercek-nonce", ts, "sig");
        request.Nonce = null;

        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.NonceVerification, ex.Step);
        Assert.Equal("nonce-plain-missing", ex.Diagnostic);
    }

    // ── RegisterAsync — error paths ───────────────────────────────────────────

    [Fact]
    public async Task RegisterAsync_RsaDecryptFails_ThrowsRegistrationExceptionStep1()
    {
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>()))
            .Throws(new InvalidOperationException("Key not available"));

        var request = new RegistrationRequest { EncryptedKey = "bad", AesBlob = "bad" };
        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.RsaDecrypt, ex.Step);
    }

    [Fact]
    public async Task RegisterAsync_AesDecryptFails_ThrowsRegistrationExceptionStep2()
    {
        // RSA decrypt succeeds but returns a key that won't work for AES
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>()))
            .Returns("not-a-valid-aes-key");

        var request = new RegistrationRequest { EncryptedKey = "enc", AesBlob = "bad-aes-blob" };
        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.AesDecrypt, ex.Step);
    }

    [Fact]
    public async Task RegisterAsync_DiagLogRecordsSteps()
    {
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>()))
            .Throws(new InvalidOperationException("fail"));

        var diag = new DiagLog();
        try { await _service.RegisterAsync(new RegistrationRequest { EncryptedKey = "k", AesBlob = "b" }, diag); }
        catch { }

        Assert.NotEmpty(diag.Entries);
    }

    /// <summary>
    /// Süre aşımı AYRI kodla (ERR_NONCE_EXPIRED) raporlanmalı: relay bu kodu beklenen kullanıcı
    /// durumu sayıp Sentry'ye event üretmeyen seviyede logluyor. Kod ERR_NONCE_VERIFICATION'a geri
    /// düşerse geç kalan her kullanıcı yeniden uyarı (ve Sentry kotası) üretir.
    /// </summary>
    [Fact]
    public async Task RegisterAsync_NonceExpired_ThrowsNonceExpiredWithAgeDiagnostic()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var request = BuildRequest(
            nonce: "test-nonce",
            timestamp: now - 1000, // 16+ dakika önce — süresi dolmuş (limit 900s)
            nonceSignature: "sig");

        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.NonceVerification, ex.Step);
        Assert.Equal("ERR_NONCE_EXPIRED", ex.ErrorCode);
        Assert.StartsWith("nonce-expired age=", ex.Diagnostic);
        Assert.Contains("max=900s", ex.Diagnostic);
    }

    [Fact]
    public async Task RegisterAsync_NonceSignatureInvalid_ThrowsNonceVerification()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        _enclaveKeys.Setup(k => k.VerifyEnclaveSignature(It.IsAny<string>(), It.IsAny<string>()))
            .Returns(false);

        var request = BuildRequest(
            nonce: "test-nonce",
            timestamp: now,
            nonceSignature: "bad-sig");

        var ex = await Assert.ThrowsAsync<RegistrationException>(() =>
            _service.RegisterAsync(request, new DiagLog()));

        Assert.Equal(RegistrationStep.NonceVerification, ex.Step);
        // İmza geçersizliği gerçek anomalidir — süre aşımıyla aynı kodu PAYLAŞMAZ, uyarı üretmeye
        // devam etmesi gerekir.
        Assert.Equal("ERR_NONCE_VERIFICATION", ex.ErrorCode);
    }

    // ── LoginAsync — error paths ──────────────────────────────────────────────

    [Fact]
    public async Task LoginAsync_InvalidEncrSignedTicketJson_Throws()
    {
        var request = new LoginRequest
        {
            EncrSignedTicket = "not-valid-json",
            Nonce = Guid.NewGuid().ToString()
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _service.LoginAsync(request, new DiagLog()));

        Assert.NotNull(ex);
    }

    [Fact]
    public async Task LoginAsync_DecryptFails_ThrowsGirisHatasi()
    {
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>()))
            .Throws(new Exception("decrypt error"));

        // Valid JSON structure but DecryptWithEnclaveKey will throw
        var encPayload = System.Text.Json.JsonSerializer.Serialize(new { enc_key = "ek", blob = "bb" });
        var request = new LoginRequest
        {
            EncrSignedTicket = encPayload,
            Nonce = Guid.NewGuid().ToString()
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _service.LoginAsync(request, new DiagLog()));

        Assert.Contains("şifre çözme", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LoginAsync_MissingQrPayload_Throws()
    {
        // Create a valid hybrid encrypted ticket that decrypts to a valid SignedTicket
        // Use real crypto so DecryptWithEnclaveKey returns a usable key
        var (privateKey, publicKey) = VerifyBlind.Core.Crypto.CryptoUtils.GenerateRsaKeyPair();
        var (aesCipher, aesKey, _) = VerifyBlind.Core.Crypto.CryptoUtils.AesEncrypt(
            System.Text.Json.JsonSerializer.Serialize(new
            {
                signed_ticket = new { payload = new { }, signature = "" },
                nonce = "test-nonce",
                pk_hash = "hash"
            }));

        var encKey = VerifyBlind.Core.Crypto.CryptoUtils.RsaEncrypt(aesKey, publicKey);
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>()))
            .Returns(aesKey);

        var encPayload = System.Text.Json.JsonSerializer.Serialize(new { enc_key = encKey, blob = aesCipher });
        var request = new LoginRequest
        {
            EncrSignedTicket = encPayload,
            Nonce = "test-nonce",
            QrPayloadJson = null // missing QR payload
        };

        var ex = await Assert.ThrowsAsync<Exception>(() =>
            _service.LoginAsync(request, new DiagLog()));

        Assert.NotNull(ex);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// <summary>
    /// Builds a BER-TLV DG1 byte array (Tag 0x61 wrapping Tag 0x5F1F wrapping MRZ ASCII bytes)
    /// and returns it Base64-encoded.
    /// </summary>
    private static string BuildDG1Base64(string mrzString)
    {
        byte[] mrzBytes = Encoding.ASCII.GetBytes(mrzString);
        // Inner: 5F 1F [len] [mrzBytes]
        var inner = new List<byte> { 0x5F, 0x1F, (byte)mrzBytes.Length };
        inner.AddRange(mrzBytes);
        // Outer: 61 [len] [inner]
        var outer = new List<byte> { 0x61, (byte)inner.Count };
        outer.AddRange(inner);
        return Convert.ToBase64String(outer.ToArray());
    }

    /// <summary>
    /// Fictional Turkish ID card MRZ (TD1, 3×30 chars).
    /// Person: AHMET YILMAZ — DOB 1990-01-01, TCKN 12345678901 (fictional).
    /// Line 1: DocType=I<, Country=TUR, DocNo=123456789, OptData=12345678901+pad
    /// Line 2: DOB=900101, Gender=M, Expiry=301231, Nationality=TUR
    /// Line 3: YILMAZ<<AHMET
    /// </summary>
    private static readonly string FakeTurkishTD1Mrz = ChipTestFixtures.FixCheckDigits(
        "I<TUR123456789012345678901<<<<" +  // 30 chars — TCKN at pos 15-25
        "9001011M3012311TUR00000000<<<0" +  // 30 chars
        "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<");  // 30 chars

    // ── ParseMrzDate ──────────────────────────────────────────────────────────

    [Fact]
    public void ParseMrzDate_DobOlderThan30_Returns19xxDate()
    {
        // 2085 gelecekte → 1985
        var result = MrzParser.ParseMrzDate("850615");
        Assert.Equal(new DateTime(1985, 6, 15), result);
    }

    [Fact]
    public void ParseMrzDate_DobYoungerThan30_Returns20xxDate()
    {
        // 2005 geçmişte → 2005
        var result = MrzParser.ParseMrzDate("050322");
        Assert.Equal(new DateTime(2005, 3, 22), result);
    }

    [Fact]
    public void ParseMrzDate_ExpiryDate_Always20xx()
    {
        // isExpiry=true, yy=30 → always 2030
        var result = MrzParser.ParseMrzDate("301231", isExpiry: true);
        Assert.Equal(new DateTime(2030, 12, 31), result);
    }

    [Fact]
    public void ParseMrzDate_WrongLength_ReturnsMinValue()
    {
        var result = MrzParser.ParseMrzDate("9001");
        Assert.Equal(DateTime.MinValue, result);
    }

    [Fact]
    public void ParseMrzDate_InvalidMonth_ClampsTo1()
    {
        // mm=99 → clamped to 1
        var result = MrzParser.ParseMrzDate("859901");
        Assert.Equal(new DateTime(1985, 1, 1), result);
    }

    // ── CheckAgeConstraint ────────────────────────────────────────────────────

    [Fact] public void CheckAgeConstraint_PlusFormat_AgeAboveMin_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(18, "18+"));

    [Fact] public void CheckAgeConstraint_PlusFormat_AgeBelowMin_ReturnsFalse()
        => Assert.False(_service.CheckAgeConstraint(17, "18+"));

    [Fact] public void CheckAgeConstraint_MinusFormat_AgeBelowMax_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(15, "16-"));

    [Fact] public void CheckAgeConstraint_MinusFormat_AgeAtMax_ReturnsFalse()
        => Assert.False(_service.CheckAgeConstraint(16, "16-"));

    [Fact] public void CheckAgeConstraint_RangeFormat_AgeInRange_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(25, "18-65"));

    [Fact] public void CheckAgeConstraint_RangeFormat_AgeBelowRange_ReturnsFalse()
        => Assert.False(_service.CheckAgeConstraint(17, "18-65"));

    [Fact] public void CheckAgeConstraint_ExactFormat_ExactMatch_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(24, "24"));

    [Fact] public void CheckAgeConstraint_ExactFormat_NoMatch_ReturnsFalse()
        => Assert.False(_service.CheckAgeConstraint(25, "24"));

    [Fact] public void CheckAgeConstraint_EmptyConstraint_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(99, ""));

    [Fact]
    public void CheckAgeConstraint_InvalidFormat_Throws()
    {
        var ex = Assert.Throws<Exception>(() => _service.CheckAgeConstraint(25, "invalid!!"));
        Assert.Contains("Invalid Age Constraint", ex.Message);
    }

    // ── SearchHashInSOD ───────────────────────────────────────────────────────

    [Fact]
    public void SearchHashInSOD_HashPresent_ReturnsTrue()
    {
        var hash = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF };
        // SOD content contains this hash somewhere
        var sodContent = new byte[] { 0x01, 0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x03, 0x04 };
        Assert.True(PassiveAuth.SearchHashInSOD(sodContent, 1, hash));
    }

    [Fact]
    public void SearchHashInSOD_HashAbsent_ReturnsFalse()
    {
        // Use SHA256-length hash (32 bytes = 64 hex chars) to avoid Substring(0,16) bug in log line
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("not-in-content"));
        var sodContent = new byte[64]; // all zeros — hash won't match
        Assert.False(PassiveAuth.SearchHashInSOD(sodContent, 1, hash));
    }

    // ── ExtractMrzFromDG1 ─────────────────────────────────────────────────────

    [Fact]
    public void ExtractMrzFromDG1_ValidTlvStructure_ReturnsMrz()
    {
        var dg1Bytes = Convert.FromBase64String(BuildDG1Base64(FakeTurkishTD1Mrz));
        var mrz = MrzParser.ExtractMrzFromDG1(dg1Bytes);
        Assert.Equal(FakeTurkishTD1Mrz, mrz);
    }

    // ── GetIssuingCountryFromDG1 ──────────────────────────────────────────────

    [Fact]
    public void GetIssuingCountryFromDG1_ValidTurkishDG1_ReturnsTUR()
    {
        var dg1Base64 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var country = MrzParser.GetIssuingCountryFromDG1(dg1Base64);
        Assert.Equal("TUR", country);
    }

    [Fact]
    public void GetIssuingCountryFromDG1_InvalidBase64_ReturnsUnknown()
    {
        var country = MrzParser.GetIssuingCountryFromDG1("not-valid-base64!!!");
        Assert.Equal("UNKNOWN", country);
    }

    // ── ParseDG1ToTicket ──────────────────────────────────────────────────────

    [Fact]
    public void ParseDG1ToTicket_TD1_TurkishCard_ExtractsAllFields()
    {
        var dg1Base64 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var ticket = MrzParser.ParseDG1ToTicket(dg1Base64, "pubkey", "TUR");

        Assert.Equal("12345678901", ticket.TCKN);
        Assert.Equal("AHMET", ticket.Ad);
        Assert.Equal("YILMAZ", ticket.Soyad);
        Assert.Equal(new DateTime(1990, 1, 1), ticket.DogumTarihi);
        Assert.Equal("M", ticket.Cinsiyet);
        Assert.Equal("TUR", ticket.Uyruk);
        Assert.Equal("pubkey", ticket.UserPubKey);
        Assert.Equal("TUR", ticket.CountryIsoCode);
        Assert.Equal("I", ticket.DocumentType); // "I<" → filler '<' temizlenir
    }

    [Fact]
    public void ParseDG1ToTicket_DoesNotWriteIdentityValuesToConsole()
    {
        // Kimlik değerleri konsola maskeli hâlde bile yazılmaz (aydınlatma metni: relay ile
        // paylaşılmaz). Eski çıktı "12*******01" gibi ilk ve son iki haneyi açık bırakıyordu.
        var original = Console.Out;
        using var captured = new StringWriter();
        Console.SetOut(captured);
        try
        {
            MrzParser.ParseDG1ToTicket(BuildDG1Base64(FakeTurkishTD1Mrz), "pubkey", "TUR");
        }
        finally
        {
            Console.SetOut(original);
        }

        var output = captured.ToString();
        Assert.DoesNotContain("123456789", output);   // belge no ve TCKN'nin ortak öneki
        Assert.DoesNotContain("AHMET", output);
        Assert.DoesNotContain("YILMAZ", output);
        Assert.DoesNotMatch(@"\d{2}\*+\d{2}", output); // maskeli hane kalıbı
    }

    [Fact]
    public void ParseDG1ToTicket_TwoLetterDocCode_PreservesBothChars()
    {
        // Belge kodu "ID" (filler '<' yok) → DocumentType iki harfi de korumalı, sadece "I" değil.
        const string idMrz =
            "IDTUR123456789012345678901<<<<" +
            "9001011M3012311TUR00000000<<<0" +
            "YILMAZ<<AHMET<<<<<<<<<<<<<<<<<";

        var ticket = MrzParser.ParseDG1ToTicket(BuildDG1Base64(ChipTestFixtures.FixCheckDigits(idMrz)), "pk", "TUR");

        Assert.Equal("ID", ticket.DocumentType);
        Assert.Equal("12345678901", ticket.TCKN); // 2. karakter değişimi TCKN çıkarımını bozmamalı
    }

    [Fact]
    public void ParseDG1ToTicket_TD3_Passport_RejectedByPolicy()
    {
        // Eskiden TD3 ayrıştırılır ve Kişisel Numara alanından TCKN çıkarılırdı. Pasaport desteği
        // artık KAPALI (JP2 DG2 + AA politikası gerçek bir pasaportla test edilmedi) → Türk
        // pasaportu bile reddedilir. Açılırken bu test "kabul" yönünde güncellenmeli.
        const string td3Line1 = "P<TURYILMAZ<<AHMET<<<<<<<<<<<<<<<<<<<<<<<<<<"; // 44
        const string td3Line2 = "1234567890TUR9001011M3012316123456789017<<00"; // 44

        var mrzString = td3Line1 + td3Line2;
        Assert.Equal(88, mrzString.Length);

        Assert.Throws<Dg1ParseException>(() => MrzParser.ParseDG1ToTicket(BuildDG1Base64(mrzString), "pk", "TUR"));
    }

    [Fact]
    public void ParseDG1ToTicket_TD1_NonTurkish_RejectedByPolicy()
    {
        // German TD1 — country DEU, nationality DEU. Eskiden ayrıştırılıp TCKN'siz (boş user_id
        // üreten) bir ticket'a dönüşürdü; artık politika kapısında reddedilir.
        const string germanMrz =
            "I<DEU123456789012345678901<<<<" +
            "9001011M3012311DEU00000000<<<0" +
            "MUSTERMANN<<ERIKA<<<<<<<<<<<<<";

        Assert.Throws<Exception>(() => MrzParser.ParseDG1ToTicket(BuildDG1Base64(germanMrz), "pk", "DEU"));
    }

    [Fact]
    public void ParseDG1ToTicket_InvalidMrzLength_Throws()
    {
        // MRZ of 50 chars → neither TD1 nor TD3
        var shortMrz = new string('A', 50);
        var dg1Base64 = BuildDG1Base64(shortMrz);

        Assert.Throws<Dg1ParseException>(() => MrzParser.ParseDG1ToTicket(dg1Base64, "pk", "TUR"));
    }

    // ── VerifyNonce ───────────────────────────────────────────────────────────

    [Fact]
    public void VerifyNonce_ValidFreshNonce_DoesNotThrow()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        _enclaveKeys.Setup(k => k.VerifyEnclaveSignature(It.IsAny<string>(), It.IsAny<string>()))
            .Returns(true);

        var payload = new SecurePayload { Nonce = "test", Timestamp = now - 10, NonceSignature = "sig" };
        _service.VerifyNonce(payload); // must not throw
    }

    [Fact]
    public void VerifyNonce_ExpiredTimestamp_ThrowsNonceExpired()
    {
        var old = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1000; // 1000s > 900s limiti
        var payload = new SecurePayload { Nonce = "n", Timestamp = old, NonceSignature = "sig" };

        var ex = Assert.Throws<NonceExpiredException>(() => _service.VerifyNonce(payload));

        Assert.Equal(900, ex.MaxAgeSeconds);
        Assert.InRange(ex.AgeSeconds, 1000, 1010);
    }

    /// <summary>
    /// İleri cihaz saati süre aşımı DEĞİLDİR: gerçek anomalidir (saat kayması) ve süre aşımı gibi
    /// sessizleştirilmemelidir. Assert.Throws tip-kesin olduğu için bu test aynı zamanda
    /// NonceExpiredException'a düşmediğini de garanti eder.
    /// </summary>
    [Fact]
    public void VerifyNonce_FutureTimestamp_ThrowsPlainInvalidOperation()
    {
        var future = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 60; // 60s in future
        var payload = new SecurePayload { Nonce = "n", Timestamp = future, NonceSignature = "sig" };

        Assert.Throws<InvalidOperationException>(() => _service.VerifyNonce(payload));
    }

    [Fact]
    public void VerifyNonce_InvalidSignature_Throws()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        _enclaveKeys.Setup(k => k.VerifyEnclaveSignature(It.IsAny<string>(), It.IsAny<string>()))
            .Returns(false);

        var payload = new SecurePayload { Nonce = "n", Timestamp = now, NonceSignature = "bad" };
        Assert.Throws<InvalidOperationException>(() => _service.VerifyNonce(payload));
    }

    // ── VerifyActiveAuth ──────────────────────────────────────────────────────

    [Fact]
    public void VerifyActiveAuth_BothDg15AndActiveSigMissing_Throws()
    {
        // AA artık ZORUNLU (2026-06-09): çip doğrulaması desteklemeyen/eksik kart REDDEDİLİR.
        // Eski "desteklemiyorsa atla" davranışı bir downgrade açığıydı.
        var payload = new SecurePayload { DG15 = "", ActiveSig = "", Nonce = "n" };
        Assert.ThrowsAny<Exception>(() => _service.VerifyActiveAuth(payload));
    }

    [Fact]
    public void VerifyActiveAuth_Dg15PresentButActiveSigMissing_Throws()
    {
        var payload = new SecurePayload
        {
            DG15 = Convert.ToBase64String(new byte[] { 0x01, 0x02 }),
            ActiveSig = "",
            Nonce = "n"
        };
        Assert.ThrowsAny<Exception>(() => _service.VerifyActiveAuth(payload));
    }

    [Fact]
    public void VerifyActiveAuth_WrongChallenge_Throws()
    {
        // ActiveSig present, but AAChallenge doesn't match SHA256(Nonce)[0..7]
        using var rsa = RSA.Create(1024);
        var spkiBytes = rsa.ExportSubjectPublicKeyInfo();

        var payload = new SecurePayload
        {
            Nonce = "test-nonce-12345",
            DG15 = Convert.ToBase64String(ChipTestFixtures.Dg15(spkiBytes)),
            ActiveSig = Convert.ToBase64String(new byte[128]),
            AAChallenge = Convert.ToBase64String(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 })
            // wrong challenge — doesn't match SHA256("test-nonce-12345")[0..7]
        };

        Assert.ThrowsAny<Exception>(() => _service.VerifyActiveAuth(payload));
    }

    [Fact]
    public void VerifyActiveAuth_ValidPkcs1Signature_DoesNotThrow()
    {
        // Generate an RSA key pair, sign the challenge, and verify
        using var rsa = RSA.Create(1024);
        var spkiBytes = rsa.ExportSubjectPublicKeyInfo();

        var nonce = "test-nonce-for-aa";
        var nonceHash = SHA256.HashData(Encoding.UTF8.GetBytes(nonce));
        var challenge = nonceHash.Take(8).ToArray();

        // Sign with PKCS#1 v1.5 SHA-256 — matches BouncyCastle RsaDigestSigner(Sha256Digest)
        var sig = rsa.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var payload = new SecurePayload
        {
            Nonce = nonce,
            DG15 = Convert.ToBase64String(ChipTestFixtures.Dg15(spkiBytes)),
            ActiveSig = Convert.ToBase64String(sig),
            AAChallenge = Convert.ToBase64String(challenge)
        };

        _service.VerifyActiveAuth(payload); // must not throw
    }

    // ── VerifyActiveAuth — GERÇEK ICAO AA imzası (ISO 9796-2 Şema 1) ──────────────
    // Gerçek çipler PKCS#1 KULLANMAZ. INTERNAL AUTHENTICATE çıktısı:
    //     F = 0x6A || M1 || Hash(M1 ‖ challenge) || Trailer
    // M1 çipin rastgelesidir (RND.ICC) ve challenge M1 İÇİNDE YER ALMAZ — yalnız hash girdisidir.
    // Sentry VERIFYBLIND-API-E (2026-08-21): iOS istemcisi imzayı DG15 ile YEREL doğrularken
    // (AApassed=true) enclave aynı imzayı "İmza formatı tanınmıyor" diye reddetti.

    private const int AaKeyBits = 1536; // TC kimlik kartında gözlenen boyut (DG15=227B, imza=192B)

    /// Bir çipin ürettiği ISO 9796-2 Şema 1 (kısmi kurtarma) AA imzasını birebir üretir.
    private static (string Dg15, string Sig, string Challenge) BuildIcaoAaSignature(
        string nonce, string digestName, byte[] trailer)
    {
        var rnd = new Org.BouncyCastle.Security.SecureRandom();
        var gen = new Org.BouncyCastle.Crypto.Generators.RsaKeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters(
            Org.BouncyCastle.Math.BigInteger.ValueOf(65537), rnd, AaKeyBits, 100));
        var pair = gen.GenerateKeyPair();
        var pub = (Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters)pair.Public;
        var priv = (Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters)pair.Private;

        // DG15 = 0x6F | uzunluk | SubjectPublicKeyInfo
        var spki = Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory
            .CreateSubjectPublicKeyInfo(pub).GetDerEncoded();
        var dg15 = new byte[] { 0x6F, 0x81, (byte)spki.Length }.Concat(spki).ToArray();

        var challenge = SHA256.HashData(Encoding.UTF8.GetBytes(nonce)).Take(8).ToArray();

        var digest = Org.BouncyCastle.Security.DigestUtilities.GetDigest(digestName);
        int blockLen = (AaKeyBits - 1 + 7) / 8;
        int hashLen = digest.GetDigestSize();
        int m1Len = blockLen - 1 - hashLen - trailer.Length;

        var m1 = new byte[m1Len];
        rnd.NextBytes(m1); // çipin RND.ICC'si

        var hash = new byte[hashLen];
        digest.BlockUpdate(m1, 0, m1.Length);
        digest.BlockUpdate(challenge, 0, challenge.Length);
        digest.DoFinal(hash, 0);

        var block = new byte[blockLen];
        block[0] = 0x6A;
        Buffer.BlockCopy(m1, 0, block, 1, m1Len);
        Buffer.BlockCopy(hash, 0, block, 1 + m1Len, hashLen);
        Buffer.BlockCopy(trailer, 0, block, 1 + m1Len + hashLen, trailer.Length);

        // Ham RSA: s = block^d mod n  (çipin döndürdüğü imza)
        var s = new Org.BouncyCastle.Math.BigInteger(1, block).ModPow(priv.Exponent, priv.Modulus);
        var sig = Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(AaKeyBits / 8, s);

        return (Convert.ToBase64String(dg15), Convert.ToBase64String(sig), Convert.ToBase64String(challenge));
    }

    [Theory]
    // Trailer 0x34CC = SHA-256, 0x33CC = SHA-1 (açık); 0xBC = örtük (hash bağlamdan bilinir).
    [InlineData("SHA-256", new byte[] { 0x34, 0xCC })]
    [InlineData("SHA-1", new byte[] { 0x33, 0xCC })]
    [InlineData("SHA-1", new byte[] { 0xBC })]
    [InlineData("SHA-256", new byte[] { 0xBC })]
    public void VerifyActiveAuth_GenuineIcaoChipSignature_DoesNotThrow(string digestName, byte[] trailer)
    {
        const string nonce = "icao-aa-nonce-42";
        var (dg15, sig, challenge) = BuildIcaoAaSignature(nonce, digestName, trailer);

        var payload = new SecurePayload
        {
            Nonce = nonce,
            DG15 = dg15,
            ActiveSig = sig,
            AAChallenge = challenge
        };

        _service.VerifyActiveAuth(payload); // gerçek çip imzası — reddedilmemeli
    }

    [Fact]
    public void VerifyActiveAuth_GenuineSignatureWithWrongChallenge_Throws()
    {
        // Aynı yapı, ama imza BAŞKA bir challenge üzerinde üretildi → reddedilmeli
        // (doğrulamanın gevşetilmesi bu güvenlik özelliğini bozmamalı).
        const string nonce = "icao-aa-nonce-42";
        var (dg15, sig, _) = BuildIcaoAaSignature("baska-bir-nonce", "SHA-256", new byte[] { 0x34, 0xCC });
        var challenge = SHA256.HashData(Encoding.UTF8.GetBytes(nonce)).Take(8).ToArray();

        var payload = new SecurePayload
        {
            Nonce = nonce,
            DG15 = dg15,
            ActiveSig = sig,
            AAChallenge = Convert.ToBase64String(challenge)
        };

        Assert.ThrowsAny<Exception>(() => _service.VerifyActiveAuth(payload));
    }

    // ── AA teşhis profili — kart elimizde OLMADAN hata ayıklayabilmenin tek yolu ──────────
    // Üretim enclave'i debug modda değil; Console çıktısı görünmez ve kullanıcıdan kartını tekrar
    // denemesini isteyemeyiz. Bu yüzden her AA sonucu YAPISAL bir profil taşımak zorunda.

    [Fact]
    public void VerifyActiveAuth_Success_ReturnsProfileNamingTheVariant()
    {
        const string nonce = "aa-profile-ok";
        var (dg15, sig, challenge) = BuildIcaoAaSignature(nonce, "SHA-256", new byte[] { 0x34, 0xCC });

        var profile = _service.VerifyActiveAuth(new SecurePayload
        {
            Nonce = nonce, DG15 = dg15, ActiveSig = sig, AAChallenge = challenge
        });

        Assert.Contains("alg:RSA", profile);
        Assert.Contains($"bits:{AaKeyBits}", profile);
        Assert.Contains("match:iso9796-2/SHA-256/explicit", profile);
    }

    [Fact]
    public void VerifyActiveAuth_UnrecognizedSignature_ProfileNamesSchemeBytes()
    {
        // Geçerli DG15, ama hiçbir varyantın tutmadığı bir imza → profil, hangi şemanın
        // kullanıldığını söyleyecek blok başlığı/trailer'ını taşımalı.
        const string nonce = "aa-profile-fail";
        var (dg15, _, challenge) = BuildIcaoAaSignature(nonce, "SHA-256", new byte[] { 0x34, 0xCC });

        var bogus = new byte[AaKeyBits / 8];
        new Random(42).NextBytes(bogus);
        bogus[0] = 0x01; // modülüsün altında kalsın ki RSA çözümü çalışsın

        var ex = Assert.Throws<ActiveAuthException>(() => _service.VerifyActiveAuth(new SecurePayload
        {
            Nonce = nonce, DG15 = dg15, ActiveSig = Convert.ToBase64String(bogus), AAChallenge = challenge
        }));

        Assert.NotNull(ex.Profile);
        Assert.Contains("alg:RSA", ex.Profile);
        Assert.Contains($"bits:{AaKeyBits}", ex.Profile);
        Assert.Contains("hdr:", ex.Profile);   // ISO 9796-2 başlık baytı
        Assert.Contains("tr:", ex.Profile);    // trailer baytları → hash kimliği
        Assert.Contains("match:none", ex.Profile);
    }

    [Fact]
    public void VerifyActiveAuth_Profile_NeverCarriesCardIdentifyingData()
    {
        // Açık anahtar ve imza karta ÖZGÜDÜR; profile girerlerse loglar üzerinden kart-kayıt
        // ilişkilendirmesi mümkün olur. Profil yalnız yapısal alan taşımalı.
        const string nonce = "aa-profile-pii";
        var (dg15, sig, challenge) = BuildIcaoAaSignature(nonce, "SHA-1", new byte[] { 0xBC });

        var okProfile = _service.VerifyActiveAuth(new SecurePayload
        {
            Nonce = nonce, DG15 = dg15, ActiveSig = sig, AAChallenge = challenge
        });

        foreach (var secret in new[] { dg15, sig, challenge })
        {
            Assert.DoesNotContain(secret, okProfile);
            Assert.DoesNotContain(secret[..Math.Min(16, secret.Length)], okProfile);
        }
        // Profil kısa ve sabit formatlı kalmalı — serbest metin sızıntısı olmasın.
        Assert.True(okProfile.Length < 120, $"profil beklenenden uzun: {okProfile}");
    }

    // ── EnforceAntiSpoof — pasif canlılık FAIL-CLOSED (güvenlik denetimi #1) ──────

    [Fact]
    public void EnforceAntiSpoof_CorruptBase64Crop_ThrowsAntiSpoofing()
    {
        // Model yüklü ama crop geçersiz base64 → decode istisnası ARTIK yutulmuyor, REDDET.
        var payload = new SecurePayload { AntiSpoofCrop = "!!!not-valid-base64!!!" };
        var ex = Assert.Throws<RegistrationException>(() => _service.EnforceAntiSpoof(payload, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public void EnforceAntiSpoof_PredictThrows_ThrowsAntiSpoofing()
    {
        // Geçerli base64 ama çıkarım (bozuk JPEG / ONNX) patlıyor → REDDET (eskiden yutuluyordu).
        _antiSpoof.Setup(a => a.Predict(It.IsAny<byte[]>())).Throws(new InvalidOperationException("bad jpeg"));
        var payload = new SecurePayload { AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }) };
        var ex = Assert.Throws<RegistrationException>(() => _service.EnforceAntiSpoof(payload, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public void EnforceAntiSpoof_ModelNotLoaded_ThrowsModelMissing()
    {
        _antiSpoof.Setup(a => a.IsModelLoaded).Returns(false);
        var payload = new SecurePayload { AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }) };
        var ex = Assert.Throws<RegistrationException>(() => _service.EnforceAntiSpoof(payload, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING_MODEL_MISSING", ex.ErrorCode);
    }

    [Fact]
    public void EnforceAntiSpoof_EmptyCrop_ThrowsAntiSpoofing()
    {
        var payload = new SecurePayload { AntiSpoofCrop = "" };
        var ex = Assert.Throws<RegistrationException>(() => _service.EnforceAntiSpoof(payload, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public void EnforceAntiSpoof_LowLiveScore_ThrowsAntiSpoofing()
    {
        _antiSpoof.Setup(a => a.Predict(It.IsAny<byte[]>())).Returns(new[] { 0.9f, 0.1f, 0f }); // pLive=0.1 < 0.55
        var payload = new SecurePayload { AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }) };
        var ex = Assert.Throws<RegistrationException>(() => _service.EnforceAntiSpoof(payload, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public void EnforceAntiSpoof_ValidLiveCrop_DoesNotThrow()
    {
        // Default mock: IsModelLoaded=true, Predict→[0,1,0] (pLive=1.0)
        var payload = new SecurePayload { AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }) };
        _service.EnforceAntiSpoof(payload, new DiagLog()); // must not throw
    }

    // ── VerifyBiometricMatchParallel ──────────────────────────────────────────

    [Fact]
    public void VerifyBiometricMatchParallel_MissingDg2_Throws()
    {
        // Biyometri yüzü ham DG2'den çıkarılır; DG2 yoksa eşleştirme yapılamaz.
        var payload = new SecurePayload { DG2 = "", UserSelfie = "abc" };
        Assert.Throws<Exception>(() => _service.VerifyBiometricMatchParallel(payload));
    }

    [Fact]
    public void VerifyBiometricMatchParallel_MissingSelfie_Throws()
    {
        var payload = new SecurePayload
        {
            DG2 = Convert.ToBase64String(Dg2TestFixtures.ValidDg2),
            UserSelfie = ""
        };
        Assert.Throws<Exception>(() => _service.VerifyBiometricMatchParallel(payload));
    }

    [Fact]
    public void VerifyBiometricMatchParallel_ScoreAboveThreshold_ReturnsScore()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
            .Returns(0.85f);

        var payload = new SecurePayload
        {
            DG2 = Convert.ToBase64String(Dg2TestFixtures.ValidDg2),
            UserSelfie = Convert.ToBase64String(new byte[100])
        };

        var score = _service.VerifyBiometricMatchParallel(payload);
        Assert.Equal(0.85f, score);
    }

    [Fact]
    public void VerifyBiometricMatchParallel_ScoreBelowThreshold_Throws()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
            .Returns(0.10f); // below 0.20 hizalı eşik (FaceAligner pipeline)

        var payload = new SecurePayload
        {
            DG2 = Convert.ToBase64String(Dg2TestFixtures.ValidDg2),
            UserSelfie = Convert.ToBase64String(new byte[100])
        };

        // Red, skoru taşıyan typed exception fırlatır (relay metriği bu skoru observe eder).
        var ex = Assert.Throws<BiometricMismatchException>(() => _service.VerifyBiometricMatchParallel(payload));
        Assert.Equal(0.10f, ex.Score);
    }

    [Fact]
    public void VerifyBiometricMatchParallel_UsesFaceExtractedFromRawDg2_NotClientField()
    {
        // GÜVENLİK ÇEKİRDEĞİ: enclave, biyometriye giden kimlik fotoğrafını telefonun ayrı gönderdiği
        // (hiçbir şeye bağlı olmayan) bir alandan DEĞİL, SOD-doğrulanmış HAM DG2'den çıkarmalı. Mock'a
        // geçen idPhoto baytları, ham DG2'ye gömülü JPEG ile birebir eşleşmeli.
        byte[]? idPhotoPassed = null;
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
            .Callback<byte[], byte[]>((id, _) => idPhotoPassed = id)
            .Returns(0.85f);

        var payload = new SecurePayload
        {
            DG2 = Convert.ToBase64String(Dg2TestFixtures.ValidDg2),
            UserSelfie = Convert.ToBase64String(new byte[100])
        };

        _service.VerifyBiometricMatchParallel(payload);

        Assert.Equal(Dg2TestFixtures.ValidJpeg, idPhotoPassed);
    }

    // ── VerifyDGHashes (fallback scan path — non-LDS SOD content) ─────────────

    // A non-LDS byte blob with the given hashes embedded. TryParseLdsSecurityObject fails on this,
    // so VerifyDGHashes falls back to the legacy multi-algorithm scan (each hash present → OK).
    private static byte[] ScanSod(params byte[][] hashes)
    {
        var acc = new List<byte> { 0x00, 0x01, 0x02 };
        foreach (var h in hashes) { acc.AddRange(h); acc.Add(0xFF); }
        return acc.ToArray();
    }

    [Fact]
    public void VerifyDGHashes_FallbackScan_Dg1AndDg2Found_DoesNotThrow()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2, 0xD2, 0xD2, 0xD2 }));
        var sod = ScanSod(SHA256.HashData(Convert.FromBase64String(dg1)),
                          SHA256.HashData(Convert.FromBase64String(dg2)));

        PassiveAuth.VerifyDGHashes(sod, dg1, dg2, null!);
    }

    [Fact]
    public void VerifyDGHashes_Dg1HashNotInSod_Throws()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2 }));
        var sod = new byte[64]; // all zeros — no hash matches
        Assert.Throws<PassiveAuthException>(() => PassiveAuth.VerifyDGHashes(sod, dg1, dg2, null!));
    }

    [Fact]
    public void VerifyDGHashes_MissingRawDg2_Throws()
    {
        // DG2 is mandatory: the biometric must be cryptographically bound to the document. (Y-3.)
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var sod = ScanSod(SHA256.HashData(Convert.FromBase64String(dg1)));
        var ex = Assert.Throws<PassiveAuthException>(() => PassiveAuth.VerifyDGHashes(sod, dg1, "", null!));
        Assert.Contains("DG2", ex.Message);
    }

    [Fact]
    public void VerifyDGHashes_Dg2HashNotInSod_Throws()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2, 0xD2 }));
        // SOD carries DG1's hash but NOT DG2's → the DG2 binding must fail.
        var sod = ScanSod(SHA256.HashData(Convert.FromBase64String(dg1)));
        Assert.Throws<PassiveAuthException>(() => PassiveAuth.VerifyDGHashes(sod, dg1, dg2, null!));
    }

    // ── DiagLog ───────────────────────────────────────────────────────────────

    [Fact]
    public void DiagLog_OkAndFail_RecordEntries()
    {
        var diag = new DiagLog();
        diag.Ok("Step1");
        diag.Fail("Step2", "error message");
        diag.Info("Some info");

        Assert.Equal(3, diag.Entries.Count);
    }

    [Fact]
    public void DiagLog_TotalMs_IsNonNegative()
    {
        var diag = new DiagLog();
        diag.Begin("SomeStep");
        diag.Ok("SomeStep");

        Assert.True(diag.TotalMs >= 0);
    }

    // ── Handshake (additional) ────────────────────────────────────────────────

    [Fact]
    public void Handshake_AllChallengesAreValidLivenessActions()
    {
        var response = _service.Handshake(new DiagLog());
        var allowed = new[]
        {
            LivenessAction.FaceLeft, LivenessAction.FaceRight, LivenessAction.Blink, LivenessAction.Smile
        };

        Assert.All(response.Challenges, c => Assert.Contains(c, allowed));
        Assert.DoesNotContain(LivenessAction.None, response.Challenges);
    }

    [Fact]
    public void Handshake_TimestampIsCurrent()
    {
        var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var response = _service.Handshake(new DiagLog());
        var after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        Assert.InRange(response.Timestamp, before, after);
    }

    // ── ParseMrzDate (additional boundaries) ──────────────────────────────────

    private static readonly DateTime MrzToday = new(2026, 12, 23, 15, 30, 0, DateTimeKind.Utc);

    /// <summary>Doğum tarihi gelecekte olamaz: 2000'li okuma bugünden ilerideyse 1900'lü yüzyıl.</summary>
    [Theory]
    [InlineData("270101", 1927, 1, 1)]
    [InlineData("280229", 1928, 2, 29)]
    [InlineData("300501", 1930, 5, 1)]
    [InlineData("310501", 1931, 5, 1)]
    [InlineData("261222", 2026, 12, 22)]
    [InlineData("261223", 2026, 12, 23)]  // bugün → gelecek değil
    [InlineData("261224", 1926, 12, 24)]  // yarın → 1900'ler
    [InlineData("000229", 2000, 2, 29)]
    public void ParseMrzDate_Dob_NeverInFuture(string yymmdd, int year, int month, int day)
        => Assert.Equal(new DateTime(year, month, day), MrzParser.ParseMrzDate(yymmdd, today: MrzToday));

    /// <summary>Takvim ilerledikçe 31+ doğumlular da 2000'lere geçebilmeli (sabit 30 sınırı yok).</summary>
    [Fact]
    public void ParseMrzDate_Dob_CenturyFollowsCalendar()
        => Assert.Equal(new DateTime(2031, 5, 1),
            MrzParser.ParseMrzDate("310501", today: new DateTime(2045, 1, 1)));

    [Theory]
    [InlineData("270101", 2027)]
    [InlineData("350101", 2035)]
    [InlineData("200101", 2020)]
    public void ParseMrzDate_Expiry_IgnoresTodayAndStays20xx(string yymmdd, int year)
        => Assert.Equal(new DateTime(year, 1, 1), MrzParser.ParseMrzDate(yymmdd, isExpiry: true, today: MrzToday));

    /// <summary>Yaş kapısı (AgePolicy) ile karta yazılan doğum tarihi aynı yüzyılı seçmeli.</summary>
    [Fact]
    public void ParseMrzDate_Dob_AgreesWithAgePolicy()
    {
        for (var yy = 0; yy < 100; yy++)
        {
            var mrz = $"{yy:D2}0615";
            var dob = MrzParser.ParseMrzDate(mrz, today: MrzToday);
            var expected = dob.AddYears(AgePolicy.MinimumAge) <= MrzToday.Date
                ? AgePolicy.Verdict.Accepted
                : AgePolicy.Verdict.BelowMinimumAge;
            Assert.True(dob <= MrzToday, mrz);
            Assert.Equal(expected, AgePolicy.Evaluate(mrz, MrzToday));
        }
    }

    [Fact]
    public void ParseMrzDate_InvalidDay_ClampsTo1()
        => Assert.Equal(new DateTime(1985, 6, 1), MrzParser.ParseMrzDate("850632"));

    [Fact]
    public void ParseMrzDate_NonNumericInput_ThrowsFormatException()
    {
        // HARDENING NOTE: ParseMrzDate guards length and clamps month/day, but a non-numeric
        // field still throws FormatException from int.Parse rather than returning MinValue.
        // This test pins current behaviour — making it resilient would be a deliberate change.
        Assert.Throws<FormatException>(() => MrzParser.ParseMrzDate("ABCDEF"));
    }

    // ── CheckAgeConstraint (additional boundaries) ────────────────────────────

    [Fact] public void CheckAgeConstraint_RangeFormat_AgeAtLowerBound_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(18, "18-65"));

    [Fact] public void CheckAgeConstraint_RangeFormat_AgeAtUpperBound_ReturnsFalse()  // upper bound exclusive
        => Assert.False(_service.CheckAgeConstraint(65, "18-65"));

    [Fact] public void CheckAgeConstraint_RangeFormat_AgeJustUnderUpperBound_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(64, "18-65"));

    [Fact] public void CheckAgeConstraint_PlusFormat_AgeExactlyAtMin_ReturnsTrue()
        => Assert.True(_service.CheckAgeConstraint(18, "18+"));

    [Fact] public void CheckAgeConstraint_LeadingTrailingWhitespace_IsTrimmed()
        => Assert.True(_service.CheckAgeConstraint(20, "  18+  "));

    [Fact] public void CheckAgeConstraint_MalformedRange_Throws()
        => Assert.Throws<Exception>(() => _service.CheckAgeConstraint(20, "18-25-30"));

    // ── ExtractMrzFromDG1 / GetIssuingCountryFromDG1 (additional) ──────────────

    [Fact]
    public void ExtractMrzFromDG1_EmptyBytes_Throws()
        => Assert.ThrowsAny<Exception>(() => MrzParser.ExtractMrzFromDG1(Array.Empty<byte>()));

    [Fact]
    public void ExtractMrzFromDG1_GarbageBytes_Throws()
        => Assert.ThrowsAny<Exception>(() => MrzParser.ExtractMrzFromDG1(new byte[] { 0x01, 0x02, 0x03 }));

    [Fact]
    public void GetIssuingCountryFromDG1_GermanCard_ReturnsDEU()
    {
        var germanMrz = FakeTurkishTD1Mrz.Replace("TUR", "DEU");
        Assert.Equal("DEU", MrzParser.GetIssuingCountryFromDG1(BuildDG1Base64(germanMrz)));
    }

    // ── ParseDG1ToTicket (additional) ─────────────────────────────────────────

    [Fact]
    public void ParseDG1ToTicket_UnsupportedDocType_Throws()
    {
        // 'V' = visa — only the Turkish ID card (I / ID) is accepted.
        var visaMrz = "V" + FakeTurkishTD1Mrz.Substring(1);
        Assert.Throws<Exception>(() => MrzParser.ParseDG1ToTicket(BuildDG1Base64(visaMrz), "pk", "TUR"));
    }

    [Fact]
    public void ParseDG1ToTicket_FemaleGender_MappedToF()
    {
        // Same card, line 2 gender byte M → F.
        var femaleMrz = FakeTurkishTD1Mrz.Substring(0, 30)
            + "9001011F3012311TUR00000000<<<0"
            + FakeTurkishTD1Mrz.Substring(60);
        var ticket = MrzParser.ParseDG1ToTicket(BuildDG1Base64(ChipTestFixtures.FixCheckDigits(femaleMrz)), "pk", "TUR");
        Assert.Equal("F", ticket.Cinsiyet);
    }

    [Fact]
    public void ParseDG1ToTicket_ExpiryDateParsedFromMrz()
    {
        var ticket = MrzParser.ParseDG1ToTicket(BuildDG1Base64(FakeTurkishTD1Mrz), "pk", "TUR");
        Assert.Equal(new DateTime(2030, 12, 31), ticket.GecerlilikTarihi);
    }

    [Fact]
    public void ParseDG1ToTicket_NonTurkishCard_Throws()
    {
        // Document policy is Turkish-ID-only: a foreign card is rejected outright rather than
        // parsed into a ticket with an empty TCKN (which used to collapse every TCKN-less user
        // onto the same empty user_id at the partner).
        var frenchMrz = FakeTurkishTD1Mrz.Replace("TUR", "FRA");
        Assert.Throws<Exception>(() => MrzParser.ParseDG1ToTicket(BuildDG1Base64(frenchMrz), "pk", "FRA"));
    }

    [Fact]
    public void ParseDG1ToTicket_TurkishPassport_Throws()
    {
        // TD3 passports are not supported yet (JP2 DG2 + AA policy untested) — including Turkish ones.
        var passportMrz = "P<TUR" + FakeTurkishTD1Mrz.Substring(5);
        Assert.Throws<Exception>(() => MrzParser.ParseDG1ToTicket(BuildDG1Base64(passportMrz), "pk", "TUR"));
    }

    [Fact]
    public void ParseDG1ToTicket_InvalidTcknInOptionalData_LeavesTcknEmpty()
    {
        // Optional-data field that is not a well-formed TCKN must yield an empty TCKN — downstream
        // this drops user_id from the partner response instead of emitting a shared empty value.
        var badTcknMrz = "I<TUR123456789012345AB8901<<<<" +
                         FakeTurkishTD1Mrz.Substring(30);
        var ticket = MrzParser.ParseDG1ToTicket(BuildDG1Base64(ChipTestFixtures.FixCheckDigits(badTcknMrz)), "pk", "TUR");
        Assert.Equal("", ticket.TCKN);
    }

    // ── DocumentPolicy ────────────────────────────────────────────────────────

    [Theory]
    [InlineData("TUR", "I")]
    [InlineData("TUR", "ID")]
    [InlineData("tur", "i<")]   // normalizasyon: küçük harf + MRZ dolgusu
    public void DocumentPolicy_TurkishIdCard_IsAccepted(string country, string docCode)
    {
        Assert.Equal(DocumentPolicy.Verdict.Accepted, DocumentPolicy.Evaluate(country, docCode));
    }

    [Theory]
    [InlineData("DEU", "I")]
    [InlineData("USA", "P")]
    [InlineData("", "I")]
    [InlineData(null, "I")]
    public void DocumentPolicy_NonTurkishDocument_IsUnsupportedCountry(string? country, string docCode)
    {
        Assert.Equal(DocumentPolicy.Verdict.UnsupportedCountry, DocumentPolicy.Evaluate(country, docCode));
    }

    [Theory]
    [InlineData("P")]    // pasaport
    [InlineData("V")]    // vize
    [InlineData("")]
    [InlineData(null)]
    public void DocumentPolicy_TurkishNonIdDocument_IsUnsupportedDocumentType(string? docCode)
    {
        Assert.Equal(DocumentPolicy.Verdict.UnsupportedDocumentType, DocumentPolicy.Evaluate("TUR", docCode));
    }

    [Fact]
    public void DocumentPolicy_CountryCheckPrecedesDocumentType()
    {
        // Yabancı pasaportta "pasaport desteklenmiyor" demek yanıltıcı olurdu.
        Assert.Equal(DocumentPolicy.Verdict.UnsupportedCountry, DocumentPolicy.Evaluate("DEU", "P"));
    }

    // ── DG1 okunamadı ≠ belge desteklenmiyor ──────────────────────────────────
    // Okunamayan DG1 fail-closed reddedilir AMA "belgeniz TC değil" diye raporlanamaz: geçerli bir
    // TC kimliğinde de NFC/aktarım arızasıyla oluşabilir. Ayrım null dönüşüyle taşınır; çağıran
    // (EnclaveService Step 5.5) bunu ERR_DG1_PARSE'a çevirir, ERR_UNSUPPORTED_COUNTRY'ye DEĞİL.

    [Theory]
    [InlineData("")]                    // boş DG1
    [InlineData("not-base64!!")]        // base64 değil
    [InlineData("AAECAwQ=")]            // geçerli base64 ama DG1/MRZ değil, çok kısa
    public void ExtractPolicyFieldsFromDG1_UnreadableDg1_ReturnsNull(string dg1Base64)
    {
        Assert.Null(MrzParser.ExtractPolicyFieldsFromDG1(dg1Base64));
    }

    [Fact]
    public void ExtractPolicyFieldsFromDG1_ReadableDg1_ReturnsCountryAndDocCode()
    {
        // TD1 MRZ satır 1: "I<TUR..." → belge kodu "I", ülke "TUR"
        var mrz = "I<TUR12345678901234567890<<<<" + new string('0', 61);
        var dg1Base64 = BuildDG1Base64(mrz);

        var fields = MrzParser.ExtractPolicyFieldsFromDG1(dg1Base64);

        Assert.NotNull(fields);
        Assert.Equal("TUR", fields!.Value.issuingCountry);
        Assert.Equal("I", fields.Value.documentCode);
    }

    [Fact]
    public void DocumentPolicy_ErrorCodeFor_MapsVerdicts()
    {
        Assert.Equal("ERR_UNSUPPORTED_COUNTRY", DocumentPolicy.ErrorCodeFor(DocumentPolicy.Verdict.UnsupportedCountry));
        Assert.Equal("ERR_UNSUPPORTED_DOC_TYPE", DocumentPolicy.ErrorCodeFor(DocumentPolicy.Verdict.UnsupportedDocumentType));
        Assert.Null(DocumentPolicy.ErrorCodeFor(DocumentPolicy.Verdict.Accepted));
    }

    // ── AgePolicy — asgari yaş kapısı (enclave OTORİTE) ───────────────────────
    //
    // Mobil taraftaki AgePolicy.kt / AgePolicy.swift ile aynı vakalar; sabit "bugün"
    // (2026-09-11) kullanılır ki takvim ilerledikçe testler kırılmasın.

    private static readonly DateTime AgeToday = new DateTime(2026, 9, 11);

    [Theory]
    [InlineData("160520")]  // 2016 → 10 yaşında
    [InlineData("120101")]  // 2012 → 14 yaşında
    [InlineData("110912")]  // doğum günü yarın → henüz 14
    [InlineData("260105")]  // bu yıl doğan
    [InlineData("120229")]  // 2012-02-29 artık yıl → 14
    [InlineData("120101<")] // MRZ dolgu karakteri temizlenir
    public void AgePolicy_UnderFifteen_IsRejected(string dob)
    {
        Assert.Equal(AgePolicy.Verdict.BelowMinimumAge, AgePolicy.Evaluate(dob, AgeToday));
    }

    [Theory]
    [InlineData("110911")]  // bugün tam 15 oldu
    [InlineData("100315")]  // 16 yaşında
    [InlineData("900101")]  // 1990 doğumlu
    [InlineData("270101")]  // yüzyıl kuralı: 2027 gelecekte → 1927
    public void AgePolicy_FifteenOrOlder_IsAccepted(string dob)
    {
        Assert.Equal(AgePolicy.Verdict.Accepted, AgePolicy.Evaluate(dob, AgeToday));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1105")]    // eksik hane
    [InlineData("11AB11")]  // rakam değil
    [InlineData("991332")]  // 13. ay / 32. gün yok — sessizce kaydırılmamalı
    public void AgePolicy_UnparseableDate_IsReportedSeparately(string? dob)
    {
        // Enclave'de fail-open YOK: çözülemeyen tarih ayrı verdict'tir ve çağıran bunu
        // ERR_DG1_PARSE'a eşler ("kart okunamadı"), "yaşınız küçük" DEMEZ.
        Assert.Equal(AgePolicy.Verdict.Unparseable, AgePolicy.Evaluate(dob, AgeToday));
    }

    [Fact]
    public void ExtractPolicyFieldsFromDG1_ReturnsDateOfBirth()
    {
        // TD1: satır 1 (30) + satır 2'nin ilk 6 hanesi doğum tarihidir → mutlak konum 30-35.
        var line1 = "I<TUR12345678901234567890<<<<";      // 29 karakter
        var mrz = line1 + "<" + "120101" + new string('0', 54);
        var dg1Base64 = BuildDG1Base64(mrz);

        var fields = MrzParser.ExtractPolicyFieldsFromDG1(dg1Base64);

        Assert.NotNull(fields);
        Assert.Equal("120101", fields!.Value.dateOfBirth);
    }

    // ── DerivesIdentityCodes — login user_id kapısı + demo muafiyeti ──────────
    // Gerçek kartlar TCKN format kapısından geçmeli; demo kart sentinel'i ("00000000000") bilinçli
    // muaftır. Sentinel tümü-sıfır olduğu için IsValidTckn onu (doğru biçimde) reddeder — bu kapı
    // olmadan demo login sessizce user_id ÜRETMEZ ve alan partner cevabından düşer (regresyon).

    [Theory]
    [InlineData("12345678901")]   // gerçek format
    [InlineData("98765432109")]   // gerçek format
    [InlineData(EnclaveService.DemoTckn)]  // demo sentinel — muaf
    public void DerivesIdentityCodes_ValidTcknOrDemo_IsTrue(string tckn)
        => Assert.True(EnclaveService.DerivesIdentityCodes(tckn));

    [Theory]
    [InlineData(null)]
    [InlineData("")]               // boş — TCKN yok
    [InlineData("01234567890")]    // 0-başlangıçlı: gerçek olamaz ve demo sentinel de değil
    [InlineData("0000000000")]     // 10 hane — demo sentinel'e benzer ama format tutmuyor
    [InlineData("1234567890")]     // 10 hane
    [InlineData("1234567890A")]    // harf içeriyor
    public void DerivesIdentityCodes_InvalidNonDemo_IsFalse(string? tckn)
        => Assert.False(EnclaveService.DerivesIdentityCodes(tckn));

    // ── VerifyDGHashes — DG15 path (fallback scan) ────────────────────────────

    [Fact]
    public void VerifyDGHashes_Dg15PresentAndHashFound_DoesNotThrow()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2, 0xD2 }));
        var dg15Bytes = ChipTestFixtures.Dg15(new byte[] { 0xAA, 0xBB });
        var dg15 = Convert.ToBase64String(dg15Bytes);

        var sod = ScanSod(
            SHA256.HashData(Convert.FromBase64String(dg1)),
            SHA256.HashData(Convert.FromBase64String(dg2)),
            SHA256.HashData(dg15Bytes));

        PassiveAuth.VerifyDGHashes(sod, dg1, dg2, dg15); // must not throw
    }

    [Fact]
    public void VerifyDGHashes_Dg15HashMissing_Throws()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2, 0xD2 }));

        // DG1 + DG2 hashes present, DG15 hash absent → DG15 tampering must be rejected.
        var sod = ScanSod(SHA256.HashData(Convert.FromBase64String(dg1)),
                          SHA256.HashData(Convert.FromBase64String(dg2)));

        Assert.Throws<PassiveAuthException>(() =>
            PassiveAuth.VerifyDGHashes(sod, dg1, dg2, Convert.ToBase64String(new byte[] { 0x11, 0x22 })));
    }

    /// Pasif doğrulama hataları AA ile aynı muameleyi görmeli: kart elimizde olmadan hangi kontrolün
    /// düştüğü tek satırdan anlaşılmalı. CSCA deposu eksikliği (kurulum hatamız), CRL bayatlığı,
    /// DG hash uyuşmazlığı (NFC bozulması) ve iptal (gerçek güvenlik olayı) çok farklı sonuçlar
    /// doğurur — ayırt edilemezlerse hiçbiri araştırılamaz.
    [Fact]
    public void VerifyDGHashes_Failure_CarriesStructuralProfile()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 0xD2, 0xD2 }));
        var sod = ScanSod(SHA256.HashData(Convert.FromBase64String(dg1)),
                          SHA256.HashData(Convert.FromBase64String(dg2)));

        var ex = Assert.Throws<PassiveAuthException>(() =>
            PassiveAuth.VerifyDGHashes(sod, dg1, dg2, Convert.ToBase64String(new byte[] { 0x11, 0x22 })));

        Assert.NotNull(ex.Profile);
        Assert.StartsWith("pa:", ex.Profile);       // hangi kontrol düştü
        Assert.Contains("dg:15", ex.Profile);       // hangi veri grubu
        Assert.True(ex.Profile!.Length < 120, $"profil beklenenden uzun: {ex.Profile}");
    }

    // ── VerifyDGHashes — LDSSecurityObject strict path (DG-number binding) ─────

    // Builds a real ICAO LDSSecurityObject (SHA-256) mapping data-group numbers to hashes.
    private static byte[] BuildLds(Dictionary<int, byte[]> hashes)
    {
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(0); // version
            using (w.PushSequence()) // hashAlgorithm = AlgorithmIdentifier
                w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); // SHA-256
            using (w.PushSequence()) // dataGroupHashValues
            {
                foreach (var kv in hashes)
                    using (w.PushSequence())
                    {
                        w.WriteInteger(kv.Key);
                        w.WriteOctetString(kv.Value);
                    }
            }
        }
        return w.Encode();
    }

    [Fact]
    public void VerifyDGHashes_LdsStrict_CorrectSlots_DoesNotThrow()
    {
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 1, 2, 3, 4, 5 }));
        var sod = BuildLds(new Dictionary<int, byte[]>
        {
            [1] = SHA256.HashData(Convert.FromBase64String(dg1)),
            [2] = SHA256.HashData(Convert.FromBase64String(dg2)),
        });
        PassiveAuth.VerifyDGHashes(sod, dg1, dg2, null!); // must not throw
    }

    [Fact]
    public void VerifyDGHashes_LdsStrict_Dg2InWrongSlot_Throws()
    {
        // The DG-number binding must reject a SOD where DG1's and DG2's hashes are swapped between
        // slots — the legacy "hash present anywhere" scan would have wrongly accepted this.
        var dg1 = BuildDG1Base64(FakeTurkishTD1Mrz);
        var dg2 = Convert.ToBase64String(ChipTestFixtures.Tlv(new byte[] { 0x75 }, new byte[] { 9, 8, 7, 6, 5 }));
        var sod = BuildLds(new Dictionary<int, byte[]>
        {
            [1] = SHA256.HashData(Convert.FromBase64String(dg2)), // swapped
            [2] = SHA256.HashData(Convert.FromBase64String(dg1)), // swapped
        });
        Assert.Throws<PassiveAuthException>(() => PassiveAuth.VerifyDGHashes(sod, dg1, dg2, null!));
    }

    // ── SearchHashInSOD (additional offsets) ──────────────────────────────────

    [Fact]
    public void SearchHashInSOD_HashAtOffsetZero_ReturnsTrue()
    {
        var hash = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF };
        var sodContent = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00 };
        Assert.True(PassiveAuth.SearchHashInSOD(sodContent, 1, hash));
    }

    [Fact]
    public void SearchHashInSOD_HashAtVeryEnd_ReturnsTrue()
    {
        var hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("tail"));
        var sodContent = new byte[16].Concat(hash).ToArray();
        Assert.True(PassiveAuth.SearchHashInSOD(sodContent, 1, hash));
    }

    [Fact]
    public void SearchHashInSOD_ContentShorterThanHash_ReturnsFalse()
    {
        var hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("x")); // 32 bytes
        Assert.False(PassiveAuth.SearchHashInSOD(new byte[8], 1, hash));
    }

    // ── LoginAsync — QR payload, binding & nonce validation (security-critical) ─

    /// <summary>
    /// Builds a hybrid-encrypted login request whose inner ticket carries <paramref name="innerNonce"/>
    /// and a pk_hash, paired with a QR payload carrying <paramref name="qrNonce"/>. DecryptWithEnclaveKey
    /// is mocked to return the real AES key so the Enclave can decrypt the blob and reach the
    /// binding / nonce-match checks. innerNonce must be at least 8 chars (the service logs nonce[..8]).
    /// </summary>
    private LoginRequest BuildLoginRequest(
        string innerNonce, string qrNonce,
        string? pkHashOverride = null,
        string partnerId = "partner-1",
        bool includeRequestObject = true)
    {
        var (_, reqPublicKey) = VerifyBlind.Core.Crypto.CryptoUtils.GenerateRsaKeyPair();
        var pkHash = pkHashOverride ?? Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(reqPublicKey))).ToLowerInvariant();

        var inner = System.Text.Json.JsonSerializer.Serialize(new
        {
            signed_ticket = new SignedTicket
            {
                Payload = new TicketPayload { CountryIsoCode = "TUR", GecerlilikTarihi = new DateTime(2030, 1, 1) },
                Signature = "sig"
            },
            nonce = innerNonce,
            pk_hash = pkHash
        });
        var (aesCipher, aesKey, _) = VerifyBlind.Core.Crypto.CryptoUtils.AesEncrypt(inner);
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>())).Returns(aesKey);

        var encPayload = System.Text.Json.JsonSerializer.Serialize(new { enc_key = "ek", blob = aesCipher });

        var qr = includeRequestObject
            ? System.Text.Json.JsonSerializer.Serialize(new
              {
                  request = new { partner_id = partnerId, public_key = reqPublicKey, nonce = qrNonce }
              })
            : System.Text.Json.JsonSerializer.Serialize(new { foo = "no request object here" });

        return new LoginRequest
        {
            EncrSignedTicket = encPayload,
            Nonce = Guid.NewGuid().ToString(),
            QrPayloadJson = qr
        };
    }

    [Fact]
    public async Task LoginAsync_QrPayloadMissingRequestObject_Throws()
    {
        var request = BuildLoginRequest("shared-nonce-123", "shared-nonce-123", includeRequestObject: false);
        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("request", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LoginAsync_QrPayloadMissingPartnerId_Throws()
    {
        var request = BuildLoginRequest("shared-nonce-123", "shared-nonce-123", partnerId: "");
        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("Zorunlu alanlar", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_BindingMismatch_PkHashDoesNotMatchPublicKey_Throws()
    {
        // pk_hash signed into the ticket must equal SHA256(QR request public key). A mismatch
        // means the ticket was not bound to this partner's key — a relay / replay attempt.
        var request = BuildLoginRequest("shared-nonce-123", "shared-nonce-123",
            pkHashOverride: "deadbeefdeadbeefdeadbeefdeadbeef");
        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("Bağlama", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_BindingMissing_EmptyPkHash_Throws()
    {
        var request = BuildLoginRequest("shared-nonce-123", "shared-nonce-123", pkHashOverride: "");
        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("Bağlama", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_NonceMismatch_InnerNonceDiffersFromQrNonce_Throws()
    {
        // The nonce signed into the ticket must equal the nonce in the QR request.
        var request = BuildLoginRequest(innerNonce: "ticket-nonce-aaa", qrNonce: "qr-nonce-bbbbbbb");
        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("Nonce uyuşmuyor", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_ValidBindingAndNonce_ReachesTicketSignatureVerification()
    {
        // With binding + nonce OK the flow advances to ticket signature verification.
        // Mock KMS to reject the signature → proves the binding/nonce gates were passed.
        _ticketMac.Setup(m => m.VerifyMac(It.IsAny<SignedTicket>())).Returns(false);
        var request = BuildLoginRequest("matching-nonce-1", "matching-nonce-1");

        var ex = await Assert.ThrowsAsync<Exception>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Contains("Geçersiz bilet", ex.Message);
    }
    // ── LoginAsync — CANLI YÜZ KAPISI (güvenlik denetimi: bulgu #1) ────────────
    //
    // Bu bloğun koruduğu şey: girişte kişiyi kanıtlayan tek şeyin cihaz kilidi olmaması. Cihaz
    // anahtarı AUTH_DEVICE_CREDENTIAL ile de açıldığından PIN'i bilen bir aile ferdi kart sahibi
    // adına doğrulanabiliyordu; kapı bunu FaceRefJpegB64 ↔ canlı kare karşılaştırmasıyla kapatır.

    /// <summary>
    /// Yüz kapısına ULAŞAN bir login isteği kurar: binding, nonce, MAC, holder-of-key ve kart
    /// vadesi kapılarının HEPSİ geçer, akış EnforceLoginFaceProof'a varır.
    ///
    /// <see cref="BuildLoginRequest"/> ile farkı HoK'tur: orası MAC'e kadar gelmek için yeterlidir,
    /// burada gerçek bir RSA-PSS imzası üretilir (UserPubKey bilete yazılır) — yoksa akış yüz
    /// kapısından ÖNCE holder-of-key adımında kırılır ve testler yanlış sebeple yeşil/kırmızı olur.
    /// </summary>
    private LoginRequest BuildLoginRequestReachingFaceGate(
        string tckn, string faceRefB64, LoginFaceProof? faceProof = null,
        object? validations = null, bool partnerIsTest = false, int? loginMoves = null, long clockSkewSec = 0)
    {
        var (_, reqPublicKey) = VerifyBlind.Core.Crypto.CryptoUtils.GenerateRsaKeyPair();
        var (userPrivKey, userPubKey) = VerifyBlind.Core.Crypto.CryptoUtils.GenerateRsaKeyPair();

        const string sharedNonce = "face-gate-nonce-1";
        var pkHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(reqPublicKey))).ToLowerInvariant();

        var inner = System.Text.Json.JsonSerializer.Serialize(new
        {
            signed_ticket = new SignedTicket
            {
                Payload = new TicketPayload
                {
                    CountryIsoCode   = "TUR",
                    GecerlilikTarihi = new DateTime(2030, 1, 1),
                    TCKN             = tckn,
                    UserPubKey       = userPubKey,
                    FaceRefJpegB64   = faceRefB64,
                    LoginMoves       = loginMoves,
                    // Kayıt anında üretilip bilete gömülür; login bunları YENİDEN hesaplamaz.
                    // Diag satırları ilk 8 karakteri kestiği için boş bırakılamaz.
                    PersonId         = new string('a', 64),
                    CardId           = new string('b', 64),
                },
                Signature = "sig"
            },
            nonce   = sharedNonce,
            pk_hash = pkHash,
            // Kare zarfın İÇİNDE — üretimde de öyle gider (relay biyometriyi görmez).
            face_proof = faceProof,
        });

        var (aesCipher, aesKey, _) = VerifyBlind.Core.Crypto.CryptoUtils.AesEncrypt(inner);
        _enclaveKeys.Setup(k => k.DecryptWithEnclaveKey(It.IsAny<string>())).Returns(aesKey);

        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + clockSkewSec;
        // Kanonik mesaj enclave'deki ile BYTE-BYTE aynı olmalı: "VBLOK1|{nonce}|{pk_hash}|{ts}".
        var hokSig = VerifyBlind.Core.Crypto.CryptoUtils.SignData(
            $"VBLOK1|{sharedNonce}|{pkHash}|{ts}", userPrivKey);

        return new LoginRequest
        {
            EncrSignedTicket = System.Text.Json.JsonSerializer.Serialize(new { enc_key = "ek", blob = aesCipher }),
            Nonce            = Guid.NewGuid().ToString(),
            QrPayloadJson    = System.Text.Json.JsonSerializer.Serialize(new
            {
                request = validations == null
                    ? (object)new { partner_id = "partner-1", public_key = reqPublicKey, nonce = sharedNonce }
                    : new { partner_id = "partner-1", public_key = reqPublicKey, nonce = sharedNonce, validations }
            }),
            UserSignature    = hokSig,
            UserSigTimestamp = ts,
            PartnerIsTest    = partnerIsTest,
        };
    }

    /// <summary>Geçerli bir face_proof — selfie + AYNI karenin anti-spoof kırpması (K6) + üç hareketin kanıtı.</summary>
    private static LoginFaceProof ValidFaceProof() => ThreeMoveFaceProof();

    /// <summary>Eski uygulamanın tek hareketli (sürüm 2) kanıtı.</summary>
    private static LoginFaceProof OldOneMoveFaceProof() => new()
    {
        UserSelfie    = Convert.ToBase64String(Dg2TestFixtures.ValidJpeg),
        AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }),
        ChoreographyProof = new ChoreographyProof
        {
            Version = ChoreographyGenerator.Version,
            Steps = { new ChoreographyProofStep { Neutral = { "bg==" }, Event = { "ZQ==" } } },
        },
    };

    /// <summary>Hareket kanıtı OLMAYAN face_proof — eski ya da değiştirilmiş istemci.</summary>
    private static LoginFaceProof FaceProofWithoutMove() => new()
    {
        UserSelfie    = Convert.ToBase64String(Dg2TestFixtures.ValidJpeg),
        AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }),
    };

    // ── Yüzsüz kart ekleme + üç hareket (2026-11-02) ─────────────────────────

    private static LoginFaceProof ThreeMoveFaceProof() => new()
    {
        UserSelfie    = Convert.ToBase64String(Dg2TestFixtures.ValidJpeg),
        AntiSpoofCrop = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 }),
        ChoreographyProof = new ChoreographyProof
        {
            Version = ChoreographyGenerator.LoginVersion3,
            Steps =
            {
                new ChoreographyProofStep { Neutral = { "bg==" }, Event = { "ZQ==" } },
                new ChoreographyProofStep { Neutral = { "bg==" }, Event = { "ZQ==" } },
                new ChoreographyProofStep { Neutral = { "bg==" }, Event = { "ZQ==" } },
            },
        },
    };

    [Fact]
    public void EvaluateFaceGates_CardOnly_SkipsEveryFaceCheck()
    {
        var measuredCalled = false;
        var (score, candidates, sequence) = _service.EvaluateFaceGates(
            new SecurePayload { CardOnly = true }, new DiagLog(), _ => measuredCalled = true);

        Assert.Equal(0f, score);
        Assert.Empty(candidates);
        Assert.Null(sequence);
        Assert.False(measuredCalled);
        _biometrics.Verify(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()), Times.Never);
    }

    /// <summary>Bayrak yoksa kanıtsız kayıt reddi AYNEN sürer: eski yol gevşemedi.</summary>
    [Fact]
    public void EvaluateFaceGates_WithoutCardOnly_NoProof_StillRejected()
    {
        var ex = Assert.Throws<RegistrationException>(() => _service.EvaluateFaceGates(
            new SecurePayload(), new DiagLog(), _ => { }));
        Assert.Equal(VerifyBlind.Core.EnclaveErrorCodes.ChoreographyInvalid, ex.ErrorCode);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(null)]
    public async Task LoginAsync_ThreeMoveProof_DemandsThreeEvents(int? loginMoves)
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: ThreeMoveFaceProof(), loginMoves: loginMoves);

        await _service.LoginAsync(request, new DiagLog());

        _choreography.Verify(c => c.Measure(
            It.IsAny<ChoreographyProof>(),
            It.Is<Choreography>(d => d.Version == ChoreographyGenerator.LoginVersion3 && d.Events.Count == 3),
            It.IsAny<byte[]>()), Times.Once);
    }

    /// <summary>🔴 Tek hareketli sürüm 2 kanıtı hiçbir bilette açılmaz (2026-11-04): eski yolla eklenmiş
    /// kart da yeni uygulamada üç hareket ister.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData(3)]
    public async Task LoginAsync_OldProofVersion_RejectedForEveryTicket(int? loginMoves)
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: OldOneMoveFaceProof(), loginMoves: loginMoves);

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_LOGIN_FACE_MISMATCH", ex.ErrorCode);
        _choreography.Verify(c => c.Measure(
            It.IsAny<ChoreographyProof>(), It.IsAny<Choreography>(), It.IsAny<byte[]>()), Times.Never);
    }

    // ── Ölçümler (2026-11-02) ────────────────────────────────────────────────

    [Fact]
    public async Task LoginAsync_FaceBelowThreshold_CarriesScoreOutsideMessage()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.10f);

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal(0.10f, ex.MatchScore);
        Assert.DoesNotContain("0,1", ex.Message);
        Assert.DoesNotContain("0.1", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_MoveFrames_ReportLowestLivenessWithoutDeciding()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");
        // İlk çağrı aynı karenin kapısı (0.9 geçer); üç hareket karesinden biri düşük olsa da giriş geçer.
        _antiSpoof.SetupSequence(a => a.Predict(It.IsAny<byte[]>()))
                  .Returns(new[] { 0.05f, 0.90f, 0.05f })
                  .Returns(new[] { 0.40f, 0.50f, 0.10f })
                  .Returns(new[] { 0.80f, 0.10f, 0.10f })
                  .Returns(new[] { 0.20f, 0.70f, 0.10f });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var json = await _service.LoginAsync(request, new DiagLog());

        var moves = RelayMetadata(json).GetProperty("login_face").GetProperty("choreography");
        Assert.Equal(0.1, moves.GetProperty("p_live_min").GetDouble(), 3);
    }

    /// <summary>Ölçüm kapı değildir: patlarsa alan boş kalır, giriş bozulmaz.</summary>
    [Fact]
    public async Task LoginAsync_MoveFrameLivenessFails_LoginStillPasses()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");
        _antiSpoof.SetupSequence(a => a.Predict(It.IsAny<byte[]>()))
                  .Returns(new[] { 0.05f, 0.90f, 0.05f })
                  .Throws(new InvalidOperationException("kare çözülemedi"));

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var json = await _service.LoginAsync(request, new DiagLog());

        var moves = RelayMetadata(json).GetProperty("login_face").GetProperty("choreography");
        Assert.False(moves.TryGetProperty("p_live_min", out var v) && v.ValueKind == System.Text.Json.JsonValueKind.Number);
    }

    // ── Demo bileti işaretlemesi (güvenlik denetimi #6) ───────────────────────

    /// <summary>
    /// Demo bileti YALNIZ yaş sorulduğunda bile işaretlenmeli. Eskiden `TEST_` öneki sadece
    /// kimlik kodlarına ekleniyordu; `age` soran bir partner demo girişini gerçek bir
    /// doğrulamadan ayırt EDEMİYORDU (age=true çıplak dönüyordu).
    /// </summary>
    [Fact]
    public async Task LoginAsync_DemoTicket_AgeOnly_MarksResponseAsTest()
    {
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        // Demo sentinel de kimlik kodu türetir (DerivesIdentityCodes muaf tutar) → mock şart.
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            EnclaveService.DemoTckn, faceRefB64: "", faceProof: null,
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: true);

        var json = await _service.LoginAsync(request, new DiagLog());

        Assert.Contains("is_test", json);
    }

    private static System.Text.Json.JsonElement RelayMetadata(string loginJson) =>
        System.Text.Json.JsonDocument.Parse(loginJson).RootElement.GetProperty("relay_metadata").Clone();

    /// <summary>
    /// Demo kart gerçek partnerde de geçer ama yaş cevabı DÖNMEZ. Yalnız yaş soran partnerde cevap
    /// boş kalsa bile is_test işareti gider: SDK ve eklenti sonucu buna bakarak reddeder.
    /// </summary>
    [Fact]
    public async Task LoginAsync_DemoTicket_NonTestPartner_PassesWithoutAgeAnswer()
    {
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            EnclaveService.DemoTckn, faceRefB64: "", faceProof: null,
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: false);

        var meta = RelayMetadata(await _service.LoginAsync(request, new DiagLog()));

        Assert.True(meta.GetProperty("is_demo").GetBoolean());
        var results = meta.GetProperty("results");
        Assert.False(results.TryGetProperty("age", out _));
        Assert.True(results.GetProperty("is_test").GetBoolean());
    }

    /// <summary>Test partneri (demo uygulamaları, test sitesi) yaş cevabını almaya devam eder.</summary>
    [Fact]
    public async Task LoginAsync_DemoTicket_TestPartner_KeepsAgeAnswer()
    {
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            EnclaveService.DemoTckn, faceRefB64: "", faceProof: null,
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: true);

        var results = RelayMetadata(await _service.LoginAsync(request, new DiagLog())).GetProperty("results");

        Assert.True(results.TryGetProperty("age", out _));
        Assert.True(results.GetProperty("is_test").GetBoolean());
    }

    /// <summary>Kural yalnız demo bileti içindir: gerçek bilet test olmayan partnerde geçer.</summary>
    [Fact]
    public async Task LoginAsync_RealTicket_NonTestPartner_NotAffectedByDemoRule()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: ValidFaceProof(),
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: false);

        var json = await _service.LoginAsync(request, new DiagLog());

        Assert.Contains("encrypted_response", json);
    }

    /// <summary>
    /// Hareket kanıtı zorunluyken demo bilet yine geçer: demo biletinde yüz referansı
    /// yoktur ve yüz/hareket kapıları demo için yapısal olarak atlanır. Pilot partnerlerin gerçek
    /// kart olmadan test etmesi bu zorunluluktan etkilenmemeli.
    /// </summary>
    [Fact]
    public async Task LoginAsync_DemoTicket_MoveProofRequired_StillPasses()
    {
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            EnclaveService.DemoTckn, faceRefB64: "", faceProof: null,
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: true);

        var json = await _service.LoginAsync(request, new DiagLog());

        Assert.Contains("is_test", json);
    }

    /// <summary>Gerçek bilet ASLA işaretlenmemeli — aksi halde işaret anlamsızlaşır.</summary>
    [Fact]
    public async Task LoginAsync_RealTicket_AgeOnly_DoesNotMarkAsTest()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: ValidFaceProof(),
            validations: new Dictionary<string, object> { ["age"] = "18+" });

        var json = await _service.LoginAsync(request, new DiagLog());

        Assert.DoesNotContain("is_test", json);
    }

    // ── Sorulan yaş koşulu imzalı cevapta (validations.age_condition) ─────────
    //
    // `age: true` tek başına "hangi koşula göre?" sorusunu cevapsız bırakıyordu: koşul tarayıcıdan
    // gelip partner sunucusundan geçtiği için ziyaretçi "18+" yerine "1+" sorup `age: true`
    // alabiliyordu. Enclave artık sorulan koşulu da İMZALAR; partner kendi koşuluyla karşılaştırır.

    /// <summary>
    /// Enclave'in imzaladığı partner payload'ını yakalar (SignDataWithEnclaveKey'e giden ilk JSON).
    /// Payload partner anahtarıyla şifrelendiği için LoginAsync'in dönüşünden okunamaz.
    /// </summary>
    private async Task<System.Text.Json.JsonElement> SignedPartnerPayloadFor(object? validations)
    {
        var signed = new List<string>();
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>()))
                    .Callback<string>(signed.Add)
                    .Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: ValidFaceProof(), validations: validations);
        await _service.LoginAsync(request, new DiagLog());

        var payloadJson = signed.First(s => s.StartsWith("{") && s.Contains("\"nonce\""));
        return System.Text.Json.JsonDocument.Parse(payloadJson).RootElement.Clone();
    }

    [Fact]
    public async Task LoginAsync_AgeRequested_SignsRequestedConditionAsAgeCondition()
    {
        var payload = await SignedPartnerPayloadFor(
            new Dictionary<string, object> { ["age"] = " 18+ " });

        var v = payload.GetProperty("validations");
        Assert.Equal(System.Text.Json.JsonValueKind.True, v.GetProperty("age").ValueKind);
        Assert.Equal("18+", v.GetProperty("age_condition").GetString());
    }

    [Fact]
    public async Task LoginAsync_AgeConditionDiffers_SignedValueReflectsWhatWasAsked()
    {
        // Saldırı senaryosu: "1+" sorulursa imzalı cevap bunu açıkça söyler — partner "18+" ile
        // karşılaştırınca reddeder.
        var payload = await SignedPartnerPayloadFor(
            new Dictionary<string, object> { ["age"] = "1+" });

        Assert.Equal("1+", payload.GetProperty("validations").GetProperty("age_condition").GetString());
    }

    [Fact]
    public async Task LoginAsync_AgeNotRequested_NoAgeCondition()
    {
        var payload = await SignedPartnerPayloadFor(
            new Dictionary<string, object> { ["user_id"] = true });

        var v = payload.GetProperty("validations");
        Assert.False(v.TryGetProperty("age", out _));
        Assert.False(v.TryGetProperty("age_condition", out _));
        Assert.True(v.TryGetProperty("user_id", out _));
    }

    [Fact]
    public async Task LoginAsync_AgeCondition_NotInRelayResults()
    {
        // String alan rıza makbuzuna (relay_metadata.results: yalnız bool) sızmamalı.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");

        var request = BuildLoginRequestReachingFaceGate(
            RealTckn, SomeFaceRef, faceProof: ValidFaceProof(),
            validations: new Dictionary<string, object> { ["age"] = "18+" });
        var json = await _service.LoginAsync(request, new DiagLog());

        var meta = System.Text.Json.JsonDocument.Parse(json).RootElement.GetProperty("relay_metadata");
        Assert.True(meta.GetProperty("results").TryGetProperty("age", out _));
        Assert.False(meta.GetProperty("results").TryGetProperty("age_condition", out _));
        Assert.DoesNotContain("age_condition",
            meta.GetProperty("scopes").EnumerateArray().Select(e => e.GetString()));
    }

    // ── Doğrulamanın TEK hareketi (2026-09-26) ────────────────────────────────

    /// <summary>Ölçücüsü taklit edilmiş servis — hareket kapısını yapı/kimlik sonucundan sınar.</summary>
    private (EnclaveService service, Mock<IChoreographyVerifier> verifier) ServiceWithChoreography(ChoreographyOutcome outcome)
    {
        var verifier = new Mock<IChoreographyVerifier>();
        verifier.Setup(v => v.Measure(It.IsAny<ChoreographyProof>(), It.IsAny<Choreography>(), It.IsAny<byte[]?>()))
                .Returns(outcome);
        var service = new EnclaveService(_enclaveKeys.Object, _biometrics.Object, _ticketMac.Object,
            _idHmac.Object, _antiSpoof.Object, new FlowEmbeddingCache(), verifier.Object);
        return (service, verifier);
    }

    [Fact]
    public async Task LoginAsync_MoveProof_IdentityHolds_PassesAndMeasuresTheNonceMove()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Throws(new InvalidOperationException("kms-reached"));
        var (service, verifier) = ServiceWithChoreography(new ChoreographyOutcome
        {
            Status = ChoreographyVerifier.StatusMeasured, IdentityMin = 0.55,
        });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => service.LoginAsync(request, new DiagLog()));

        // Kapı geçildi (akış KMS'e ulaştı) ve hareket QR nonce'undan türetildi — istemci beyanı değil.
        Assert.Equal("kms-reached", ex.Message);
        var expected = ChoreographyGenerator.ForLoginV3("face-gate-nonce-1").Events;
        verifier.Verify(v => v.Measure(It.IsAny<ChoreographyProof>(),
            It.Is<Choreography>(c => c.Events.SequenceEqual(expected)),
            It.Is<byte[]?>(b => b != null && Encoding.UTF8.GetString(b!) == "face-ref")), Times.Once);
    }

    [Fact]
    public async Task LoginAsync_MoveProof_ForeignFaceInMoveFrame_Rejects()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        var (service, _) = ServiceWithChoreography(new ChoreographyOutcome
        {
            Status = ChoreographyVerifier.StatusMeasured, IdentityMin = 0.05,
        });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());
        await Assert.ThrowsAsync<LoginFaceMismatchException>(() => service.LoginAsync(request, new DiagLog()));
    }

    [Fact]
    public async Task LoginAsync_MoveProof_WrongShape_Rejects()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        var (service, _) = ServiceWithChoreography(new ChoreographyOutcome
        {
            Status = ChoreographyVerifier.StatusInvalid, InvalidReason = "event",
        });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());
        await Assert.ThrowsAsync<LoginFaceMismatchException>(() => service.LoginAsync(request, new DiagLog()));
    }

    /// <summary>Kanıt VAR ama kimlik ölçülemedi → fail-closed.</summary>
    [Fact]
    public async Task LoginAsync_MoveProof_IdentityUnmeasured_Rejects()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        var (service, _) = ServiceWithChoreography(new ChoreographyOutcome
        {
            Status = ChoreographyVerifier.StatusMeasured, IdentityMin = null,
        });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());
        await Assert.ThrowsAsync<LoginFaceMismatchException>(() => service.LoginAsync(request, new DiagLog()));
    }

    /// <summary>Kanıt KOŞULSUZ zorunlu: kanıtsız giriş reddedilir, kodlar üretilmez.</summary>
    [Fact]
    public async Task LoginAsync_NoMoveProof_Required_Rejects()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Throws(new InvalidOperationException("kms-reached"));
        var (service, verifier) = ServiceWithChoreography(new ChoreographyOutcome { Status = ChoreographyVerifier.StatusMeasured, IdentityMin = 0.6 });

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: FaceProofWithoutMove());
        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(() => service.LoginAsync(request, new DiagLog()));

        Assert.Contains("hareket kanıtı", ex.Message);
        verifier.Verify(v => v.Measure(It.IsAny<ChoreographyProof>(), It.IsAny<Choreography>(), It.IsAny<byte[]?>()), Times.Never);
    }


    private const string SomeFaceRef = "ZmFjZS1yZWY=";   // base64("face-ref")
    private const string RealTckn    = "10000000146";    // biçimi geçerli, demo sentinel DEĞİL

    [Fact]
    public async Task LoginAsync_FaceRefPresent_MatchingSelfie_PassesFaceGate()
    {
        // Vaka 1: referans DOLU + eşleşen selfie → kapı geçilir.
        // Kapının geçildiğini, akışın SONRAKİ adıma (user_id için KMS HMAC) ulaşmasıyla kanıtlıyoruz:
        // KMS'i patlatıyoruz, dolayısıyla gelen istisna yüz kapısından DEĞİL onun ötesinden gelir.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);   // eşiğin (0.20) çok üstünde
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>()))
               .Throws(new InvalidOperationException("kms-reached"));

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("kms-reached", ex.Message);
    }

    [Fact]
    public async Task LoginAsync_FaceRefPresent_NonMatchingSelfie_ThrowsLoginFaceMismatch()
    {
        // Vaka 2: referans DOLU + BAŞKASININ yüzü → red. Saldırı senaryosunun ta kendisi:
        // telefonun PIN'ini bilen aile ferdi kart sahibi adına doğrulanamamalı.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.05f);   // 0.20 eşiğinin altında

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_LOGIN_FACE_MISMATCH", ex.ErrorCode);
        // Skor kullanıcıya giden metne SIZMAMALI: bu mesaj relay üzerinden Sentry'ye + DB'ye gider.
        Assert.DoesNotContain("0.05", ex.Message);
    }

    [Theory]
    [InlineData(600)]
    [InlineData(-1200)]
    public async Task LoginAsync_PhoneClockOutsideWindow_ThrowsDeviceClock(long skewSec)
    {
        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof(), clockSkewSec: skewSec);

        var ex = await Assert.ThrowsAsync<DeviceClockException>(() => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_DEVICE_CLOCK", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceRefPresent_NoFaceProof_Throws()
    {
        // Vaka 3: bilet referans taşıyor ama istek kare getirmiyor → eski istemci ya da kapıyı
        // atlama denemesi. Sessizce geçmek, kapıyı hiç eklememekle aynı şeydir.
        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: null);

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_LOGIN_FACE_MISMATCH", ex.ErrorCode);
        // ONNX'e HİÇ gidilmemeli — reddin maliyeti sıfır olmalı.
        _biometrics.Verify(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()), Times.Never);
    }

    [Fact]
    public async Task LoginAsync_EmptyFaceRef_DemoTckn_SkipsFaceGate()
    {
        // Vaka 4: ATLAMA YOLU. DemoRegisterAsync gerçek çip görmediği için FaceRefJpegB64'ü hiç
        // set etmez → demo biletlerin referansı YAPISAL olarak boştur ve bu yol kendiliğinden çalışır.
        // "Demo mu" kararı MAC ile mühürlü payload'dan okunur; demo BUTONUNUN sürüm kapısıyla
        // (yapılandırma, zayıf) hiçbir ilgisi yoktur.
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>()))
               .Throws(new InvalidOperationException("kms-reached"));

        var request = BuildLoginRequestReachingFaceGate("00000000000", faceRefB64: "", faceProof: null, partnerIsTest: true);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("kms-reached", ex.Message);
        _biometrics.Verify(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()), Times.Never);
    }

    [Fact]
    public async Task LoginAsync_EmptyFaceRef_RealTckn_Throws()
    {
        // 🔴 Vaka 5 — BU İŞİN BEKÇİSİ.
        //
        // Kural "referans varsa zorunlu, yoksa yalnız demo muaf" biçiminde FAIL-CLOSED yazıldı.
        // Biri onu ileride "demo ise atla" biçimine çevirirse varsayılan davranış ATLAMAK olur ve
        // referanssız her gerçek bilet kapıyı SESSİZCE geçer. Bu testin görevi o anda kırılmaktır —
        // fail-closed kuralı yalnız yorum satırıyla korunamaz.
        var request = BuildLoginRequestReachingFaceGate(RealTckn, faceRefB64: "", faceProof: ValidFaceProof());   // kare GÖNDERSE bile geçmemeli

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_LOGIN_FACE_MISMATCH", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceMatches_ButAntiSpoofFails_Throws()
    {
        // Canlılık kapısı benzerlikten AYRI durur: doğru yüz ama fotoğraf/ekran → red.
        // (Yüz eşleşmesi tek başına yeterli olsaydı kart sahibinin fotoğrafı yeterdi.)
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _antiSpoof.Setup(a => a.Predict(It.IsAny<byte[]>())).Returns(new[] { 0.9f, 0.1f, 0f }); // pLive=0.1

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<RegistrationException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceMatches_ButAntiSpoofModelMissing_Throws()
    {
        // INVARIANT: anti-spoof FAIL-CLOSED. Model yüklenememişse giriş REDDEDİLİR — "model yok,
        // o hâlde kontrolü atla" bir üretim arızasını sessiz bir güvenlik açığına çevirirdi.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _antiSpoof.Setup(a => a.IsModelLoaded).Returns(false);

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<RegistrationException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING_MODEL_MISSING", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceMatches_ButAntiSpoofCropCorrupt_Throws()
    {
        // INVARIANT: bozuk kırpma da fail-closed. Kırpmayı bilerek bozmak, canlılık kapısını
        // devre dışı bırakmanın en ucuz yolu olurdu.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: new LoginFaceProof
        {
            UserSelfie    = Convert.ToBase64String(Dg2TestFixtures.ValidJpeg),
            AntiSpoofCrop = "!!!not-valid-base64!!!",
        });

        var ex = await Assert.ThrowsAsync<RegistrationException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_ANTISPOOFING", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceGate_BiometricModelMissing_Throws()
    {
        // Biyometrik model yoksa da fail-closed: "ölçemedik" ASLA "geçti" demek değildir.
        _biometrics.Setup(b => b.IsModelLoaded).Returns(false);
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Throws(new InvalidOperationException("model yok"));

        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        var ex = await Assert.ThrowsAsync<LoginFaceMismatchException>(
            () => _service.LoginAsync(request, new DiagLog()));
        Assert.Equal("ERR_LOGIN_FACE_MISMATCH", ex.ErrorCode);
    }

    [Fact]
    public async Task LoginAsync_FaceGate_LogsScoreInRegisterCompatibleFormat()
    {
        // Ölçüm ŞU AN yalnız DiagLog satırlarından okunuyor (giriş kareleri
        // verification_frame_metrics'e yazılmıyor — ayrı iş). Biçim register'daki
        // "Biometric: Score=..%" / "AntiSpoof: P(live)=..%" ile aynı kalmalı, yoksa
        // mevcut analiz sorguları kırılır.
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>()))
                   .Returns(0.80f);
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>()))
               .Throws(new InvalidOperationException("kms-reached"));

        var diag = new DiagLog();
        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());

        await Assert.ThrowsAsync<InvalidOperationException>(() => _service.LoginAsync(request, diag));

        Assert.Contains(diag.Entries, e => e.Contains("Biometric Login") && e.Contains("Score=80%"));
        Assert.Contains(diag.Entries, e => e.Contains("AntiSpoof Login") && e.Contains("P(live)=100%"));
    }

    // ── Tekil sayım kancası (spec 2026-11-09) ────────────────────────────────

    private DateTime _countNow = new(2026, 11, 10, 9, 0, 0, DateTimeKind.Utc);

    private (EnclaveService Service, UniqueCountStore Store) ServiceWithCountStore()
    {
        var store = new UniqueCountStore(_idHmac.Object, () => _countNow);
        store.Load(Array.Empty<CountStoreBlob>());
        var svc = new EnclaveService(_enclaveKeys.Object, _biometrics.Object, _ticketMac.Object, _idHmac.Object,
            _antiSpoof.Object, new FlowEmbeddingCache(), _choreography.Object, store);
        return (svc, store);
    }

    private void SetupRealLogin()
    {
        _biometrics.Setup(b => b.VerifyFaceParallel(It.IsAny<byte[]>(), It.IsAny<byte[]>())).Returns(0.80f);
        _enclaveKeys.Setup(k => k.SignDataWithEnclaveKey(It.IsAny<string>())).Returns("enclave-sig");
        _idHmac.Setup(h => h.ComputeHmac(It.IsAny<string>())).Returns("aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGE=");
    }

    [Fact]
    public async Task LoginAsync_RealTicket_IsCountedForPartner()
    {
        SetupRealLogin();
        var (svc, store) = ServiceWithCountStore();
        var day = store.Today();

        await svc.LoginAsync(BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof()), new DiagLog());

        _countNow = _countNow.AddDays(1);
        Assert.Equal(1, store.Query(VerifyBlind.Core.Models.CountFamilies.PersonLogin, null, day, day));
        Assert.Equal(1, store.Query(VerifyBlind.Core.Models.CountFamilies.PartnerPerson, "partner-1", day, day));
    }

    [Fact]
    public async Task LoginAsync_SkipCount_IsNotCounted()
    {
        SetupRealLogin();
        var (svc, store) = ServiceWithCountStore();
        var day = store.Today();
        var request = BuildLoginRequestReachingFaceGate(RealTckn, SomeFaceRef, faceProof: ValidFaceProof());
        request.SkipCount = true;

        await svc.LoginAsync(request, new DiagLog());

        _countNow = _countNow.AddDays(1);
        Assert.Equal(0, store.Query(VerifyBlind.Core.Models.CountFamilies.PersonLogin, null, day, day));
    }

    [Fact]
    public async Task LoginAsync_DemoTicket_IsNotCounted()
    {
        SetupRealLogin();
        var (svc, store) = ServiceWithCountStore();
        var day = store.Today();

        await svc.LoginAsync(BuildLoginRequestReachingFaceGate(
            EnclaveService.DemoTckn, faceRefB64: "", faceProof: null,
            validations: new Dictionary<string, object> { ["age"] = "18+" }, partnerIsTest: true), new DiagLog());

        _countNow = _countNow.AddDays(1);
        Assert.Equal(0, store.Query(VerifyBlind.Core.Models.CountFamilies.PersonLogin, null, day, day));
    }
}
