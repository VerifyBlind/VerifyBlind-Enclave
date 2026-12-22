namespace VerifyBlind.Core;

/// <summary>
/// Enclave'in HTTP yanıtlarında kullandığı hata kodu sabitleri.
/// EnclaveClient._enclaveErrorCodeMap bu sabitlerden kurulur; SharedResources.resx
/// her kod için bir lokalizasyon anahtarı içermelidir.
/// </summary>
public static class EnclaveErrorCodes
{
    public const string RsaDecrypt            = "ERR_RSA_DECRYPT";
    public const string AesGcmTag             = "ERR_AES_GCM_TAG";
    public const string AesDecrypt            = "ERR_AES_DECRYPT";
    public const string InvalidPayload        = "ERR_INVALID_PAYLOAD";
    public const string NonceVerification     = "ERR_NONCE_VERIFICATION";
    /// <summary>Nonce 15 dk'lık tazelik penceresini aştı — kullanıcı kayıt akışını süresinde
    /// bitiremedi. Beklenen kullanıcı durumu; NonceVerification (imza geçersiz / cihaz saati ileri)
    /// ile AYNI ŞEY DEĞİLDİR ve relay tarafında Sentry'ye event üretmez.</summary>
    public const string NonceExpired          = "ERR_NONCE_EXPIRED";
    public const string ActiveAuth            = "ERR_ACTIVE_AUTH";
    public const string PassiveAuth           = "ERR_PASSIVE_AUTH";
    public const string UnsupportedCountry    = "ERR_UNSUPPORTED_COUNTRY";
    public const string UnsupportedDocType    = "ERR_UNSUPPORTED_DOC_TYPE";
    /// <summary>Kullanıcı asgari yaşı (15) doldurmamış — Kullanım Şartları gereği hizmet kapsamı
    /// dışında. Mobil taraf (AgePolicy) aynı kuralı erken mesaj için uygular; burası otoritedir.</summary>
    public const string AgeBelowMinimum       = "ERR_AGE_BELOW_MINIMUM";
    public const string BiometricMismatch     = "ERR_BIOMETRIC_MISMATCH";
    public const string BiometricModelMissing = "ERR_BIOMETRIC_MODEL_MISSING";
    public const string Dg1Parse              = "ERR_DG1_PARSE";
    public const string CardExpired           = "ERR_CARD_EXPIRED";
    public const string IdGeneration          = "ERR_ID_GENERATION";
    public const string TicketSigning         = "ERR_TICKET_SIGNING";
    public const string ResponseEncryption    = "ERR_RESPONSE_ENCRYPTION";
    public const string DemoMissingPubkey     = "ERR_DEMO_MISSING_PUBKEY";
    public const string Antispoofing          = "ERR_ANTISPOOFING";

    /// <summary>
    /// Olay dizisinin karelerinden en az birindeki yüz kimlik kartıyla eşleşmedi — hareketi
    /// başka bir yüz yaptı ya da kare çok kötü (kaynak ayrımı). Kullanıcıya söylenecek şey
    /// <see cref="BiometricMismatch"/> ile aynı: yüz kartla eşleşmedi, tekrar deneyin.
    /// </summary>
    public const string ChoreographyIdentity  = "ERR_CHOREO_IDENTITY";

    /// <summary>
    /// Olay dizisi kanıtının yapısı istenen diziyle uyuşmuyor (eksik adım, eksik olay karesi,
    /// çözülemeyen kare). Meşru istemcide OLUŞMAMALI: ya bizim hatamız ya kurcalama.
    /// </summary>
    public const string ChoreographyInvalid   = "ERR_CHOREO_INVALID";
    public const string TicketRevoked         = "ERR_TICKET_REVOKED";

    /// <summary>Girişte canlı selfie, ticket'taki yüz referansıyla eşleşmedi (skor
    /// BiometricThreshold altında) VEYA ticket referans taşıdığı halde istek face_proof
    /// getirmedi. Kayıt yolundaki <see cref="BiometricMismatch"/> ile AYNI ŞEY DEĞİLDİR:
    /// orada kart fotoğrafıyla eşleşme, burada kayıt anındaki yüzle eşleşme aranır ve
    /// kullanıcıya söylenecek şey farklıdır ("yeniden kayıt ol" değil, "tekrar deneyin").</summary>
    public const string LoginFaceMismatch     = "ERR_LOGIN_FACE_MISMATCH";

    /// <summary>Demo kartla gerçek (test olmayan) bir partnere doğrulama denendi. Demo kart yalnız
    /// test partnerlerinde (demo uygulamaları, test.verifyblind.com) geçer; gerçek partnerde
    /// doğrulanmış kişi gibi görünmesin diye reddedilir.</summary>
    public const string DemoCardTestOnly      = "ERR_DEMO_CARD_TEST_ONLY";

    /// <summary>Telefon saati izin verilen pencerenin dışında (girişte cihaz imzasının zamanı).
    /// Kullanıcı durumu: saat otomatiğe alınınca düzelir.</summary>
    public const string DeviceClock           = "ERR_DEVICE_CLOCK";
}
