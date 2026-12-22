using VerifyBlind.Core;

namespace VerifyBlind.Enclave.Services;

/// <summary>Girişte cihaz imzasının zamanı pencere dışında: telefon saati yanlış.</summary>
public sealed class DeviceClockException : Exception
{
    public string ErrorCode => EnclaveErrorCodes.DeviceClock;

    public DeviceClockException(string message) : base(message) { }
}
