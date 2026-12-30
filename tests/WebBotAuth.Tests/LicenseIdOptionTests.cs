using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class LicenseIdOptionTests
{
    [Fact]
    public void LicenseId_is_configurable_on_options_as_required_license_metadata()
    {
        const string licenseId = "WBA-2026-0001";

        var signing = new WebBotAuthSigningOptions { LicenseId = licenseId };
        var verification = new WebBotAuthVerificationOptions { LicenseId = licenseId };
        var directory = new WebBotAuthDirectoryOptions { LicenseId = licenseId };
        var middleware = new WebBotAuthMiddlewareOptions { LicenseId = licenseId };
        var handler = new WebBotAuthSigningHandlerOptions
        {
            LicenseId = licenseId,
            SignatureAgent = new Uri("https://agent.example/.well-known/http-message-signatures-directory"),
        };
        var endpoint = new WebBotAuthDirectoryEndpointOptions
        {
            LicenseId = licenseId,
            SigningKeys = Array.Empty<JsonWebKey>(),
        };

        Assert.Equal(licenseId, signing.LicenseId);
        Assert.Equal(licenseId, verification.LicenseId);
        Assert.Equal(licenseId, directory.LicenseId);
        Assert.Equal(licenseId, middleware.LicenseId);
        Assert.Equal(licenseId, handler.LicenseId);
        Assert.Equal(licenseId, endpoint.LicenseId);
    }
}
