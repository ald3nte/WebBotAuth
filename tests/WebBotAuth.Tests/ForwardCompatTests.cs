#if NET11_0
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class ForwardCompatTests
{
    private const string Net10FrameworkName = ".NETCoreApp,Version=v10.0";

    [Fact]
    public void Net11_test_host_loads_net10_library_assemblies()
    {
        Assert.Equal(".NETCoreApp,Version=v11.0", GetTargetFramework(typeof(ForwardCompatTests).Assembly));
        Assert.StartsWith(".NET 11.", RuntimeInformation.FrameworkDescription, StringComparison.Ordinal);
        Assert.Equal(Net10FrameworkName, GetTargetFramework(typeof(WebBotAuthSigner).Assembly));
        Assert.Equal(Net10FrameworkName, GetTargetFramework(typeof(WebBotAuthSigningHandler).Assembly));
        Assert.Equal(Net10FrameworkName, GetTargetFramework(typeof(WebBotAuthMiddleware).Assembly));
    }

    private static string GetTargetFramework(Assembly assembly)
    {
        var attribute = assembly.GetCustomAttribute<TargetFrameworkAttribute>();
        if (attribute is null)
        {
            throw new InvalidOperationException($"Assembly '{assembly.FullName}' has no TargetFrameworkAttribute.");
        }

        return attribute.FrameworkName;
    }
}
#endif
