# Third-Party Notices

WebBotAuth includes or depends on the following third-party software. These
components are governed by their own licenses, independent of WebBotAuth's
Small Business/Commercial dual license.

## BouncyCastle.Cryptography 2.7.0

- Project: Bouncy Castle C#/.NET
- Website: https://www.bouncycastle.org/dotnet/
- License: MIT License
- Used for: Ed25519 signing and verification (the .NET base class library does
  not provide Ed25519).

The MIT License text for BouncyCastle.Cryptography is available in the package
distribution and at https://www.bouncycastle.org/licence.html.

## .NET runtime / framework references

- WebBotAuth.AspNetCore references the `Microsoft.AspNetCore.App` shared
  framework supplied by the .NET runtime; it is not redistributed in the
  package.
- Test-only dependencies (xUnit, Microsoft.NET.Test.Sdk) are used for building
  and testing this repository and are not part of the shipped packages.

## Package icon and brand assets

The WebBotAuth name, icon and site copy are original project assets.
