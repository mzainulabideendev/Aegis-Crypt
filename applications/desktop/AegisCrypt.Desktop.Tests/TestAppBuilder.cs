using Avalonia;
using Avalonia.Headless;
using AegisCrypt.Desktop;

[assembly: Avalonia.Headless.AvaloniaTestApplication(typeof(AegisCrypt.Desktop.Tests.TestAppBuilder))]

namespace AegisCrypt.Desktop.Tests;

public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions());
}
