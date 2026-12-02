using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using AegisCrypt;

namespace AegisCrypt.Desktop;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        var nativePath = Environment.GetEnvironmentVariable("AEGISCRYPT_LIBRARY");
        if (!string.IsNullOrWhiteSpace(nativePath))
            Aegis.ConfigureNativeLibrary(nativePath);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new MainWindow();
        base.OnFrameworkInitializationCompleted();
    }
}
