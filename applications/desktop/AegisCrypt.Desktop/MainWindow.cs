using Avalonia.Controls;
using Avalonia.Media;
using AegisCrypt.App;

namespace AegisCrypt.Desktop;

public sealed class MainWindow : Window
{
    public MainWindow()
    {
        Title = "AegisCrypt";
        Width = 1120;
        Height = 780;
        MinWidth = 820;
        MinHeight = 620;
        Background = Brush.Parse("#F4F6FA");
        Content = new MainContent();
    }
}
