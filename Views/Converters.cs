using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Views;

public sealed class LevelBrushConverter : IValueConverter
{
    private static readonly Dictionary<Level, Brush> Brushes = new()
    {
        [Level.Critical] = Freeze("#C42B1C"),
        [Level.High] = Freeze("#CA5010"),
        [Level.Medium] = Freeze("#9D7A00"),
        [Level.Low] = Freeze("#5F6B7A"),
        [Level.None] = Freeze("#6E6E6E"),
    };

    public static Brush For(Level level) => Brushes[level];

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        For(value is Level level ? level : Level.None);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static Brush Freeze(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>"Quelle · vor 2 Std. · CVE-…" for the list rows.</summary>
public sealed class MetaConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not Incident i) return "";
        return string.Join("  ·  ", new[] { i.Source, Age(i.Published), i.CveText }.Where(s => s.Length > 0));
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    public static string Age(DateTimeOffset published)
    {
        var age = DateTimeOffset.Now - published;
        return age.TotalMinutes < 1 ? Strings.Age_JustNow
            : age.TotalHours < 1 ? Strings.Format(Strings.Age_Minutes, (int)age.TotalMinutes)
            : age.TotalDays < 1 ? Strings.Format(Strings.Age_Hours, (int)age.TotalHours)
            : age.TotalDays < 7 ? Strings.Format(Strings.Age_Days, (int)age.TotalDays)
            : published.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
    }
}
