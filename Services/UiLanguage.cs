using System.Globalization;
using System.Windows;
using System.Windows.Markup;

namespace CyberIncidentCollector.Services;

/// <summary>Applies the UI language (texts from Resources/Strings*.resx) and matching date/number formats.</summary>
public static class UiLanguage
{
    public const string Auto = "auto";

    /// <summary>
    /// "auto" keeps the Windows language (German texts on German systems, English otherwise);
    /// "de" or "en" force a language. Must run once at startup, before any window is created.
    /// </summary>
    public static void Apply(string language)
    {
        if (language is "de" or "en")
        {
            var ui = CultureInfo.GetCultureInfo(language);
            // Keep the user's regional formats (e.g. de-AT) if they match the chosen language
            var formats = CultureInfo.CurrentCulture.TwoLetterISOLanguageName == language
                ? CultureInfo.CurrentCulture
                : CultureInfo.GetCultureInfo(language == "de" ? "de-DE" : "en-US");

            CultureInfo.CurrentUICulture = CultureInfo.DefaultThreadCurrentUICulture = ui;
            CultureInfo.CurrentCulture = CultureInfo.DefaultThreadCurrentCulture = formats;
        }

        // WPF formats bindings and date pickers with this, not with CurrentCulture
        FrameworkElement.LanguageProperty.OverrideMetadata(typeof(FrameworkElement),
            new FrameworkPropertyMetadata(XmlLanguage.GetLanguage(CultureInfo.CurrentCulture.IetfLanguageTag)));
    }
}
