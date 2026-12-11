using System.Globalization;
using System.Resources;
using System.Runtime.CompilerServices;

namespace CyberIncidentCollector.Resources;

/// <summary>
/// Typed access to the UI texts in Strings.resx (English, fallback) and Strings.de.resx (German).
/// To add a text: add the key to both .resx files and a property here (the property name is the key).
/// </summary>
public static class Strings
{
    private static readonly ResourceManager Manager = new("CyberIncidentCollector.Resources.Strings", typeof(Strings).Assembly);

    /// <summary>Formats a text with the current culture (dates, numbers).</summary>
    public static string Format(string text, params object?[] args) => string.Format(CultureInfo.CurrentCulture, text, args);

    private static string Get([CallerMemberName] string key = "") => Manager.GetString(key, CultureInfo.CurrentUICulture) ?? key;

    public static string Common_Add => Get();
    public static string Common_Remove => Get();
    public static string Common_Cancel => Get();
    public static string Common_Save => Get();
    public static string Common_Undo => Get();
    public static string Common_Sources => Get();
    public static string Common_RefreshNow => Get();
    public static string Common_Settings => Get();

    public static string More_Items => Get();

    public static string Tray_Open => Get();
    public static string Tray_Autostart => Get();
    public static string Tray_Settings => Get();
    public static string Tray_Exit => Get();
    public static string Tray_Summary => Get();

    public static string Notify_Many => Get();
    public static string Notify_ManyExploited => Get();
    public static string Notify_Keyword => Get();
    public static string Notify_Exploited => Get();
    public static string Notify_Critical => Get();
    public static string Notify_New => Get();

    public static string Main_Header => Get();
    public static string Main_Close => Get();
    public static string Main_NewTip => Get();

    public static string Tag_Exploited => Get();
    public static string Tag_ActivelyExploited => Get();
    public static string Cve_None => Get();
    public static string Tag_Reports => Get();

    public static string Action_CheckOff => Get();
    public static string Action_Reopen => Get();

    public static string Errors_Tooltip => Get();
    public static string Errors_Title => Get();
    public static string Errors_Hint => Get();

    public static string Status_Loading => Get();
    public static string Status_Searching => Get();
    public static string Status_NoData => Get();
    public static string Status_Summary => Get();
    public static string Status_SearchingNew => Get();

    public static string Filter_Relevant => Get();
    public static string Filter_RelevantTip => Get();
    public static string Filter_Exploited => Get();
    public static string Filter_Critical => Get();
    public static string Filter_KeywordsTip => Get();
    public static string Filter_All => Get();
    public static string Filter_Done => Get();
    public static string Filter_DoneTip => Get();
    public static string Filter_Advanced => Get();
    public static string Filter_AdvancedActive => Get();

    public static string Search_Placeholder => Get();

    public static string Bulk_CheckOff => Get();
    public static string Bulk_Reopen => Get();

    public static string Confirm_CheckOff => Get();
    public static string Confirm_Reopen => Get();
    public static string Confirm_CheckOffButton => Get();
    public static string Confirm_ReopenButton => Get();

    public static string Undo_CheckedOff => Get();
    public static string Undo_Reopened => Get();

    public static string List_Empty => Get();

    public static string Adv_Period => Get();
    public static string Adv_Last24h => Get();
    public static string Adv_Last7d => Get();
    public static string Adv_Last30d => Get();
    public static string Adv_Custom => Get();
    public static string Adv_FromTip => Get();
    public static string Adv_ToTip => Get();
    public static string Adv_Source => Get();
    public static string Adv_AllSources => Get();
    public static string Adv_Severity => Get();
    public static string Adv_SeverityMedium => Get();
    public static string Adv_SeverityHigh => Get();
    public static string Adv_SeverityCritical => Get();
    public static string Adv_OnlyWith => Get();
    public static string Adv_Fix => Get();
    public static string Adv_FixTip => Get();
    public static string Adv_Exploit => Get();
    public static string Adv_New => Get();
    public static string Adv_NewTip => Get();
    public static string Adv_Reset => Get();

    public static string Sort_Label => Get();
    public static string Sort_Date => Get();
    public static string Sort_Score => Get();

    public static string Detail_Back => Get();
    public static string Detail_OpenSource => Get();
    public static string Detail_Copy => Get();
    public static string Detail_Loading => Get();
    public static string Detail_LoadFailed => Get();
    public static string Detail_NoCve => Get();
    public static string Detail_CvssBase => Get();
    public static string Detail_SourceRating => Get();
    public static string Detail_NoCvss => Get();
    public static string Detail_Epss => Get();

    public static string Section_Cve => Get();
    public static string Section_Description => Get();
    public static string Section_Affected => Get();
    public static string Section_AffectedNone => Get();
    public static string Section_Exploitation => Get();
    public static string Section_ExploitationNone => Get();
    public static string Section_Exploit => Get();
    public static string Section_ExploitNone => Get();
    public static string Section_Recommendation => Get();
    public static string Section_Fix => Get();
    public static string Section_FixNone => Get();

    public static string Level_Critical => Get();
    public static string Level_High => Get();
    public static string Level_Medium => Get();
    public static string Level_Low => Get();
    public static string Level_Unknown => Get();

    public static string Badge_Critical => Get();
    public static string Badge_High => Get();
    public static string Badge_Medium => Get();
    public static string Badge_Low => Get();
    public static string Badge_Info => Get();

    public static string Age_JustNow => Get();
    public static string Age_Minutes => Get();
    public static string Age_Hours => Get();
    public static string Age_Days => Get();

    public static string Rec_Exploited => Get();
    public static string Rec_Critical => Get();
    public static string Rec_Patch => Get();
    public static string Rec_Workaround => Get();

    public static string Settings_Title => Get();
    public static string Settings_Refresh => Get();
    public static string Settings_Every => Get();
    public static string Settings_Minutes => Get();
    public static string Settings_Language => Get();
    public static string Settings_LanguageAuto => Get();
    public static string Settings_LanguageHint => Get();
    public static string Settings_Keywords => Get();
    public static string Settings_KeywordsHint => Get();
    public static string Settings_PluginHint => Get();
    public static string Settings_KindCustom => Get();
    public static string Settings_RemoveFeed => Get();
    public static string Settings_AddFeed => Get();
    public static string Settings_FeedNameTip => Get();
    public static string Settings_FeedHint => Get();
    public static string Settings_ErrorFeed => Get();
    public static string Settings_ErrorFeedExists => Get();
    public static string Settings_ErrorInterval => Get();

    public static string Error_Timeout => Get();
    public static string Error_EmptyResponse => Get();
    public static string Error_NoMsrcRelease => Get();

    public static string Kev_Exploited => Get();
    public static string Kev_Ransomware => Get();
    public static string Kev_ExploitExists => Get();
    public static string Kev_ActionDue => Get();
    public static string Kev_CatalogLink => Get();

    public static string Gh_UpdateDependencies => Get();
    public static string Gh_NoPatch => Get();

    public static string Msrc_Exploited => Get();
    public static string Msrc_Disclosed => Get();
    public static string Msrc_Assessment => Get();
    public static string Msrc_NoAction => Get();
    public static string Msrc_DeployUpdates => Get();

    public static string Nvd_VendorAdvisory => Get();
    public static string Nvd_ExploitReference => Get();
    public static string Nvd_RangeFrom => Get();

    public static string Rss_Exploited => Get();
    public static string Rss_PublicExploit => Get();
}
