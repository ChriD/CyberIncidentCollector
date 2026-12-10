using System.Text.Json;

namespace CyberIncidentCollector.Services;

/// <summary>Null-tolerant navigation for large, loosely structured JSON documents (NVD, MSRC CVRF).</summary>
public static class JsonExtensions
{
    public static JsonElement? Prop(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind != JsonValueKind.Null ? p : null;

    public static string? Str(this JsonElement e, string name) =>
        e.Prop(name) is { ValueKind: JsonValueKind.String } p ? p.GetString() : null;

    public static double? Num(this JsonElement e, string name) =>
        e.Prop(name) is { ValueKind: JsonValueKind.Number } p ? p.GetDouble() : null;

    public static IEnumerable<JsonElement> Arr(this JsonElement e, string name) =>
        e.Prop(name) is { ValueKind: JsonValueKind.Array } p ? p.EnumerateArray() : [];
}
