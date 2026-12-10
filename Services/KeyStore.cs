using System.Text.Json;

namespace CyberIncidentCollector.Services;

/// <summary>A persisted set of keys (JSON in the app data folder); entries expire after <paramref name="retention"/>.</summary>
public sealed class KeyStore(string fileName, TimeSpan retention)
{
    private readonly string _path = Path.Combine(AppPaths.DataDir, fileName);
    private Dictionary<string, DateTimeOffset>? _keys;

    private Dictionary<string, DateTimeOffset> Keys => _keys ??= Load();

    public int Count => Keys.Count;
    public bool Contains(string key) => Keys.ContainsKey(key);
    public bool Add(string key) => Keys.TryAdd(key, DateTimeOffset.Now);
    public bool Remove(string key) => Keys.Remove(key);

    public void Save()
    {
        var now = DateTimeOffset.Now;
        foreach (var expired in Keys.Where(kv => now - kv.Value > retention).Select(kv => kv.Key).ToList())
            Keys.Remove(expired);

        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            File.WriteAllText(_path, JsonSerializer.Serialize(Keys, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not fatal: the state is kept in memory and written again on the next change
        }
    }

    private Dictionary<string, DateTimeOffset> Load()
    {
        try
        {
            return File.Exists(_path)
                ? JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(File.ReadAllText(_path)) ?? []
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }
}
