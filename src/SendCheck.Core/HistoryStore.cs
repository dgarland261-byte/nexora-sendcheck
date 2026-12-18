using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace SendCheck.Core;

public sealed record HistoryEntry(Guid Id, DateTimeOffset Created, int Files, int Flagged)
{
    public override string ToString() => $"{Created.LocalDateTime:g}  •  {Files:N0} files  •  {Flagged:N0} flagged";
}

public sealed class HistoryStore(string databasePath)
{
    private SqliteConnection Open()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath, Pooling = false }.ToString());
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS inspections (
                    id TEXT PRIMARY KEY, created TEXT NOT NULL, files INTEGER NOT NULL,
                    flagged INTEGER NOT NULL, report TEXT NOT NULL
                );
                """;
            command.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public Task SaveAsync(InspectionReport report) => Task.Run(() =>
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO inspections VALUES ($id, $created, $files, $flagged, $report)";
        command.Parameters.AddWithValue("$id", report.Id.ToString());
        command.Parameters.AddWithValue("$created", report.Created.UtcDateTime.ToString("O"));
        command.Parameters.AddWithValue("$files", report.Files.Length);
        command.Parameters.AddWithValue("$flagged", report.Flagged);
        command.Parameters.AddWithValue("$report", JsonSerializer.Serialize(report));
        command.ExecuteNonQuery();
    });

    public Task<HistoryEntry[]> ListAsync() => Task.Run(() =>
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, created, files, flagged FROM inspections ORDER BY created DESC, id";
        using var reader = command.ExecuteReader();
        var entries = new List<HistoryEntry>();
        while (reader.Read())
            entries.Add(new(Guid.Parse(reader.GetString(0)), DateTimeOffset.Parse(reader.GetString(1),
                System.Globalization.CultureInfo.InvariantCulture), reader.GetInt32(2), reader.GetInt32(3)));
        return entries.ToArray();
    });

    public Task<InspectionReport?> LoadAsync(Guid id) => Task.Run(() =>
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT report FROM inspections WHERE id = $id";
        command.Parameters.AddWithValue("$id", id.ToString());
        return command.ExecuteScalar() is string json ? JsonSerializer.Deserialize<InspectionReport>(json) : null;
    });

    public Task DeleteAsync(Guid id) => Task.Run(() =>
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM inspections WHERE id = $id";
        command.Parameters.AddWithValue("$id", id.ToString());
        command.ExecuteNonQuery();
    });
}
