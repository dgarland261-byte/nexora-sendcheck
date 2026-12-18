using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace SendCheck.Core;

public sealed class Inspector(IReadOnlySet<string>? installedFonts = null)
{
    private sealed record Candidate(string Path, int RootIndex, string RelativePath);

    public Task<InspectionReport> ScanAsync(IEnumerable<Selection> selections, InspectionOptions options,
        IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        var sources = selections.ToArray();
        return Task.Run(async () =>
        {
            var files = new ConcurrentBag<InspectedFile>();
            var notes = new List<Finding>();
            if (!options.ScanSensitive)
                notes.Add(new(Severity.Info, "Sensitive content check disabled", "Content was not checked for common sensitive patterns."));
            var count = 0;
            await Parallel.ForEachAsync(Discover(sources, notes, cancellationToken), new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Clamp(options.Workers, 1, 16),
                CancellationToken = cancellationToken
            }, async (item, token) =>
            {
                files.Add(await InspectAsync(item, options, token));
                var completed = Interlocked.Increment(ref count);
                if (completed % 32 == 0) progress?.Report(completed);
            });
            var ordered = files.OrderBy(f => f.RootIndex).ThenBy(f => f.RelativePath, StringComparer.Ordinal).ToArray();
            foreach (var group in ordered.Where(f => f.Sha256 != null).GroupBy(f => (f.Size, f.Sha256)).Where(g => g.Count() > 1))
            {
                var first = group.First();
                foreach (var file in group)
                    file.Findings.Add(new(Severity.Warning, "Duplicate content", file == first
                        ? $"Identical bytes found in {group.Count()} files in this inspection."
                        : $"Matches {first.Name}. Both copies remain in the inspection."));
            }
            cancellationToken.ThrowIfCancellationRequested();
            return new InspectionReport(Guid.NewGuid(), DateTimeOffset.UtcNow, sources, ordered, notes.ToArray());
        }, cancellationToken);
    }

    private static IEnumerable<Candidate> Discover(Selection[] sources, List<Finding> notes, CancellationToken token)
    {
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        for (var index = 0; index < sources.Length; index++)
        {
            var source = sources[index];
            var root = Path.GetFullPath(source.Path);
            var pending = new Stack<string>();
            pending.Push(root);
            while (pending.TryPop(out var path))
            {
                token.ThrowIfCancellationRequested();
                FileAttributes attributes;
                try { attributes = File.GetAttributes(path); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    notes.Add(new(Severity.Error, "Item unavailable", path));
                    continue;
                }
                if (attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    notes.Add(new(Severity.Warning, "Link skipped", path));
                    continue;
                }
                if (!attributes.HasFlag(FileAttributes.Directory))
                {
                    if (!LinuxFileType.IsRegular(path))
                    {
                        notes.Add(new(Severity.Warning, "Special file skipped", path));
                        continue;
                    }
                    if (seen.Add(path))
                        yield return new(path, index, source.IsFolder && path != root ? Path.GetRelativePath(root, path) : Path.GetFileName(path));
                    continue;
                }
                try
                {
                    foreach (var child in Directory.EnumerateFileSystemEntries(path))
                    {
                        token.ThrowIfCancellationRequested();
                        pending.Push(child);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    notes.Add(new(Severity.Error, "Folder could not be fully read", path));
                }
            }
        }
    }

    private async Task<InspectedFile> InspectAsync(Candidate item, InspectionOptions options, CancellationToken token)
    {
        var findings = new List<Finding>();
        var metadata = new Dictionary<string, string>();
        long size = 0;
        string? hash = null;
        var coverage = Coverage.Basic;
        try
        {
            var before = File.GetLastWriteTimeUtc(item.Path);
            await using var stream = new FileStream(item.Path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            size = stream.Length;
            metadata["Last modified (UTC)"] = before.ToString("u");
            hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, token)).ToLowerInvariant();
            if (size == 0)
                findings.Add(new(Severity.Warning, "Empty file", "This file contains zero bytes."));
            stream.Position = 0;
            try { coverage = FormatChecks.Inspect(stream, item.Path, metadata, findings, options, installedFonts, token); }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                findings.Add(new(Severity.Error, "Format could not be inspected", "The file may be damaged, encrypted, or use a format variant SendCheck cannot read."));
            }
            if (stream.Length != size || File.GetLastWriteTimeUtc(item.Path) != before)
            {
                hash = null;
                findings.Add(new(Severity.Error, "File changed during inspection", "Run a new inspection after the file has finished changing."));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            hash = null;
            findings.Add(new(Severity.Error, "File could not be read", "Check that the file exists and that you have permission to open it."));
        }
        return new(item.Path, item.RootIndex, item.RelativePath, size, hash, coverage, metadata, findings);
    }
}
