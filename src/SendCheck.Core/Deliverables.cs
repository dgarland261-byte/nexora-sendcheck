using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SendCheck.Core;

public enum ReportFormat { Html, Json, Pdf }

public static class Deliverables
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static Task ExportAsync(InspectionReport report, ReportFormat format, string destination,
        CancellationToken cancellationToken = default) =>
        WriteNewAsync(destination, async (stream, token) =>
        {
            switch (format)
            {
                case ReportFormat.Json:
                    await JsonSerializer.SerializeAsync(stream, new
                    {
                        schemaVersion = 1, report.Id, report.Created, report.Flagged, report.Duplicates,
                        report.Limited, report.ScanFindings,
                        files = report.Files.Select(f => new
                        {
                            source = f.RootIndex + 1, f.RelativePath, f.Size, f.Sha256, f.Coverage, f.Metadata, f.Findings
                        })
                    }, JsonOptions, token);
                    break;
                case ReportFormat.Html:
                    await HtmlAsync(report, stream, token);
                    break;
                case ReportFormat.Pdf:
                    await PdfAsync(report, stream, token);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(format));
            }
        }, cancellationToken);

    public static Task PackageAsync(InspectionReport report, string destination, CancellationToken cancellationToken = default) =>
        WriteNewAsync(destination, async (stream, token) =>
        {
            if (report.Files.Length == 0) throw new InvalidOperationException("There are no inspected files to package.");
            if (report.ScanFindings.Any(f => f.Title is "Link skipped" or "Folder could not be fully read" or "Item unavailable" or "Special file skipped"))
                throw new InvalidOperationException("Some selected items could not be inspected. Resolve the scan warnings before packaging.");
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true);
            var manifest = new List<object>();
            foreach (var file in report.Files)
            {
                token.ThrowIfCancellationRequested();
                if (file.Sha256 is null || !LinuxFileType.IsRegular(file.Path) || File.GetAttributes(file.Path).HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidOperationException($"Run a new inspection before packaging {file.Name}.");

                var parts = file.RelativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (parts.Any(part => part is "" or "." or ".." || part.EndsWith('.') || part.EndsWith(' ') ||
                    part.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c)) || IsWindowsDevice(part)))
                    throw new InvalidOperationException($"The name {file.Name} cannot be safely extracted on both platforms.");
                var entryName = $"files/source-{file.RootIndex + 1}/{string.Join('/', parts)}";
                if (!names.Add(entryName.Normalize(NormalizationForm.FormC)))
                    throw new InvalidOperationException("Some file names would collide on a case-insensitive system.");
                await using var input = new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
                if (input.Length != file.Size) throw Changed(file.Name);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var output = archive.CreateEntry(entryName, CompressionLevel.Fastest).Open())
                {
                    var buffer = new byte[65536];
                    int read;
                    while ((read = await input.ReadAsync(buffer, token)) > 0)
                    {
                        hash.AppendData(buffer, 0, read);
                        await output.WriteAsync(buffer.AsMemory(0, read), token);
                    }
                }
                if (!Convert.ToHexString(hash.GetHashAndReset()).Equals(file.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw Changed(file.Name);
                manifest.Add(new { path = entryName, file.Size, file.Sha256 });
            }
            await using var manifestStream = archive.CreateEntry("manifest.json").Open();
            await JsonSerializer.SerializeAsync(manifestStream, new { schemaVersion = 1, report.Id, files = manifest }, JsonOptions, token);
        }, cancellationToken);

    private static bool IsWindowsDevice(string name)
    {
        var stem = name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" ||
            stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "123456789¹²³".Contains(stem[3]);
    }

    private static InvalidOperationException Changed(string name) =>
        new($"{name} has changed since inspection. Run a new inspection before packaging.");

    private static Task WriteNewAsync(string destination, Func<Stream, CancellationToken, Task> write, CancellationToken token)
    {
        var fullPath = Path.GetFullPath(destination);
        return Task.Run(async () =>
        {
            if (File.Exists(fullPath)) throw new IOException("The destination already exists. Choose a new file name.");
            var temp = Path.Combine(Path.GetDirectoryName(fullPath)!, $".sendcheck-{Guid.NewGuid():N}.tmp");
            var created = false;
            try
            {
                await using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true))
                {
                    created = true;
                    await write(stream, token);
                }
                token.ThrowIfCancellationRequested();
                File.Move(temp, fullPath, overwrite: false);
                created = false;
            }
            finally
            {
                if (created) File.Delete(temp);
            }
        }, token);
    }

    private static async Task HtmlAsync(InspectionReport report, Stream stream, CancellationToken token)
    {
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), leaveOpen: true);
        await writer.WriteLineAsync("""
            <!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
            <title>SendCheck inspection</title><style>
            body{font:1rem system-ui;max-width:70rem;margin:2rem auto;padding:0 1rem;color:#182338;background:#f4f7fb;overflow-wrap:anywhere}
            article{background:white;padding:1rem 1.4rem;margin:1rem 0;border:1px solid #d5deeb;border-radius:.8rem}
            h2{font-size:1.2rem} dt{font-weight:bold} dd{margin:0 0 .5rem}
            </style><main><h1>SendCheck inspection</h1>
            """);
        foreach (var line in Summary(report))
            await writer.WriteLineAsync($"<p>{WebUtility.HtmlEncode(line)}</p>");
        foreach (var file in report.Files)
        {
            token.ThrowIfCancellationRequested();
            await writer.WriteLineAsync($"<article><h2>{WebUtility.HtmlEncode(FileHeading(file))}</h2>");
            foreach (var line in FileLines(file))
                await writer.WriteLineAsync($"<p>{WebUtility.HtmlEncode(line)}</p>");
            await writer.WriteLineAsync("</article>");
        }
        await writer.WriteLineAsync("</main></html>");
    }

    private static string FileHeading(InspectedFile file) => $"Source {file.RootIndex + 1} / {file.RelativePath}";

    private static IEnumerable<string> Summary(InspectionReport report)
    {
        yield return $"Inspection {report.Created:yyyy-MM-dd HH:mm} UTC";
        yield return $"{report.Files.Length} files | {report.Flagged} flagged | {report.Duplicates} duplicate copies | {report.Limited} with limited coverage";
        yield return "Review this report for file names, paths and metadata before sharing.";
        foreach (var finding in report.ScanFindings) yield return Describe(finding);
    }

    private static string Describe(Finding finding) => $"{finding.Severity}: {finding.Title}. {finding.Detail}";

    private static IEnumerable<string> FileLines(InspectedFile file)
    {
        yield return $"{file.Status} | Coverage: {file.Coverage} | {file.Size:N0} bytes";
        if (file.Sha256 is not null) yield return $"SHA-256: {file.Sha256}";
        foreach (var metadata in file.Metadata) yield return $"{metadata.Key}: {metadata.Value}";
        foreach (var finding in file.Findings) yield return Describe(finding);
    }

    // The standard Courier font is available in PDF readers. Escape unsupported characters visibly.
    private static IEnumerable<string> PdfLines(InspectionReport report)
    {
        IEnumerable<string> lines = Summary(report).Concat(report.Files.SelectMany(f =>
            new[] { "", FileHeading(f) }.Concat(FileLines(f))));
        foreach (var line in lines)
        {
            var ascii = string.Concat(line.EnumerateRunes().Select(r => r.Value is >= 32 and <= 126
                ? r.ToString() : r.Value is 9 or 10 or 13 ? " " : $"[U+{r.Value:X4}]"));
            for (var offset = 0; offset < Math.Max(ascii.Length, 1); offset += 89)
                yield return ascii.Substring(offset, Math.Min(89, ascii.Length - offset));
        }
    }

    private static async Task PdfAsync(InspectionReport report, Stream stream, CancellationToken token)
    {
        var offsets = new List<long> { 0, 0, 0 };
        var pages = new List<int>();
        Task Raw(string value) => stream.WriteAsync(Encoding.ASCII.GetBytes(value), token).AsTask();
        async Task Object(int id, string value)
        {
            while (offsets.Count <= id) offsets.Add(0);
            offsets[id] = stream.Position;
            await Raw($"{id} 0 obj\n{value}\nendobj\n");
        }

        await Raw("%PDF-1.4\n");
        await Object(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");
        foreach (var lines in PdfLines(report).Chunk(49))
        {
            token.ThrowIfCancellationRequested();
            var page = offsets.Count;
            pages.Add(page);
            var body = new StringBuilder($"BT /F1 12 Tf 42 754 Td (SendCheck inspection | Page {pages.Count}) Tj ET\n");
            body.Append("BT /F1 9 Tf 42 725 Td 13 TL\n");
            foreach (var line in lines)
                body.Append('(').Append(line.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)"))
                    .Append(") Tj T*\n");
            body.Append("ET\n");
            await Object(page, $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {page + 1} 0 R >>");
            await Object(page + 1, $"<< /Length {body.Length} >>\nstream\n{body}endstream");
        }
        await Object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        await Object(2, $"<< /Type /Pages /Count {pages.Count} /Kids [{string.Join(" ", pages.Select(p => $"{p} 0 R"))}] >>");
        var xref = stream.Position;
        await Raw($"xref\n0 {offsets.Count}\n0000000000 65535 f \n");
        foreach (var offset in offsets.Skip(1)) await Raw(FormattableString.Invariant($"{offset:0000000000} 00000 n \n"));
        await Raw($"trailer\n<< /Size {offsets.Count} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
    }
}
