using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SendCheck.Core;
using UglyToad.PdfPig;
using Xunit;

namespace SendCheck.Tests;

public sealed class InspectionTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sendcheck-test-").FullName;
    private string PathFor(string name) => Path.Combine(_root, name);

    private string Write(string name, string contents)
    {
        var path = PathFor(name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, contents);
        return path;
    }

    private Task<InspectionReport> Scan(params string[] paths) => new Inspector(
        new HashSet<string>(["Inter"], StringComparer.OrdinalIgnoreCase)).ScanAsync(
        paths.Select(p => new Selection(p, Directory.Exists(p))), new());

    [Fact]
    public async Task Hashes_identical_bytes_and_deduplicates_overlapping_paths()
    {
        var one = Write("a.txt", "same");
        Write("nested/b.txt", "same");
        Write("c.txt", "diff");
        var report = await Scan(_root, one);

        Assert.Equal(3, report.Files.Length);
        Assert.Equal(2, report.Duplicates);
        var hash = Convert.ToHexString(SHA256.HashData("same"u8)).ToLowerInvariant();
        Assert.Equal(2, report.Files.Count(f => f.Sha256 == hash));
        Assert.Equal("same", File.ReadAllText(one));
    }

    [Fact]
    public async Task Detects_patterns_without_copying_their_values()
    {
        var path = Write("notes.txt", "Contact demo@example.org\npassword=localtest\nCard: 4111 1111 1111 1111");
        var report = await Scan(path);
        var file = Assert.Single(report.Files);
        Assert.Equal(Coverage.Content, file.Coverage);
        Assert.Contains(file.Findings, f => f.Title == "Possible credential");
        Assert.Contains(file.Findings, f => f.Title == "Possible personal contact information");
        Assert.Contains(file.Findings, f => f.Title == "Possible payment card number");
        Assert.DoesNotContain("demo@example.org", JsonSerializer.Serialize(report));

        var disabled = await new Inspector().ScanAsync([new(path, false)], new(ScanSensitive: false));
        Assert.Empty(disabled.Files[0].Findings);
        Assert.Contains(disabled.ScanFindings, f => f.Title == "Sensitive content check disabled");
    }

    [Fact]
    public async Task Detects_invalid_images_and_marks_unsupported_types()
    {
        var png = Write("invalid.png", "not a png");
        var other = Write("empty.unknown", "");
        var report = await Scan(png, other);
        Assert.Contains(report.Files[0].Findings, f => f.Title == "File type does not match" && f.Severity == Severity.Error);
        Assert.Equal(Coverage.Basic, report.Files[1].Coverage);
        Assert.Contains(report.Files[1].Findings, f => f.Title == "Empty file");
    }

    [Fact]
    public async Task Checks_relative_assets_and_svg_font_references()
    {
        Write("assets/present.png", "fixture");
        var markdown = Write("brief.md", "![present](assets/present.png)\n![missing](assets/missing.png)\n![remote](https://example.invalid/sample.png)");
        var svg = Write("graphic.svg", """
            <svg xmlns="http://www.w3.org/2000/svg"><text font-family="Inter">Yes</text>
            <text font-family="Test Missing Family">No</text></svg>
            """);
        var report = await Scan(markdown, svg);
        Assert.Single(report.Files[0].Findings, f => f.Title == "Linked asset missing");
        Assert.Contains(report.Files[0].Findings, f => f.Title == "External asset needs review");
        Assert.Single(report.Files[1].Findings, f => f.Title == "Font may be unavailable");
    }

    [Fact]
    public async Task Inspects_office_metadata_and_relationships()
    {
        var path = PathFor("sample.docx");
        using (var archive = ZipFile.Open(path, ZipArchiveMode.Create))
        {
            AddEntry(archive, "[Content_Types].xml", "<Types/>");
            AddEntry(archive, "word/document.xml", """
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                    <w:body><w:rFonts w:ascii="Missing Example"/><w:t>name@example.org</w:t></w:body>
                </w:document>
                """);
            AddEntry(archive, "word/_rels/document.xml.rels", """
                <Relationships><Relationship Target="media/absent.png"/>
                    <Relationship Type="example/image" TargetMode="External" Target="nearby.png"/>
                </Relationships>
                """);
            AddEntry(archive, "docProps/core.xml", "<core><creator>Example Person</creator></core>");
        }
        var file = Assert.Single((await Scan(path)).Files);
        Assert.Equal("Example Person", file.Metadata["creator"]);
        Assert.Contains(file.Findings, f => f.Title == "Document part missing");
        Assert.Contains(file.Findings, f => f.Title == "Linked asset missing");
        Assert.Contains(file.Findings, f => f.Title == "Font may be unavailable");
        Assert.Contains(file.Findings, f => f.Title == "Possible personal contact information");
    }

    [Fact]
    public async Task Detects_corrupted_zip_crc()
    {
        var path = PathFor("sample.zip");
        using (var archive = ZipFile.Open(path, ZipArchiveMode.Create))
            AddEntry(archive, "example.txt", "known-content");
        var bytes = File.ReadAllBytes(path);
        var central = bytes.AsSpan().IndexOf("PK\x01\x02"u8);
        Assert.True(central >= 0);
        bytes[central + 16] ^= 1;
        File.WriteAllBytes(path, bytes);
        var file = Assert.Single((await Scan(path)).Files);
        Assert.Contains(file.Findings, f => f.Title == "Archive entry is damaged");
    }

    [Fact]
    public async Task Cancellation_aborts_scan()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new Inspector().ScanAsync([new(_root, true)], new(), cancellationToken: cts.Token));
    }

    [Fact]
    public async Task Links_are_reported_and_skipped_on_linux()
    {
        if (!OperatingSystem.IsLinux()) return;
        var path = Write("real.txt", "test");
        File.CreateSymbolicLink(PathFor("link.txt"), path);
        var report = await Scan(_root);
        Assert.Single(report.Files);
        Assert.Contains(report.ScanFindings, f => f.Title == "Link skipped");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Deliverables.PackageAsync(report, PathFor("skipped.zip")));
    }

    [Fact]
    public async Task History_round_trips_and_deletes_reports()
    {
        var report = await Scan(Write("a.txt", "notes"));
        var history = new HistoryStore(PathFor("data/history.db"));
        await history.SaveAsync(report);
        var entry = Assert.Single(await history.ListAsync());
        Assert.Equal(report.Id, entry.Id);
        var loaded = Assert.IsType<InspectionReport>(await history.LoadAsync(report.Id));
        Assert.Equal(report.Files[0].Sha256, loaded.Files[0].Sha256);
        await history.DeleteAsync(report.Id);
        Assert.Empty(await history.ListAsync());
        Assert.Null(await history.LoadAsync(report.Id));
    }

    [Fact]
    public async Task Exports_readable_reports_and_never_overwrites_files()
    {
        var source = Write("a & b.txt", "notes");
        var report = await Scan(source);
        var html = PathFor("report.html");
        var json = PathFor("report.json");
        var pdf = PathFor("report.pdf");
        await Deliverables.ExportAsync(report, ReportFormat.Html, html);
        Assert.Contains("a &amp; b.txt", File.ReadAllText(html));
        await Deliverables.ExportAsync(report, ReportFormat.Json, json);
        using var parsed = JsonDocument.Parse(File.ReadAllText(json));
        Assert.Equal(1, parsed.RootElement.GetProperty("schemaVersion").GetInt32());
        Assert.Equal("a & b.txt", parsed.RootElement.GetProperty("files")[0].GetProperty("RelativePath").GetString());
        await Deliverables.ExportAsync(report, ReportFormat.Pdf, pdf);
        using var document = PdfDocument.Open(pdf);
        Assert.Contains("a & b.txt", document.GetPage(1).Text);
        var scannedPdf = Assert.Single((await Scan(pdf)).Files);
        Assert.Equal("1", scannedPdf.Metadata["Pages"]);
        Assert.DoesNotContain(scannedPdf.Findings, f => f.Severity == Severity.Error);
        await Assert.ThrowsAsync<IOException>(() => Deliverables.ExportAsync(report, ReportFormat.Json, source));
        Assert.Equal("notes", File.ReadAllText(source));
    }

    [Fact]
    public async Task Package_keeps_duplicates_and_fails_atomically_for_changed_files()
    {
        var source = Write("sub/a.txt", "identical");
        Write("sub/b.txt", "identical");
        var report = await Scan(_root);
        var zip = PathFor("package.zip");
        await Deliverables.PackageAsync(report, zip);
        using (var archive = ZipFile.OpenRead(zip))
        {
            Assert.Equal(new[] { "files/source-1/sub/a.txt", "files/source-1/sub/b.txt", "manifest.json" },
                archive.Entries.Select(e => e.FullName));
            using var reader = new StreamReader(archive.Entries[0].Open(), Encoding.UTF8);
            Assert.Equal("identical", await reader.ReadToEndAsync());
        }
        File.WriteAllText(source, "different");
        var failed = PathFor("changed.zip");
        await Assert.ThrowsAsync<InvalidOperationException>(() => Deliverables.PackageAsync(report, failed));
        Assert.False(File.Exists(failed));
        Assert.Empty(Directory.GetFiles(_root, ".sendcheck-*.tmp"));
    }

    private static void AddEntry(ZipArchive archive, string name, string text)
    {
        using var writer = new StreamWriter(archive.CreateEntry(name, CompressionLevel.NoCompression).Open());
        writer.Write(text);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
