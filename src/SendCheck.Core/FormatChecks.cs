using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using UglyToad.PdfPig;

namespace SendCheck.Core;

internal static class FormatChecks
{
    private const int TextLimit = 2 * 1024 * 1024;
    private const int PackageLimit = 32 * 1024 * 1024;
    private static readonly TimeSpan PatternTimeout = TimeSpan.FromMilliseconds(500);
    private static readonly Regex Secrets = new(
        @"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:api[_ -]?key|password|secret|token)\s*[:=]\s*[""']?[\w/+.-]{8,}",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, PatternTimeout);
    private static readonly Regex Contacts = new(
        @"[A-Z0-9._%+\-]{1,64}@[A-Z0-9.\-]{1,255}\.[A-Z]{2,24}",
        RegexOptions.IgnoreCase, PatternTimeout);
    private static readonly Regex Card = new(@"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", RegexOptions.None, PatternTimeout);
    private static readonly Regex MarkdownAsset = new(@"!\[[^\]\r\n]*\]\(\s*<?([^>\s)]+)>?", RegexOptions.None, PatternTimeout);
    private static readonly XNamespace Word = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    private static readonly XNamespace Drawing = "http://schemas.openxmlformats.org/drawingml/2006/main";

    private static readonly HashSet<string> GenericFonts = new(StringComparer.OrdinalIgnoreCase)
    { "serif", "sans-serif", "monospace", "cursive", "fantasy", "system-ui", "inherit" };

    public static Coverage Inspect(Stream stream, string path, Dictionary<string, string> metadata,
        List<Finding> findings, InspectionOptions options, IReadOnlySet<string>? fonts, CancellationToken token)
    {
        var extension = Path.GetExtension(path).ToLowerInvariant();
        metadata["Extension"] = extension.Length == 0 ? "None" : extension;
        switch (extension)
        {
            case ".txt": case ".csv": case ".log": case ".md": case ".json": case ".svg":
            case ".env": case ".ini": case ".yaml": case ".yml": case ".pem": case ".key":
                return ReadText(stream, path, extension, metadata, findings, options, fonts, token);
            case ".docx": case ".xlsx": case ".pptx": case ".zip":
                return ReadPackage(stream, path, extension, metadata, findings, options, fonts, token);
            case ".pdf":
                if (stream.Length > PackageLimit) return Limited(findings, "PDF parsing is limited to files up to 32 MiB.");
                using (var document = PdfDocument.Open(stream))
                {
                    metadata["Format"] = "PDF";
                    metadata["Pages"] = document.NumberOfPages.ToString();
                    AddMetadata(metadata, "Title", document.Information.Title);
                    AddMetadata(metadata, "Author", document.Information.Author);
                    AddMetadata(metadata, "Creator", document.Information.Creator);
                    foreach (var page in document.GetPages())
                    {
                        token.ThrowIfCancellationRequested();
                        if (options.ScanSensitive) Sensitive(page.Text[..Math.Min(page.Text.Length, TextLimit)], findings);
                    }
                    if (options.ScanSensitive) Sensitive(string.Join('\n', metadata.Values), findings);
                }
                return Limited(findings, "PDF checks parse pages, metadata and extractable text. Images, fonts and linked assets are outside PDF coverage.");
            case ".png": return Signature(stream, findings, [137, 80, 78, 71, 13, 10, 26, 10], "PNG");
            case ".jpg": case ".jpeg": return Signature(stream, findings, [255, 216, 255], "JPEG");
            case ".gif": return Signature(stream, findings, "GIF8"u8, "GIF");
            case ".pfx": case ".p12": case ".kdbx":
                findings.Add(new(Severity.Warning, "Credential container", "This file type can store private keys or passwords. Verify it is intended for the recipient."));
                break;
            case ".exe": case ".msi": case ".bat": case ".cmd": case ".sh": case ".ps1":
                findings.Add(new(Severity.Warning, "Executable or script", "Recipients may be unable to open this file or see a security prompt. Share it only if expected."));
                break;
        }
        findings.Add(new(Severity.Info, "Basic checks only", "Readability and a content hash were checked. This format has no content inspector."));
        return Coverage.Basic;
    }

    private static Coverage Signature(Stream stream, List<Finding> findings, ReadOnlySpan<byte> expected, string format)
    {
        Span<byte> actual = stackalloc byte[expected.Length];
        if (stream.ReadAtLeast(actual, actual.Length, throwOnEndOfStream: false) != actual.Length || !actual.SequenceEqual(expected))
            findings.Add(new(Severity.Error, "File type does not match", $"The file does not start with the expected {format} signature."));
        return Limited(findings, "Image signature was checked. Image data and metadata were not decoded.");
    }

    private static Coverage ReadText(Stream stream, string path, string extension, Dictionary<string, string> metadata,
        List<Finding> findings, InspectionOptions options, IReadOnlySet<string>? fonts, CancellationToken token)
    {
        if (stream.Length > TextLimit && extension is ".svg" or ".json")
            return Limited(findings, "Structured text parsing is limited to files up to 2 MiB.");
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), true, leaveOpen: true);
        var buffer = new char[Math.Min(TextLimit, (int)Math.Min(stream.Length, int.MaxValue))];
        var read = reader.ReadBlock(buffer);
        var text = new string(buffer, 0, read);
        token.ThrowIfCancellationRequested();
        metadata["Encoding"] = reader.CurrentEncoding.WebName;
        if (options.ScanSensitive) Sensitive(text, findings);
        if (extension == ".json")
        {
            using var json = System.Text.Json.JsonDocument.Parse(text);
        }
        if (extension == ".md")
        {
            foreach (Match match in MarkdownAsset.Matches(text))
            {
                token.ThrowIfCancellationRequested();
                CheckLocal(path, match.Groups[1].Value, findings);
            }
        }
        if (extension == ".svg")
        {
            using var memory = new MemoryStream(Encoding.UTF8.GetBytes(text));
            var document = ReadXml(memory, 2 * TextLimit);
            if (document.Root?.Name.LocalName != "svg")
                throw new InvalidDataException("Expected SVG root.");
            foreach (var element in document.Descendants())
            {
                token.ThrowIfCancellationRequested();
                if (element.Name.LocalName is "image" or "use")
                    foreach (var link in element.Attributes().Where(a => a.Name.LocalName == "href"))
                        CheckLocal(path, link.Value, findings);
                foreach (var family in (element.Attribute("font-family")?.Value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    CheckFont(family.Trim('\'', '"'), fonts, findings);
            }
            return Limited(findings, "SVG checks cover direct image and reuse links and explicit font-family attributes. CSS and rendered output are outside coverage.");
        }
        return reader.EndOfStream ? Coverage.Content : Limited(findings, "Only the first 2 million characters were checked.");
    }

    private static Coverage ReadPackage(Stream stream, string path, string extension, Dictionary<string, string> metadata,
        List<Finding> findings, InspectionOptions options, IReadOnlySet<string>? fonts, CancellationToken token)
    {
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        var entries = archive.Entries;
        metadata["Archive entries"] = entries.Count.ToString();
        if (entries.Count > 10000)
            return Limited(findings, "This archive exceeds the 10,000-entry content inspection limit.");
        var names = entries.Select(e => e.FullName).ToHashSet(StringComparer.Ordinal);
        if (extension == ".zip")
        {
            var buffer = new byte[65536];
            long inspected = 0;
            foreach (var entry in entries)
            {
                using var data = entry.Open();
                long length = 0;
                var crc = uint.MaxValue;
                int read;
                while ((read = data.Read(buffer)) != 0)
                {
                    token.ThrowIfCancellationRequested();
                    length += read;
                    inspected += read;
                    if (inspected > PackageLimit)
                        return Limited(findings, "Archive data checks are limited to 32 MiB of expanded data.");
                    for (var i = 0; i < read; i++)
                        crc = CrcTable[(crc ^ buffer[i]) & 255] ^ (crc >> 8);
                }
                if (length != entry.Length || ~crc != entry.Crc32)
                    Add(findings, Severity.Error, "Archive entry is damaged", entry.FullName);
            }
            return Limited(findings, "ZIP entries were read and checked against their checksums. Files inside the archive were not inspected as documents.");
        }

        var main = extension switch { ".docx" => "word/document.xml", ".xlsx" => "xl/workbook.xml", _ => "ppt/presentation.xml" };
        if (!names.Contains("[Content_Types].xml") || !names.Contains(main))
        {
            findings.Add(new(Severity.Error, "Document parts missing", "The archive does not contain the expected parts for this Office format."));
            return Coverage.Basic;
        }

        long remaining = PackageLimit;
        foreach (var entry in entries.Where(e => e.FullName.EndsWith(".xml", StringComparison.Ordinal)
                                                  || e.FullName.EndsWith(".rels", StringComparison.Ordinal)))
        {
            token.ThrowIfCancellationRequested();
            if (entry.Length > TextLimit || entry.Length > remaining)
            {
                Add(findings, Severity.Info, "Some document content was skipped", "Office XML inspection is limited to 2 MiB per part and 32 MiB in total.");
                continue;
            }
            remaining -= entry.Length;
            using var data = entry.Open();
            var xml = ReadXml(data, TextLimit);
            if (entry.FullName == "docProps/core.xml")
                foreach (var element in xml.Root?.Elements() ?? Enumerable.Empty<XElement>())
                    if (element.Name.LocalName is "title" or "creator" or "lastModifiedBy" or "subject" or "created" or "modified")
                        AddMetadata(metadata, element.Name.LocalName, element.Value);

            if (entry.FullName.EndsWith(".rels", StringComparison.Ordinal))
            {
                foreach (var relation in xml.Root?.Elements() ?? Enumerable.Empty<XElement>())
                {
                    token.ThrowIfCancellationRequested();
                    if (relation.Attribute("Target")?.Value is not { Length: > 0 } target) continue;
                    if (relation.Attribute("TargetMode")?.Value == "External")
                    {
                        var type = relation.Attribute("Type")?.Value ?? "";
                        if (!type.EndsWith("/hyperlink", StringComparison.OrdinalIgnoreCase))
                            CheckLocal(path, target, findings);
                        continue;
                    }

                    var separator = entry.FullName.LastIndexOf("_rels/", StringComparison.Ordinal);
                    var folder = separator < 0 ? "" : entry.FullName[..separator];
                    var baseUri = new Uri("https://package.invalid/" + folder);
                    if (!Uri.TryCreate(baseUri, target, out var part) || part.Host != baseUri.Host ||
                        !names.Contains(Uri.UnescapeDataString(part.AbsolutePath.TrimStart('/'))))
                        Add(findings, Severity.Error, "Document part missing", $"An Office relationship points to a missing part: {DisplayTarget(target)}");
                }
            }
            else
            {
                if (options.ScanSensitive && xml.Root is { } root)
                {
                    Sensitive(root.Value, findings);
                    foreach (var value in root.Descendants().Where(e => !e.HasElements).Select(e => e.Value))
                        Sensitive(value, findings, checkCards: false);
                }
                foreach (var font in xml.Descendants(Word + "rFonts"))
                    foreach (var name in font.Attributes().Where(a => a.Name.Namespace == Word && a.Name.LocalName is "ascii" or "hAnsi" or "eastAsia" or "cs"))
                        CheckFont(name.Value, fonts, findings);
                foreach (var font in xml.Descendants().Where(e => e.Name.Namespace == Drawing && e.Name.LocalName is "latin" or "ea" or "cs"))
                    if (font.Attribute("typeface") is { } typeface) CheckFont(typeface.Value, fonts, findings);
                if (entry.FullName == "xl/styles.xml")
                    foreach (var font in xml.Descendants().Where(e => e.Name.LocalName == "name" && e.Parent?.Name.LocalName == "font"))
                        if (font.Attribute("val") is { } name) CheckFont(name.Value, fonts, findings);
            }
        }
        if (options.ScanSensitive)
            Sensitive(string.Join('\n', metadata.Values), findings);
        if (metadata.Keys.Any(key => key is "creator" or "lastModifiedBy"))
            Add(findings, Severity.Info, "Personal metadata present", "Review the document author and editor fields before sharing.");
        return Limited(findings, "Office checks cover XML, relationships, selected metadata and explicit font references. Embedded content, themes and rendering may require review in Office.");
    }

    private static XDocument ReadXml(Stream stream, int maxCharacters)
    {
        using var reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = maxCharacters
        });
        return XDocument.Load(reader);
    }

    private static void CheckLocal(string document, string target, List<Finding> findings)
    {
        if (target.StartsWith('#') || target.StartsWith("data:", StringComparison.OrdinalIgnoreCase)) return;
        var local = Uri.UnescapeDataString(target.Split('#', '?')[0]);
        if (local.Length == 0) return;
        if (Path.IsPathRooted(local) || local.Contains(':') || local.StartsWith('\\') ||
            Uri.TryCreate(target, UriKind.Absolute, out _))
        {
            Add(findings, Severity.Warning, "External asset needs review", "An absolute or remote asset reference was not accessed. Check that recipients can reach it.");
            return;
        }
        var parent = Path.GetDirectoryName(document)!;
        var resolved = Path.GetFullPath(Path.Combine(parent, local.Replace('\\', Path.DirectorySeparatorChar)));
        if (!File.Exists(resolved))
            Add(findings, Severity.Warning, "Linked asset missing", $"Could not find {DisplayTarget(local)} relative to this document.");
    }

    private static string DisplayTarget(string target) =>
        new(target.Where(c => !char.IsControl(c)).Take(180).ToArray());

    private static void CheckFont(string name, IReadOnlySet<string>? fonts, List<Finding> findings)
    {
        if (name.Length == 0 || name.StartsWith('+') || GenericFonts.Contains(name)) return;
        if (fonts is null || fonts.Count == 0)
            Add(findings, Severity.Info, "Font availability unverified", "Installed fonts could not be listed.");
        else if (!fonts.Contains(name))
            Add(findings, Severity.Warning, "Font may be unavailable", $"The explicitly referenced font {name[..Math.Min(name.Length, 150)]} was not found on this computer.");
    }

    private static void Sensitive(string text, List<Finding> findings, bool checkCards = true)
    {
        if (Secrets.IsMatch(text))
            Add(findings, Severity.Warning, "Possible credential", "A private-key marker or credential-like assignment was found. Review the source before sharing.");
        if (Contacts.IsMatch(text))
            Add(findings, Severity.Warning, "Possible personal contact information", "An email-like value was found. Review the source before sharing.");
        if (checkCards && Card.Matches(text).Any(m => LooksLikeCard(m.Value)))
            Add(findings, Severity.Warning, "Possible payment card number", "A number resembling a payment card was found. Review the source before sharing.");
    }

    private static bool LooksLikeCard(string text)
    {
        var digits = text.Where(char.IsAsciiDigit).Select(c => c - '0').Reverse().ToArray();
        if (digits.Length is < 13 or > 19 || digits.All(d => d == digits[0])) return false;
        return digits.Select((d, i) => i % 2 == 0 ? d : d * 2 > 9 ? d * 2 - 9 : d * 2).Sum() % 10 == 0;
    }

    private static void AddMetadata(Dictionary<string, string> metadata, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value)) metadata[key] = value[..Math.Min(value.Length, 512)];
    }

    private static void Add(List<Finding> findings, Severity severity, string title, string detail)
    {
        if (findings.Count >= 100)
        {
            if (findings.Count == 100)
                findings.Add(new(Severity.Info, "Additional findings omitted", "This file reached the display limit of 100 findings."));
            return;
        }
        var item = new Finding(severity, title, detail);
        if (!findings.Contains(item)) findings.Add(item);
    }

    private static Coverage Limited(List<Finding> findings, string detail)
    {
        findings.Add(new(Severity.Info, "Limited format coverage", detail));
        return Coverage.Partial;
    }

    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(index =>
    {
        var value = (uint)index;
        for (var bit = 0; bit < 8; bit++)
            value = (value & 1) != 0 ? 0xEDB88320u ^ (value >> 1) : value >> 1;
        return value;
    }).ToArray();
}
