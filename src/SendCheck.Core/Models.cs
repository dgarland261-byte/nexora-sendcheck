namespace SendCheck.Core;

public enum Severity { Info, Warning, Error }
public enum Coverage { Basic, Partial, Content }

public sealed record Finding(Severity Severity, string Title, string Detail);
public sealed record Selection(string Path, bool IsFolder)
{
    public override string ToString() => Path;
}
public sealed record InspectedFile(string Path, int RootIndex, string RelativePath, long Size, string? Sha256,
    Coverage Coverage, Dictionary<string, string> Metadata, List<Finding> Findings)
{
    public string Name => System.IO.Path.GetFileName(Path);
    public string Status => Findings.Any(f => f.Severity == Severity.Error) ? "Needs attention"
        : Findings.Any(f => f.Severity == Severity.Warning) ? "Review"
        : Coverage == Coverage.Basic ? "Basic checks only" : "No warnings";
}
public sealed record InspectionReport(Guid Id, DateTimeOffset Created, Selection[] Sources,
    InspectedFile[] Files, Finding[] ScanFindings)
{
    public int Flagged => Files.Count(f => f.Findings.Any(x => x.Severity != Severity.Info));
    public int Duplicates => Files.Count(f => f.Findings.Any(x => x.Title == "Duplicate content"));
    public int Limited => Files.Count(f => f.Coverage != Coverage.Content);
}
public sealed record InspectionOptions(bool ScanSensitive = true, int Workers = 4);
