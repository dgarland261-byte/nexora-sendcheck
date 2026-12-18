using System.Collections.ObjectModel;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using SendCheck.Core;

namespace SendCheck.Desktop;

public sealed partial class MainWindow : Window
{
    private sealed record Preferences(bool CheckSensitive = true, bool SaveHistory = true, int Workers = 4);

    private readonly string _data = ResolveDataDirectory();
    private readonly ObservableCollection<Selection> _sources = [];
    private readonly HistoryStore _history;
    private readonly Dictionary<string, (Control Page, Button Nav)> _pages;
    private InspectionReport? _report;
    private HistoryEntry? _lastInspection;
    private CancellationTokenSource? _operation;
    private string _page = "dashboard";

    private static string ResolveDataDirectory()
    {
        var configured = OperatingSystem.IsLinux() ? Environment.GetEnvironmentVariable("XDG_DATA_HOME") : null;
        var directory = configured is not null && Path.IsPathFullyQualified(configured)
            ? configured
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        if (!Path.IsPathFullyQualified(directory) && OperatingSystem.IsLinux())
            directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile,
                Environment.SpecialFolderOption.DoNotVerify), ".local", "share");
        if (!Path.IsPathFullyQualified(directory))
            throw new InvalidOperationException("A per-user application data directory could not be resolved.");
        return Path.Combine(directory, "NEXORA", "SendCheck");
    }

    public MainWindow()
    {
        InitializeComponent();
        _history = new(Path.Combine(_data, "history.db"));
        _pages = new()
        {
            ["dashboard"] = (DashboardPage, DashboardNav),
            ["new"] = (NewPage, NewNav),
            ["results"] = (ResultsPage, ResultsNav),
            ["reports"] = (ReportsPage, ReportsNav),
            ["settings"] = (SettingsPage, SettingsNav)
        };
        SourcesList.ItemsSource = _sources;
        StoragePath.Text = _data;
        Opened += async (_, _) =>
        {
            await LoadSettingsAsync();
            await RefreshHistoryAsync();
        };
        Closing += (_, e) =>
        {
            if (_operation is null) return;
            e.Cancel = true;
            CancelOperation(null, new RoutedEventArgs());
        };
    }

    private void Navigate(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string page }) ShowPage(page);
    }

    private void ShowPage(string page)
    {
        _page = page;
        foreach (var (name, (panel, nav)) in _pages)
        {
            panel.IsVisible = name == page;
            if (name == page) nav.Classes.Add("active");
            else nav.Classes.Remove("active");
        }
        UpdateAvailability();
    }

    private async void AddFiles(object? sender, RoutedEventArgs e) =>
        await PickAsync(async () => await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose files to inspect", AllowMultiple = true
        }), false);

    private async void AddFolders(object? sender, RoutedEventArgs e) =>
        await PickAsync(async () => await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose folders to inspect", AllowMultiple = true
        }), true);

    private async Task PickAsync(Func<Task<IEnumerable<IStorageItem>>> pick, bool folder)
    {
        try
        {
            var items = await pick();
            var unsupported = 0;
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            foreach (var item in items)
            {
                if (item.TryGetLocalPath() is not { } path)
                {
                    unsupported++;
                    continue;
                }
                path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
                if (!_sources.Any(s => string.Equals(s.Path, path, comparison))) _sources.Add(new(path, folder));
            }
            StatusLine.Text = unsupported > 0
                ? $"{unsupported} location(s) could not be opened as local paths. Save a local copy and select it."
                : $"{_sources.Count:N0} item(s) selected.";
            UpdateAvailability();
        }
        catch (Exception ex) { ShowFailure("Selection could not be opened", ex); }
    }

    private void RemoveSource(object? sender, RoutedEventArgs e)
    {
        if (SourcesList.SelectedItem is Selection item) _sources.Remove(item);
        UpdateAvailability();
    }

    private void SourceChanged(object? sender, SelectionChangedEventArgs e) => UpdateAvailability();

    private void UpdateAvailability()
    {
        var busy = _operation is not null;
        var scanningPage = _page == "new" && ScanProgress.IsVisible;
        StartButton.IsEnabled = !busy && _sources.Count > 0;
        RemoveSourceButton.IsEnabled = !busy && SourcesList.SelectedItem is Selection;
        SourcesEmpty.IsVisible = _sources.Count == 0;
        ResultActions.IsEnabled = !busy;
        CancelButton.IsVisible = busy && scanningPage;
        GlobalCancel.IsVisible = busy && !scanningPage;
        OpenReportButton.IsEnabled = DeleteReportButton.IsEnabled = !busy && ReportsList.SelectedItem is HistoryEntry;
    }

    private async void StartInspection(object? sender, RoutedEventArgs e)
    {
        if (_sources.Count == 0 || _operation is not null) return;
        var options = new InspectionOptions(SensitiveCheck.IsChecked == true, (int)(Workers.Value ?? 4));
        var sources = _sources.ToArray();
        var save = SaveHistory.IsChecked == true;
        await RunOperationAsync("Inspecting files…", async (operation, token) =>
        {
            ScanProgress.IsVisible = true;
            UpdateAvailability();
            try
            {
                var fonts = FontManager.Current.SystemFonts.Select(f => f.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var progress = new Progress<int>(count =>
                {
                    if (_operation == operation && !token.IsCancellationRequested)
                        StatusLine.Text = $"Inspecting files… {count:N0} checked";
                });
                var report = await new Inspector(fonts).ScanAsync(sources, options, progress, token);
                token.ThrowIfCancellationRequested();
                _lastInspection = new(report.Id, report.Created, report.Files.Length, report.Flagged);
                SetDashboardMetrics(_lastInspection);
                Present(report);
                ShowPage("results");
                StatusLine.Text = $"Inspection complete. {report.Files.Length:N0} files checked.";
                if (save)
                {
                    try { await _history.SaveAsync(report); }
                    catch (Exception ex)
                    {
                        ShowFailure("Inspection completed, but history could not be saved", ex);
                        return;
                    }
                    await RefreshHistoryAsync();
                }
            }
            finally { ScanProgress.IsVisible = false; }
        });
    }

    private void Present(InspectionReport report)
    {
        _report = report;
        ResultsDate.Text = $"{report.Created.LocalDateTime:g}  •  {report.Sources.Length:N0} selected item(s)";
        ResultFiles.Text = report.Files.Length.ToString("N0");
        ResultFlagged.Text = report.Flagged.ToString("N0");
        ResultDuplicates.Text = report.Duplicates.ToString("N0");
        ResultLimited.Text = report.Limited.ToString("N0");
        ScanNotesCard.IsVisible = report.ScanFindings.Length > 0;
        ScanNotes.Text = string.Join("\n", report.ScanFindings.Select(f => $"{f.Severity} · {f.Title} — {f.Detail}"));
        Metrics.IsVisible = ResultActions.IsVisible = ResultContent.IsVisible = true;
        PackageButton.IsEnabled = report.Files.Length > 0;
        SearchFiles.Text = "";
        FlaggedOnly.IsChecked = false;
        ApplyFilter();
    }

    private void FilterChanged(object? sender, RoutedEventArgs e)
    {
        if (_report is not null) ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (_report is null) return;
        var selected = FilesList.SelectedItem;
        var query = SearchFiles.Text?.Trim() ?? "";
        var files = _report.Files.Where(f =>
            f.RelativePath.Contains(query, StringComparison.OrdinalIgnoreCase) &&
            (FlaggedOnly.IsChecked != true || f.Findings.Any(x => x.Severity != Severity.Info))).ToArray();
        FilesList.ItemsSource = files;
        FilesList.SelectedItem = selected is InspectedFile previous && files.Contains(previous) ? previous : files.FirstOrDefault();
        ShowDetails(FilesList.SelectedItem as InspectedFile);
    }

    private void FileChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (_report is not null) ShowDetails(FilesList.SelectedItem as InspectedFile);
    }

    private void ShowDetails(InspectedFile? file)
    {
        DetailFindings.Children.Clear();
        DetailName.Text = file?.Name ?? "No matching files";
        DetailPath.Text = file is null ? "" : $"Source {file.RootIndex + 1} / {file.RelativePath}";
        DetailMetadata.Text = "";
        if (file is null) return;
        foreach (var item in file.Findings.OrderByDescending(f => f.Severity))
        {
            var group = new StackPanel { Spacing = 3 };
            var title = item.Severity switch { Severity.Error => "Issue", Severity.Warning => "Review", _ => "Note" };
            group.Children.Add(new TextBlock
            {
                Text = $"{title} · {item.Title}", FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap
            });
            group.Children.Add(new TextBlock { Text = item.Detail, Classes = { "muted" } });
            DetailFindings.Children.Add(new Border
            {
                Background = Brush.Parse(item.Severity switch
                {
                    Severity.Error => "#FDE9ED", Severity.Warning => "#FFF3D7", _ => "#EEF3FA"
                }),
                Padding = new Thickness(10),
                CornerRadius = new CornerRadius(7),
                Child = group
            });
        }
        if (file.Findings.Count == 0)
            DetailFindings.Children.Add(new TextBlock { Text = "No findings from the checks performed.", Classes = { "muted" } });
        DetailMetadata.Text = string.Join("\n", new[]
        {
            $"Size: {file.Size:N0} bytes",
            $"SHA-256: {file.Sha256 ?? "Unavailable"}"
        }.Concat(file.Metadata.Select(pair => $"{pair.Key}: {pair.Value}")));
    }

    private async Task RefreshHistoryAsync()
    {
        try
        {
            var entries = await _history.ListAsync();
            ReportsList.ItemsSource = entries;
            ReportsEmpty.IsVisible = entries.Length == 0;
            DashboardReports.Text = entries.Length.ToString("N0");
            SetDashboardMetrics(_lastInspection ?? entries.FirstOrDefault());
            DashboardHistoryCopy.Text = entries.Length == 0 ? "No inspections have been saved yet."
                : $"Most recent saved inspection: {entries[0].Created.LocalDateTime:g}.";
        }
        catch (Exception ex) { ShowFailure("History could not be loaded", ex); }
    }

    private void SetDashboardMetrics(HistoryEntry? latest)
    {
        DashboardFiles.Text = latest?.Files.ToString("N0") ?? "—";
        DashboardFlagged.Text = latest?.Flagged.ToString("N0") ?? "—";
    }

    private void HistoryChanged(object? sender, SelectionChangedEventArgs e) => UpdateAvailability();

    private async void OpenReport(object? sender, RoutedEventArgs e)
    {
        if (ReportsList.SelectedItem is not HistoryEntry entry) return;
        await RunOperationAsync("Opening report…", async (_, token) =>
        {
            var saved = await _history.LoadAsync(entry.Id);
            token.ThrowIfCancellationRequested();
            if (saved is null) throw new InvalidOperationException("This report is no longer saved.");
            Present(saved);
            ShowPage("results");
            StatusLine.Text = "Saved report opened.";
        });
    }

    private async void DeleteReport(object? sender, RoutedEventArgs e)
    {
        if (ReportsList.SelectedItem is not HistoryEntry entry || _operation is not null) return;
        if (!await ConfirmAsync("Delete saved report?", $"Remove the inspection saved on {entry.Created.LocalDateTime:g} from local history?", "Delete report"))
            return;
        await RunOperationAsync("Deleting saved report…", async (_, _) =>
        {
            await _history.DeleteAsync(entry.Id);
            await RefreshHistoryAsync();
            StatusLine.Text = "Saved report deleted.";
        });
    }

    private async void Export(object? sender, RoutedEventArgs e)
    {
        if (_report is not { } report || sender is not Button { Tag: string name } ||
            !Enum.TryParse<ReportFormat>(name, out var format)) return;
        await RunOperationAsync("Preparing report export…", async (_, token) =>
        {
            if (!await ConfirmAsync("Export inspection report?",
                "The report can include file names, metadata and inspection notes. Review the exported copy before sharing.", "Choose location"))
            {
                StatusLine.Text = "Export canceled.";
                return;
            }
            var path = await PickDestinationAsync($"Export {name} report", "SendCheck-report", name.ToLowerInvariant());
            if (path is null) { StatusLine.Text = "Export canceled."; return; }
            await Deliverables.ExportAsync(report, format, path, token);
            StatusLine.Text = $"Report saved at {path}";
        });
    }

    private async void CreatePackage(object? sender, RoutedEventArgs e)
    {
        if (_report is not { } report) return;
        await RunOperationAsync("Preparing sharing package…", async (_, token) =>
        {
            var flagged = report.Flagged > 0 ? $" {report.Flagged:N0} file(s) have warnings or errors." : "";
            if (!await ConfirmAsync("Create sharing package?",
                $"This ZIP copies all {report.Files.Length:N0} inspected files, including duplicates and files with possible sensitive information.{flagged}",
                "Choose location"))
            {
                StatusLine.Text = "Packaging canceled.";
                return;
            }
            var path = await PickDestinationAsync("Save sharing package", "SendCheck-package", "zip");
            if (path is null) { StatusLine.Text = "Packaging canceled."; return; }
            await Deliverables.PackageAsync(report, path, token);
            StatusLine.Text = $"Sharing package saved at {path}";
        });
    }

    private async Task<string?> PickDestinationAsync(string title, string name, string extension)
    {
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title, SuggestedFileName = $"{name}-{DateTime.Now:yyyyMMdd-HHmmss}.{extension}",
            DefaultExtension = extension, ShowOverwritePrompt = true,
            FileTypeChoices = [new FilePickerFileType(extension.ToUpperInvariant()) { Patterns = [$"*.{extension}"] }]
        });
        return file is null ? null : file.TryGetLocalPath()
            ?? throw new InvalidOperationException("Choose a local destination folder.");
    }

    private async Task<bool> ConfirmAsync(string title, string message, string action)
    {
        var dialog = new Window
        {
            Title = title, Width = 455, SizeToContent = SizeToContent.Height, CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = new StackPanel { Margin = new Thickness(22), Spacing = 14 }
        };
        var content = (StackPanel)dialog.Content;
        content.Children.Add(new TextBlock { Text = title, Classes = { "section" } });
        content.Children.Add(new TextBlock { Text = message, Classes = { "muted" } });
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", IsCancel = true };
        var proceed = new Button { Content = action, Classes = { "action" } };
        cancel.Click += (_, _) => dialog.Close(false);
        proceed.Click += (_, _) => dialog.Close(true);
        actions.Children.Add(cancel);
        actions.Children.Add(proceed);
        content.Children.Add(actions);
        dialog.Opened += (_, _) => cancel.Focus();
        return await dialog.ShowDialog<bool>(this);
    }

    private async Task RunOperationAsync(string initial, Func<CancellationTokenSource, CancellationToken, Task> work)
    {
        if (_operation is not null) return;
        using var operation = new CancellationTokenSource();
        _operation = operation;
        UpdateAvailability();
        StatusLine.Text = initial;
        try { await work(operation, operation.Token); }
        catch (OperationCanceledException) when (operation.IsCancellationRequested) { StatusLine.Text = "Operation canceled."; }
        catch (Exception ex) { ShowFailure("Operation could not be completed", ex); }
        finally
        {
            _operation = null;
            UpdateAvailability();
        }
    }

    private void CancelOperation(object? sender, RoutedEventArgs e)
    {
        if (_operation is null) return;
        _operation.Cancel();
        StatusLine.Text = "Canceling…";
    }

    private void ShowFailure(string context, Exception exception) => StatusLine.Text = $"{context}. {exception.Message}";

    private string SettingsPath => Path.Combine(_data, "settings.json");

    private async Task LoadSettingsAsync()
    {
        try
        {
            if (!File.Exists(SettingsPath)) return;
            var preferences = JsonSerializer.Deserialize<Preferences>(await File.ReadAllTextAsync(SettingsPath));
            if (preferences is null) return;
            SensitiveCheck.IsChecked = preferences.CheckSensitive;
            SaveHistory.IsChecked = SaveDefault.IsChecked = preferences.SaveHistory;
            Workers.Value = Math.Clamp(preferences.Workers, 1, 16);
        }
        catch (Exception ex) { ShowFailure("Settings could not be loaded", ex); }
    }

    private async void SaveSettings(object? sender, RoutedEventArgs e)
    {
        await RunOperationAsync("Saving settings…", async (_, token) =>
        {
            Directory.CreateDirectory(_data);
            var temp = Path.Combine(_data, $"{Guid.NewGuid():N}.tmp");
            try
            {
                var preferences = new Preferences(SensitiveCheck.IsChecked == true, SaveDefault.IsChecked == true, (int)(Workers.Value ?? 4));
                await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(preferences), token);
                File.Move(temp, SettingsPath, overwrite: true);
                SaveHistory.IsChecked = preferences.SaveHistory;
                StatusLine.Text = "Settings saved.";
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        });
    }
}
