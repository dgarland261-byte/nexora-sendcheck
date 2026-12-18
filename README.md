# NEXORA SendCheck

SendCheck is a local desktop application for checking files and folders before sharing them. It runs on .NET 8 with Avalonia and stores optional inspection history in SQLite.

## Install and run

See the [installation guide](docs/INSTALL.md) for Windows 11 and Ubuntu, including how to run a CI artifact or build from source.

1. Open **New inspection** and choose files or folders.
2. Run the inspection. Review flagged files, coverage notes, and file details.
3. Export an HTML, JSON, or PDF report, or create a ZIP sharing package.
4. Open **Reports** to revisit inspections saved to local history.

Inspection opens source files read-only. Exports and packages require a new destination file. SendCheck keeps duplicates in packages and copies only the files included in the inspection. To preserve relative asset paths, select their common parent folder.

## Inspection coverage in 0.1.0

| Format | Available checks |
| --- | --- |
| All regular files | Readability, empty files, SHA-256 content hashing, duplicate grouping, and last-modified metadata |
| TXT, CSV, LOG, Markdown, JSON, ENV, INI, YAML, PEM, KEY | Text encoding and optional sensitive-pattern scanning, plus JSON parsing and inline Markdown image-link checks |
| SVG | XML parsing, direct image and reuse links, explicit font-family attributes, and optional sensitive-pattern scanning |
| DOCX, XLSX, PPTX | Office XML and relationship checks, selected core metadata, optional sensitive-pattern scanning, and explicit font references |
| PDF | Page parsing, core metadata, and optional scanning of extractable text |
| ZIP | Entry traversal and CRC verification of expanded data within the inspection budget |
| PNG, JPEG, GIF | File signature checks |
| Other formats | Basic checks only. Executables and scripts receive an additional compatibility warning. |

Missing-font findings reflect fonts on the inspection computer. SendCheck does not fetch remote assets, render documents, perform OCR, run macros, or scan for malware. Sensitive-pattern findings can include false alarms and miss sensitive content. Format coverage and size limits are shown in the report. Optional history stores paths, metadata, and findings locally. Exported reports can also contain this information. Review them before sharing.

The application skips symbolic links, Windows reparse points and Linux special files, reports skipped items, and blocks package creation when selected items could not be inspected. The ZIP manifest lists packaged paths and hashes. Packaging verifies source content again and discards incomplete output if a file changes or the operation is canceled.

## Development

    dotnet restore --locked-mode
    dotnet build -c Release --no-restore
    dotnet test -c Release --no-build
    dotnet run --project src/SendCheck.Desktop -c Release --no-build

GitHub Actions builds and tests on Windows and Ubuntu and uploads framework-dependent artifacts. See [version history](CHANGELOG.md) and the [Apache-2.0 license](LICENSE).
