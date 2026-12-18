# Install SendCheck 0.1.0

## Windows 11

1. Install the [.NET 8 x64 runtime](https://dotnet.microsoft.com/download/dotnet/8.0).
2. Download the Windows artifact from a successful **Build and test** workflow run and extract the whole ZIP into a folder.
3. Run **SendCheck.exe** from the extracted folder. Keep its DLLs and runtime subdirectories beside the executable.

## Ubuntu 24.04

1. Install the .NET 8 runtime and desktop dependencies in a graphical Ubuntu session.

       sudo apt update
       sudo apt install dotnet-runtime-8.0 libx11-6 libice6 libsm6 libfontconfig1 libxkbcommon0 libgl1 zenity

2. Download and extract the Ubuntu artifact from a successful **Build and test** workflow run.
3. In the extracted directory, run `dotnet SendCheck.dll`. A desktop session with X11 or XWayland is required. Avalonia uses the desktop file-picker integration when available.

## Build a local copy

Install the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) for your platform. From the checkout root:

    dotnet restore --locked-mode
    dotnet build -c Release --no-restore
    dotnet test -c Release --no-build
    dotnet publish src/SendCheck.Desktop -c Release --no-build -o artifacts/SendCheck

The output is framework-dependent. Run it on the platform where you built it. Keep the complete output together when copying it to another computer.

## Local history and keyboard use

The **Settings** page displays the data directory. History is typically under `%LOCALAPPDATA%\NEXORA\SendCheck\` on Windows or `~/.local/share/NEXORA/SendCheck/` on Ubuntu. Use **Reports → Delete saved report** to remove an entry. You can disable automatic history for one inspection or change the default in Settings.

Use **Tab** and **Shift+Tab** to move between controls, the arrow keys to navigate lists, and **Enter** or **Space** to activate focused controls. Findings include severity labels alongside color.
