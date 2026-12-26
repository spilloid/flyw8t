# Run in the signed-in test user's interactive session. Only the isolated
# probe directory may be shared with the runner, never its enrollment directory.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference = 'Stop'
$Directory = (Resolve-Path -LiteralPath $Directory).ProviderPath
if (Get-ChildItem -LiteralPath $Directory -Force) { throw 'Expected an empty observation directory' }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class Flyw8tTarget {
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool IsZoomed(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(long point);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern int GetWindowText(IntPtr window, StringBuilder text, int size);

    public static string Title(IntPtr window, int x, int y) {
        if (window == IntPtr.Zero || GetForegroundWindow() != window || !IsZoomed(window)
            || GetAncestor(WindowFromPoint(((long)y << 32) | (uint)x), 2) != window) return "";
        var text = new StringBuilder(160);
        GetWindowText(window, text, text.Capacity);
        return text.ToString();
    }
}
'@
if ([Windows.Forms.Screen]::AllScreens.Length -ne 1) { throw 'Use one display' }
$bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
$profile = Join-Path $env:TEMP ("Flyw8tQA-" + [guid]::NewGuid())
$target = [uri]::new((Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'typing-target.html')).ProviderPath)
if (!$target.IsFile -or $target.IsUnc) { throw 'Expected a local test page' }
$browser = Start-Process -FilePath $edge -ArgumentList @(
    ('--user-data-dir="' + $profile + '"'), '--no-first-run', '--no-default-browser-check',
    '--start-maximized', ('--app="' + $target.AbsoluteUri + '#series"')
) -PassThru
$probe = Join-Path $Directory 'probe'
$sample = Join-Path $Directory 'sample'
$last = ''
$until = [DateTime]::UtcNow.AddMinutes(10)
try {
    while (!$browser.HasExited -and [DateTime]::UtcNow -lt $until) {
        Start-Sleep -Milliseconds 20
        if (!(Test-Path -LiteralPath $probe)) {
            if ($last) { break }
            continue
        }
        $key = [IO.File]::ReadAllText($probe)
        if ($key -eq $last) { continue }
        if ($key -cnotmatch '^[0-9a-f-]{36} [0-9a-f-]{36}$') { throw 'Invalid observation request' }
        $browser.Refresh()
        $title = [Flyw8tTarget]::Title($browser.MainWindowHandle, $bounds.Width * .50, $bounds.Height * .65)
        if ($title -cnotmatch '^(Flyw8tQA [a-f0-9]{12} (?:WAIT|READY|TYPING|MATCH|FAIL) [0-9]{1,2}/29)(?:$| [-\u2013] .+$)') {
            throw 'Target missing, covered, not maximized or not in front'
        }
        [IO.File]::WriteAllText("$sample.tmp", "$key $($Matches[1])", [Text.Encoding]::ASCII)
        if (Test-Path -LiteralPath $sample) { [IO.File]::Delete($sample) }
        [IO.File]::Move("$sample.tmp", $sample)
        $last = $key
    }
} finally {
    if (!$browser.HasExited) {
        [void]$browser.CloseMainWindow()
        [void]$browser.WaitForExit(5000)
    }
    if ($browser.HasExited -and (Test-Path -LiteralPath $profile)) {
        Remove-Item -LiteralPath $profile -Force -Recurse
    }
}
