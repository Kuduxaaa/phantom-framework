<#
    Phantom installer for Windows.

        irm https://kuduxaaa.github.io/phantom-framework/install.ps1 | iex

    Puts Phantom in %LOCALAPPDATA%\Phantom with its own Python environment
    and adds a `phantom` command to your user PATH. No administrator rights
    are needed. Missing tools are named, and installed with winget only
    when you say yes. Running it again updates Phantom and keeps your data.

    $env:PHANTOM_DIR and $env:PHANTOM_REPO change where it goes and where it
    comes from; $env:PHANTOM_NO_PATH leaves the PATH alone.
#>

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $repo = if ($env:PHANTOM_REPO) { $env:PHANTOM_REPO } else { 'https://github.com/Kuduxaaa/phantom-framework.git' }
    $dir  = if ($env:PHANTOM_DIR) { $env:PHANTOM_DIR } else { Join-Path $env:LOCALAPPDATA 'Phantom' }
    $bin  = Join-Path $dir '.bin'

    function Write-Step([string]$Text) {
        Write-Host "$Text..."
    }

    # Run a program and stop when it fails. Its messages stay visible.
    function Invoke-Tool([string]$Failure, [string]$Program, [string[]]$Arguments) {
        $ErrorActionPreference = 'Continue'
        & $Program @Arguments | Out-Host

        if ($LASTEXITCODE -ne 0) {
            throw $Failure
        }
    }

    # Whether a program answers a version check with success.
    function Test-Tool([string]$Program, [string[]]$Arguments) {
        if (-not (Get-Command $Program -ErrorAction SilentlyContinue)) {
            return $false
        }

        $ErrorActionPreference = 'Continue'
        & $Program @Arguments 2>$null | Out-Null

        return $LASTEXITCODE -eq 0
    }

    # The first Python that is new enough, as a program and its arguments.
    function Find-Python {
        $check = 'import sys; sys.exit(sys.version_info < (3, 12))'

        foreach ($candidate in @(@('py', '-3'), @('python'), @('python3'))) {
            $before = @($candidate | Select-Object -Skip 1)

            if (Test-Tool $candidate[0] ($before + @('-c', $check))) {
                return ,$candidate
            }
        }
    }

    function Test-Node {
        $check = 'const [a, b] = process.versions.node.split(''.'').map(Number); process.exit(a > 22 || (a === 22 && b >= 12) || (a === 20 && b >= 19) ? 0 : 1)'

        return (Get-Command npm.cmd -ErrorAction SilentlyContinue) -and (Test-Tool 'node' @('-e', $check))
    }

    # The tools Phantom needs that are not here, as name and winget id.
    function Get-Missing {
        if (-not (Test-Tool 'git' @('--version'))) { [pscustomobject]@{ Name = 'Git';                    Id = 'Git.Git' } }
        if (-not (Find-Python))                    { [pscustomobject]@{ Name = 'Python 3.12 or newer';   Id = 'Python.Python.3.13' } }
        if (-not (Test-Node))                      { [pscustomobject]@{ Name = 'Node.js 22.12 or newer'; Id = 'OpenJS.NodeJS.LTS' } }
    }

    function Update-SessionPath {
        $env:Path = (@([Environment]::GetEnvironmentVariable('Path', 'Machine'), [Environment]::GetEnvironmentVariable('Path', 'User'), $env:Path) -join ';')
    }

    function Install-Missing {
        $missing = @(Get-Missing)

        if (-not $missing) {
            return
        }

        Write-Host "`nPhantom needs these first:`n"
        $missing | ForEach-Object { Write-Host "  $($_.Name)" }
        Write-Host ''

        $answer = if (Get-Command winget -ErrorAction SilentlyContinue) { Read-Host 'Install them now with winget? [y/N]' } else { 'n' }

        if ($answer -notmatch '^(y|yes)$') {
            throw 'Install them, then run the same line again.'
        }

        foreach ($tool in $missing) {
            Invoke-Tool "$($tool.Name) could not be installed." 'winget' @('install', '--id', $tool.Id, '--exact', '--source', 'winget')
        }

        Update-SessionPath

        if (@(Get-Missing)) {
            throw 'Open a new PowerShell window and run the same line again, so it can find what was just installed.'
        }
    }

    # The `phantom` command: start, or `phantom update`.
    function Install-Command {
        New-Item -ItemType Directory -Force $bin | Out-Null

        $lines = @(
            '@echo off',
            'if /i "%~1"=="update" (',
            '    set "PHANTOM_DIR=%~dp0.."',
            '    powershell -NoProfile -ExecutionPolicy Bypass -Command "$env:PHANTOM_DIR = (Resolve-Path $env:PHANTOM_DIR).Path; Get-Content -Raw -Encoding UTF8 (Join-Path $env:PHANTOM_DIR ''docs\public\install.ps1'') | Invoke-Expression"',
            '    exit /b',
            ')',
            '"%~dp0..\.venv\Scripts\python.exe" "%~dp0..\run.py" --no-reload %*'
        )

        Set-Content -Path (Join-Path $bin 'phantom.cmd') -Value $lines -Encoding Ascii

        if ($env:PHANTOM_NO_PATH) {
            return
        }

        # Read and written unexpanded, so entries such as %USERPROFILE%\bin stay as they are.
        $key  = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')

        if (($path -split ';') -notcontains $bin) {
            $key.SetValue('Path', ((@($path.TrimEnd(';'), $bin) -ne '') -join ';'), 'ExpandString')

            # Setting any variable tells open programs that the environment changed.
            [Environment]::SetEnvironmentVariable('PHANTOM_INSTALLED', $null, 'User')
        }

        $key.Close()

        if (($env:Path -split ';') -notcontains $bin) {
            $env:Path = "$env:Path;$bin"
        }
    }

    try {
        Install-Missing

        if (Test-Path (Join-Path $dir '.git')) {
            Write-Step 'Updating Phantom'
            Invoke-Tool "The copy in $dir has changes of its own. Commit or undo them, then try again." 'git' @('-C', $dir, 'pull', '--ff-only', '--quiet')
        }
        elseif ((Test-Path $dir) -and (Get-ChildItem -Force $dir | Select-Object -First 1)) {
            throw "$dir already holds something else. Set `$env:PHANTOM_DIR to another folder."
        }
        else {
            Write-Step 'Downloading Phantom'
            Invoke-Tool 'Phantom could not be downloaded.' 'git' @('clone', '--depth', '1', '--quiet', $repo, $dir)
        }

        $venv = Join-Path $dir '.venv\Scripts\python.exe'

        Write-Step 'Installing the backend'

        if (-not (Test-Path $venv)) {
            $python = Find-Python
            Invoke-Tool 'Python could not make its environment.' $python[0] (@($python | Select-Object -Skip 1) + @('-m', 'venv', (Join-Path $dir '.venv')))
        }

        Invoke-Tool 'The backend could not be installed.' $venv @('-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', '-r', (Join-Path $dir 'backend\requirements.txt'))

        Write-Step 'Installing the interface'
        Invoke-Tool 'The interface could not be installed.' 'npm.cmd' @('ci', '--silent', '--no-audit', '--no-fund', '--prefix', (Join-Path $dir 'frontend'))

        Install-Command

        Write-Host "`nPhantom is ready. Start it with:`n`n  phantom`n"
    }
    catch {
        Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red
    }
}
