# Browsers.ps1 - read-only Chromium-family + Firefox collector (Windows PowerShell 5.1 / 7)
# Privacy: never collects cookie values, passwords, payment card data, or session tokens.

function Write-BrowserLog([string]$Message) {
    if (Get-Command Write-Log -ErrorAction SilentlyContinue) { Write-Log $Message }
    else { Write-Verbose $Message }
}


function Join-BrowserPath([string]$Base, [string]$Rel) {
    if ([string]::IsNullOrEmpty($Rel)) { return $Base }
    $p = $Base
    foreach ($x in @($Rel -split '[\\/]+' | Where-Object { $_ -and $_ -ne '.' })) { $p = Join-Path $p $x }
    return $p
}

function Get-BrowserUsersRoot {
    if ($Global:WF -and $Global:WF.UsersRoot) { return [string]$Global:WF.UsersRoot }
    $drive = $env:SystemDrive
    if ($drive) { return (Join-Path $drive 'Users') }
    return 'C:\Users'
}

function Get-BrowserCaseDir {
    if ($Global:WF -and $Global:WF.OutDir) { return [string]$Global:WF.OutDir }
    return (Join-Path ([IO.Path]::GetTempPath()) 'WinForensics-browsers')
}

function Get-BrowserToolsDir {
    if ($Global:WF -and $Global:WF.ToolsPath) { return [string]$Global:WF.ToolsPath }
    $root = $null
    if ($PSScriptRoot) { $root = Split-Path -Parent $PSScriptRoot }
    if ($root) { return (Join-Path $root 'tools') }
    return $null
}

function Get-BrowserDays {
    $d = 30
    if ($Global:WF -and $Global:WF.BrowserDays -and [int]$Global:WF.BrowserDays -gt 0) { $d = [int]$Global:WF.BrowserDays }
    return $d
}

function Get-BrowserHistoryLimit {
    if ($Global:WF -and $Global:WF.Quick) { return 500 }
    return 5000
}

# ---- time conversions -------------------------------------------------------
function ConvertFrom-WebKitTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $us = [int64]$Value
        if ($us -le 0) { return $null }
        # Chromium/WebKit: microseconds since 1601-01-01 UTC; FileTime is 100-ns ticks
        return [DateTime]::FromFileTimeUtc($us * 10).ToLocalTime()
    } catch { return $null }
}
function ConvertFrom-PRTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $us = [int64]$Value
        if ($us -le 0) { return $null }
        # Firefox PRTime: microseconds since 1970-01-01 UTC
        return [DateTimeOffset]::FromUnixTimeMilliseconds([int64][Math]::Floor($us / 1000.0)).LocalDateTime
    } catch { return $null }
}
function ConvertFrom-UnixSeconds {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq '0') { return $null }
    try {
        $s = [int64]$Value
        if ($s -le 0) { return $null }
        return [DateTimeOffset]::FromUnixTimeSeconds($s).LocalDateTime
    } catch { return $null }
}
function ConvertFrom-FileTimeValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        $ft = [int64]0
        if ($Value -is [byte[]] -and $Value.Length -ge 8) { $ft = [BitConverter]::ToInt64($Value, 0) }
        elseif ($Value -is [int64] -or $Value -is [long] -or $Value -is [uint64] -or $Value -is [int32] -or $Value -is [int]) { $ft = [int64]$Value }
        elseif ("$Value" -match '^\d+$') { $ft = [int64]$Value }
        else { return $null }
        if ($ft -le 0) { return $null }
        return [DateTime]::FromFileTimeUtc($ft)
    } catch { return $null }
}
function Get-WebKitCutoff([int]$Days) {
    $epoch = [DateTime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    return [int64](([DateTime]::UtcNow.AddDays(-$Days) - $epoch).Ticks / 10)
}
function Get-PRTimeCutoff([int]$Days) {
    $epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    return [int64](([DateTime]::UtcNow.AddDays(-$Days) - $epoch).Ticks / 10)
}

# ---- locked-file copy (never opens originals for write) ---------------------
function Copy-LockedFile {
    param([string]$Source, [string]$Dest)
    if (-not (Test-Path -LiteralPath $Source)) { return $false }
    $dir = Split-Path -Parent $Dest
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    try {
        Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop
        return $true
    } catch {
        $in = $null; $out = $null
        try {
            $in = [IO.File]::Open($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $out = [IO.File]::Create($Dest)
            $in.CopyTo($out)
            return $true
        } catch {
            Write-BrowserLog "Copy-LockedFile failed for $Source : $($_.Exception.Message)"
            return $false
        } finally {
            if ($out) { $out.Dispose() }
            if ($in) { $in.Dispose() }
        }
    }
}

function Copy-SqliteSidecar {
    param([string]$SourceDb, [string]$DestDb)
    $ok = Copy-LockedFile $SourceDb $DestDb
    if (-not $ok) { return $false }
    foreach ($s in @('-wal', '-journal', '-shm')) {
        $src = $SourceDb + $s
        if (Test-Path -LiteralPath $src) { [void](Copy-LockedFile $src ($DestDb + $s)) }
    }
    return $true
}

function Get-FileSha256Safe([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } catch { return '' }
}

# ---- SQLite engine detection ------------------------------------------------
function Get-SqliteEngine {
    $tools = Get-BrowserToolsDir
    $candidates = @()
    if ($tools -and (Test-Path -LiteralPath $tools)) {
        $candidates += @(Get-ChildItem -Path $tools -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(sqlite3\.exe|sqlite3)$' } |
            Sort-Object { if ($_.Name -eq 'sqlite3.exe') { 0 } else { 1 } }, FullName)
    }
    foreach ($c in $candidates) {
        return [pscustomobject]@{ Kind = 'sqlite3'; Path = $c.FullName }
    }
    $cmd = Get-Command sqlite3.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { $cmd = Get-Command sqlite3 -ErrorAction SilentlyContinue }
    if ($cmd) { return [pscustomobject]@{ Kind = 'sqlite3'; Path = $cmd.Source } }
    if (Get-Module -ListAvailable -Name PSSQLite -ErrorAction SilentlyContinue) {
        try { Import-Module PSSQLite -ErrorAction Stop; return [pscustomobject]@{ Kind = 'PSSQLite'; Path = 'PSSQLite' } } catch {}
    }
    $dlls = @()
    if ($tools -and (Test-Path -LiteralPath $tools)) {
        $dlls += @(Get-ChildItem -Path $tools -Recurse -Filter 'System.Data.SQLite.dll' -File -ErrorAction SilentlyContinue)
    }
    foreach ($d in $dlls) {
        try { Add-Type -Path $d.FullName -ErrorAction Stop; return [pscustomobject]@{ Kind = 'System.Data.SQLite'; Path = $d.FullName } } catch {}
    }
    foreach ($asm in [AppDomain]::CurrentDomain.GetAssemblies()) {
        if ($asm.GetName().Name -eq 'System.Data.SQLite') {
            return [pscustomobject]@{ Kind = 'System.Data.SQLite'; Path = $asm.Location }
        }
    }
    return $null
}

function Invoke-WFSqliteQuery {
    param([string]$Database, [string]$Query, $Engine)
    if (-not $Engine -or -not (Test-Path -LiteralPath $Database)) { return @() }
    try {
        if ($Engine.Kind -eq 'sqlite3') {
            $out = & $Engine.Path -header -csv $Database $Query 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-BrowserLog "sqlite3 error on $Database : $out"
                return @()
            }
            $text = ($out | ForEach-Object { "$_" }) -join "`n"
            if (-not $text -or $text -notmatch '\S') { return @() }
            return @(ConvertFrom-Csv -InputObject $text)
        }
        if ($Engine.Kind -eq 'PSSQLite') {
            return @(Invoke-SqliteQuery -DataSource $Database -Query $Query -ErrorAction Stop)
        }
        if ($Engine.Kind -eq 'System.Data.SQLite') {
            $cs = "Data Source=$Database;Version=3;Read Only=True;FailIfMissing=True;"
            $conn = New-Object System.Data.SQLite.SQLiteConnection $cs
            $conn.Open()
            try {
                $cmd = $conn.CreateCommand(); $cmd.CommandText = $Query
                $da = New-Object System.Data.SQLite.SQLiteDataAdapter $cmd
                $dt = New-Object System.Data.DataTable
                [void]$da.Fill($dt)
                $rows = @()
                foreach ($r in $dt.Rows) {
                    $h = [ordered]@{}
                    foreach ($c in $dt.Columns) { $h[$c.ColumnName] = $r[$c] }
                    $rows += [pscustomobject]$h
                }
                return $rows
            } finally { $conn.Close(); $conn.Dispose() }
        }
    } catch {
        Write-BrowserLog "SQLite query failed ($($Engine.Kind) $Database): $($_.Exception.Message)"
    }
    return @()
}

# ---- URL / path heuristics --------------------------------------------------
function Get-UrlHost([string]$Url) {
    if (-not $Url) { return '' }
    try { return ([Uri]$Url).Host } catch {
        if ($Url -match '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/]+)') { return $Matches[1] }
        return ''
    }
}
function Test-IpHost([string]$HostName) {
    if (-not $HostName) { return $false }
    $h = $HostName.Trim().Trim('[', ']')
    return [bool]($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or ($h -match ':' -and $h -match '^[0-9A-Fa-f:]+$'))
}
function Test-PasteOrTunnelUrl([string]$Url) {
    if (-not $Url) { return $false }
    return [bool]($Url -match '(?i)(pastebin\.com|paste\.ee|hastebin\.|ghostbin\.|dpaste\.|rentry\.co|paste\.mozilla\.org|cdn\.discordapp\.com|media\.discordapp\.net|discord\.com/attachments|ngrok\.(io|app)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|transfer\.sh|gofile\.io|mega\.nz|mediafire\.com|wetransfer\.com|\bwe\.tl\b|anonfiles\.|filebin\.net)')
}
function Test-RiskyDownloadName([string]$Path, [bool]$IncludeJs) {
    if (-not $Path) { return $false }
    if ($Path -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|vbe|hta|msi|iso|lnk|scr|com)$') { return $true }
    if ($Path -match '(?i)\.(zip|7z|rar)$') { return $true }
    if ($IncludeJs -and $Path -match '(?i)\.js$') { return $true }
    return $false
}
function Test-OfficialStoreUrl([string]$Url) {
    if (-not $Url) { return $false }
    return [bool]($Url -match '(?i)(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase|edge\.microsoft\.com/addons|addons\.mozilla\.org|extensionbox\.brave\.com)')
}

function Add-BrowserFinding {
    param([ValidateSet('High', 'Medium', 'Low')][string]$Severity, [string]$Item, [string]$Reason)
    $row = [pscustomobject]@{ Severity = $Severity; Category = 'Browsers'; Item = $Item; Reason = $Reason }
    if (Get-Command Add-Finding -ErrorAction SilentlyContinue) {
        Add-Finding $Severity 'Browsers' $Item $Reason
    } elseif ($null -ne $Global:WF -and $null -ne $Global:WF.Findings) {
        [void]$Global:WF.Findings.Add($row)
    }
}

# ---- inventory helpers ------------------------------------------------------
function Get-ExeVersion([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        try { return [string](Get-Item -LiteralPath $Path).VersionInfo.ProductVersion } catch { return '' }
    }
    return ''
}

function Get-UserHomeDirs {
    $root = Get-BrowserUsersRoot
    $skip = @('Public', 'Default', 'Default User', 'All Users', 'All Users.WINDOWS', 'desktop.ini')
    if (-not (Test-Path -LiteralPath $root)) { return @() }
    @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name -and $_.Name -notmatch '^(Default App Pool|WDAGUtilityAccount)$' })
}

function Get-DefaultBrowserForRoot([string]$HiveRoot, [string]$User) {
    $p = $null; $prog = $null
    $p = ($HiveRoot.TrimEnd('\') + '\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice')
    try { if ($p -and (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue)) { $prog = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).ProgId } } catch {}
    $name = ''
    if ($prog) {
        if ($prog -match '(?i)^Chrome') { $name = 'Chrome' }
        elseif ($prog -match '(?i)^MSEdge') { $name = 'Edge' }
        elseif ($prog -match '(?i)^Brave') { $name = 'Brave' }
        elseif ($prog -match '(?i)^OperaGX') { $name = 'Opera GX' }
        elseif ($prog -match '(?i)^Opera') { $name = 'Opera' }
        elseif ($prog -match '(?i)^Firefox') { $name = 'Firefox' }
        elseif ($prog -match '(?i)^Vivaldi') { $name = 'Vivaldi' }
        elseif ($prog -match '(?i)^IE\.' -or $prog -match '(?i)^InternetExplorer' -or $prog -match '(?i)^HTMLFILE$') { $name = 'Internet Explorer' }
        elseif ($prog -match '(?i)Microsoft\.MicrosoftEdge' -or $prog -match '(?i)AppX.*Edge') { $name = 'Legacy Edge' }
        else { $name = $prog }
    }
    [pscustomobject]@{ User = $User; Hive = $HiveRoot; ProgId = [string]$prog; Browser = $name }
}

# Official / common install locations (read-only existence + version)
function Get-InstalledBrowserBins {
    $pf = @()
    if (${env:ProgramFiles}) { $pf += ${env:ProgramFiles} }
    if (${env:ProgramFiles(x86)}) { $pf += ${env:ProgramFiles(x86)} }
    $localApp = $null
    $map = @(
        @{ Browser = 'Chrome'; Rel = 'Google\Chrome\Application\chrome.exe' },
        @{ Browser = 'Edge'; Rel = 'Microsoft\Edge\Application\msedge.exe' },
        @{ Browser = 'Brave'; Rel = 'BraveSoftware\Brave-Browser\Application\brave.exe' },
        @{ Browser = 'Vivaldi'; Rel = 'Vivaldi\Application\vivaldi.exe' },
        @{ Browser = 'Opera'; Rel = 'Opera\opera.exe' },
        @{ Browser = 'Opera GX'; Rel = 'Opera GX\opera.exe' },
        @{ Browser = 'Firefox'; Rel = 'Mozilla Firefox\firefox.exe' },
        @{ Browser = 'Internet Explorer'; Rel = 'Internet Explorer\iexplore.exe' }
    )
    $out = @()
    foreach ($base in $pf) {
        foreach ($m in $map) {
            $p = Join-BrowserPath $base $m.Rel
            if (Test-Path -LiteralPath $p) { $out += [pscustomobject]@{ Browser = $m.Browser; Path = $p; Version = (Get-ExeVersion $p); Scope = 'Machine' } }
        }
        $p2 = Join-Path $base 'Google\Chrome\Application\chrome.exe'
        if ($p2) { }
    }
    foreach ($u in Get-UserHomeDirs) {
        $userRels = @(
            @{ Browser = 'Chrome'; Rel = 'AppData\Local\Google\Chrome\Application\chrome.exe' },
            @{ Browser = 'Edge'; Rel = 'AppData\Local\Microsoft\Edge\Application\msedge.exe' },
            @{ Browser = 'Brave'; Rel = 'AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe' },
            @{ Browser = 'Vivaldi'; Rel = 'AppData\Local\Vivaldi\Application\vivaldi.exe' },
            @{ Browser = 'Opera'; Rel = 'AppData\Local\Programs\Opera\opera.exe' },
            @{ Browser = 'Opera GX'; Rel = 'AppData\Local\Programs\Opera GX\opera.exe' },
            @{ Browser = 'Firefox'; Rel = 'AppData\Local\Mozilla Firefox\firefox.exe' }
        )
        foreach ($m in $userRels) {
            $p = Join-BrowserPath $u.FullName $m.Rel
            if (Test-Path -LiteralPath $p) { $out += [pscustomobject]@{ Browser = $m.Browser; Path = $p; Version = (Get-ExeVersion $p); Scope = "User:$($u.Name)" } }
        }
    }
    $out
}

function Get-ChromiumFamilyDefs {
    @(
        [pscustomobject]@{ Browser = 'Chrome'; UserDataRel = 'AppData\Local\Google\Chrome\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Edge'; UserDataRel = 'AppData\Local\Microsoft\Edge\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Brave'; UserDataRel = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Vivaldi'; UserDataRel = 'AppData\Local\Vivaldi\User Data'; SingleProfile = $false }
        [pscustomobject]@{ Browser = 'Opera'; UserDataRel = 'AppData\Roaming\Opera Software\Opera Stable'; SingleProfile = $true }
        [pscustomobject]@{ Browser = 'Opera GX'; UserDataRel = 'AppData\Roaming\Opera Software\Opera GX Stable'; SingleProfile = $true }
    )
}

function Resolve-LocaleMessage {
    param([string]$ExtDir, [string]$Name, [string]$DefaultLocale)
    if (-not $Name -or $Name -notmatch '^__MSG_(.+)__$') { return $Name }
    $key = $Matches[1]
    $cands = @()
    if ($DefaultLocale) { $cands += $DefaultLocale }
    $cands += @('en', 'en_US', 'en_GB', 'en-US', 'en-GB')
    $cands = $cands | Select-Object -Unique
    foreach ($loc in $cands) {
        $f = Join-BrowserPath $ExtDir "_locales/$loc/messages.json"
        if (-not (Test-Path -LiteralPath $f)) { $f = Join-BrowserPath $ExtDir ('_locales/' + $loc.Replace('_','-') + '/messages.json') }
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
            $node = $j.$key
            if ($node -and $node.message) { return [string]$node.message }
        } catch {}
    }
    # last resort: any locale folder
    $root = Join-BrowserPath $ExtDir '_locales'
    if (Test-Path -LiteralPath $root) {
        foreach ($d in Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue) {
            $f = Join-Path $d.FullName 'messages.json'
            if (-not (Test-Path -LiteralPath $f)) { continue }
            try {
                $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                $node = $j.$key
                if ($node -and $node.message) { return [string]$node.message }
            } catch {}
        }
    }
    return $Name
}

function ConvertTo-JsonStringList($Value) {
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    $arr = @()
    try { foreach ($x in @($Value)) { if ($null -ne $x) { $arr += [string]$x } } } catch { return [string]$Value }
    return ($arr -join ', ')
}

function Read-JsonFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json) } catch {
        Write-BrowserLog "JSON parse failed for $Path : $($_.Exception.Message)"
        return $null
    }
}


function Get-ChromiumProfilesForUser {
    param([string]$User, [string]$UserHome)
    $out = @()
    foreach ($def in Get-ChromiumFamilyDefs) {
        $ud = Join-BrowserPath $UserHome $def.UserDataRel
        if (-not (Test-Path -LiteralPath $ud)) { continue }
        $profiles = @()
        $defaultDir = Join-Path $ud 'Default'
        $hasDefault = Test-Path -LiteralPath (Join-Path $defaultDir 'Preferences')
        $rootPrefs = Test-Path -LiteralPath (Join-Path $ud 'Preferences')
        if ($hasDefault -or (Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })) {
            foreach ($d in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue)) {
                if ($d.Name -match '^(System Profile|Crashpad|GrShaderCache|ShaderCache|pnacl|SwReporter|Safe Browsing|snapshots|Snapshots|BrowserMetrics|OptGuideOnDeviceModel)$') { continue }
                $pref = Join-Path $d.FullName 'Preferences'
                $hist = Join-Path $d.FullName 'History'
                if ((Test-Path -LiteralPath $pref) -or (Test-Path -LiteralPath $hist) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'Extensions'))) {
                    $profiles += $d
                }
            }
        } elseif ($rootPrefs -or $def.SingleProfile) {
            # Opera-style: profile files live at the User Data root itself
            $profiles += (Get-Item -LiteralPath $ud)
        }
        $ls = Read-JsonFile (Join-Path $ud 'Local State')
        $info = $null
        if ($ls -and $ls.profile -and $ls.profile.info_cache) { $info = $ls.profile.info_cache }
        foreach ($d in $profiles) {
            $pname = if ($d.FullName.TrimEnd('\') -eq $ud.TrimEnd('\') -and $def.SingleProfile) { 'Default' } else { $d.Name }
            $display = $pname
            try { if ($info -and $info.$pname -and $info.$pname.name) { $display = [string]$info.$pname.name } } catch {}
            $mtime = $null
            foreach ($fn in @('Preferences', 'History', 'Cookies')) {
                $f = Join-Path $d.FullName $fn
                if (Test-Path -LiteralPath $f) {
                    $t = (Get-Item -LiteralPath $f).LastWriteTime
                    if (-not $mtime -or $t -gt $mtime) { $mtime = $t }
                }
            }
            if (-not $mtime) { $mtime = $d.LastWriteTime }
            $out += [pscustomobject]@{
                User = $User; Browser = $def.Browser; Profile = $pname; DisplayName = $display
                Path = $d.FullName; UserData = $ud; LastModified = $mtime; Engine = 'Chromium'
            }
        }
    }
    $out
}

function Get-FirefoxProfilesForUser {
    param([string]$User, [string]$UserHome)
    $ini = Join-BrowserPath $UserHome 'AppData/Roaming/Mozilla/Firefox/profiles.ini'
    $fxRoot = Join-BrowserPath $UserHome 'AppData/Roaming/Mozilla/Firefox'
    if (-not (Test-Path -LiteralPath $ini)) { return @() }
    $out = @(); $cur = @{}; $sections = @()
    foreach ($line in Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue) {
        if ($line -match '^\s*\[(.+)\]\s*$') {
            if ($cur.Count) { $sections += ,[hashtable]$cur }
            $cur = @{ _Section = $Matches[1] }
        } elseif ($line -match '^\s*([^=]+)=(.*)$') {
            $cur[$Matches[1].Trim()] = $Matches[2].Trim()
        }
    }
    if ($cur.Count) { $sections += ,[hashtable]$cur }
    foreach ($s in $sections) {
        if ($s['_Section'] -notmatch '^(?i)Profile') { continue }
        $rel = $s['Path']; if (-not $rel) { continue }
        $pdir = if ($s['IsRelative'] -eq '1') { Join-Path $fxRoot ($rel -replace '/', [IO.Path]::DirectorySeparatorChar) } else { $rel }
        if (-not (Test-Path -LiteralPath $pdir)) { continue }
        $mtime = $null
        foreach ($fn in @('places.sqlite', 'prefs.js', 'extensions.json')) {
            $f = Join-Path $pdir $fn
            if (Test-Path -LiteralPath $f) {
                $t = (Get-Item -LiteralPath $f).LastWriteTime
                if (-not $mtime -or $t -gt $mtime) { $mtime = $t }
            }
        }
        $out += [pscustomobject]@{
            User = $User; Browser = 'Firefox'; Profile = $(if ($s['Name']) { $s['Name'] } else { Split-Path $pdir -Leaf })
            DisplayName = $(if ($s['Name']) { $s['Name'] } else { Split-Path $pdir -Leaf })
            Path = $pdir; UserData = $fxRoot; LastModified = $mtime; Engine = 'Firefox'
            IsDefault = ($s['Default'] -eq '1')
        }
    }
    $out
}

function Read-ChromiumExtensions {
    param($Profile)
    $out = @()
    $extRoot = Join-Path $Profile.Path 'Extensions'
    $pref = Read-JsonFile (Join-Path $Profile.Path 'Preferences')
    $spref = Read-JsonFile (Join-Path $Profile.Path 'Secure Preferences')
    $settings = $null
    if ($pref -and $pref.extensions -and $pref.extensions.settings) { $settings = $pref.extensions.settings }
    if ($spref -and $spref.extensions -and $spref.extensions.settings) {
        if (-not $settings) { $settings = $spref.extensions.settings }
    }
    $ids = @()
    if (Test-Path -LiteralPath $extRoot) {
        $ids += @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    }
    if ($settings) {
        try { $ids += @($settings.PSObject.Properties | ForEach-Object { $_.Name }) } catch {}
    }
    $ids = $ids | Select-Object -Unique
    $seenRisky = 0
    foreach ($id in $ids) {
        if ($id -match '^(?:Temp|TempExt|_metadata)$') { continue }
        $verDir = $null; $manifest = $null; $ver = ''
        $idPath = Join-Path $extRoot $id
        if (Test-Path -LiteralPath $idPath) {
            $verDir = Get-ChildItem -LiteralPath $idPath -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($verDir) {
                $mf = Join-Path $verDir.FullName 'manifest.json'
                if (Test-Path -LiteralPath $mf) { $manifest = Read-JsonFile $mf; $ver = $verDir.Name }
            }
        }
        $name = ''; $perms = ''; $hosts = ''; $updateUrl = ''; $defaultLocale = ''
        if ($manifest) {
            $name = [string]$manifest.name
            $defaultLocale = [string]$manifest.default_locale
            if ($manifest.version) { $ver = [string]$manifest.version }
            $updateUrl = [string]$manifest.update_url
            $perms = ConvertTo-JsonStringList $manifest.permissions
            $hosts = ConvertTo-JsonStringList $manifest.host_permissions
            if ($manifest.name -match '^__MSG_') { $name = Resolve-LocaleMessage $verDir.FullName $manifest.name $defaultLocale }
        }
        $fromStore = ''; $disabled = ''; $installSrc = ''; $installTime = $null; $state = ''
        $st = $null
        if ($settings) { try { $st = $settings.$id } catch { $st = $null } }
        if ($st) {
            if ($st.from_webstore -ne $null) { $fromStore = [string]$st.from_webstore }
            if ($st.state -ne $null) { $state = [string]$st.state; if ([string]$st.state -eq '0') { $disabled = 'True' } else { $disabled = 'False' } }
            if ($st.path) { $installSrc = [string]$st.path }
            if ($st.install_parameter) { if ($installSrc) { $installSrc += '; ' }; $installSrc += [string]$st.install_parameter }
            if ($st.disable_reasons) { $disabled = "True ($($st.disable_reasons))" }
            $it = $null
            if ($st.install_time) { $it = $st.install_time }
            elseif ($st.first_install_time) { $it = $st.first_install_time }
            if ($it) { $installTime = ConvertFrom-WebKitTime $it }
            if (-not $updateUrl -and $st.manifest -and $st.manifest.update_url) { $updateUrl = [string]$st.manifest.update_url }
            if (-not $name -and $st.manifest -and $st.manifest.name) { $name = [string]$st.manifest.name }
        }
        if (-not $installTime -and $verDir) { $installTime = $verDir.CreationTime }
        $riskyList = @()
        $allPerm = "$perms, $hosts"
        foreach ($rk in @('<all_urls>', 'nativeMessaging', 'debugger', 'proxy', 'webRequest', 'webRequestBlocking', 'cookies', '*://*/*')) {
            if ($allPerm -match [regex]::Escape($rk)) { $riskyList += $rk }
        }
        $offStore = $false
        if ($updateUrl -and -not (Test-OfficialStoreUrl $updateUrl)) { $offStore = $true }
        if ($fromStore -eq 'False' -or $fromStore -eq 'false' -or $fromStore -eq '0') { $offStore = $true }
        $o = [pscustomobject]@{
            User = $Profile.User; Browser = $Profile.Browser; Profile = $Profile.Profile
            Id = $id; Name = $name; Version = $ver; Permissions = $perms; HostPermissions = $hosts
            UpdateUrl = $updateUrl; FromWebStore = $fromStore; Disabled = $disabled; State = $state
            InstallSource = $installSrc; InstallTime = $installTime
            OffStore = $offStore; RiskyPermissions = ($riskyList -join ', ')
        }
        $out += $o
        $label = "$($Profile.User)/$($Profile.Browser)/$($Profile.Profile) $name ($id)"
        if ($offStore -and $riskyList.Count) {
            if ($seenRisky -lt 40) { Add-BrowserFinding High $label "Off-store extension with risky permissions ($($riskyList -join ', ')); update_url=$updateUrl" }
            $seenRisky++
        } elseif ($offStore) {
            if ($seenRisky -lt 40) { Add-BrowserFinding Medium $label "Extension not from official web store (update_url=$updateUrl from_webstore=$fromStore)" }
            $seenRisky++
        } elseif ($riskyList.Count) {
            if ($seenRisky -lt 40) { Add-BrowserFinding Medium $label "Risky extension permissions: $($riskyList -join ', ')" }
            $seenRisky++
        }
    }
    $out
}

function Read-ChromiumSettings {
    param($Profile)
    $pref = Read-JsonFile (Join-Path $Profile.Path 'Preferences')
    $homepage = ''; $startup = ''; $searchName = ''; $searchUrl = ''; $proxyMode = ''; $proxyServer = ''; $proxyPac = ''
    if ($pref) {
        try { $homepage = [string]$pref.homepage } catch {}
        try {
            if ($pref.session) {
                $startup = ConvertTo-JsonStringList $pref.session.startup_urls
                if ($pref.session.restore_on_startup -ne $null) { $startup = "restore=$($pref.session.restore_on_startup); $startup" }
            }
        } catch {}
        try {
            $dsp = $pref.default_search_provider_data
            if ($dsp -and $dsp.template_url_data) {
                $searchName = [string]$dsp.template_url_data.short_name
                $searchUrl = [string]$dsp.template_url_data.url
                if (-not $searchName) { $searchName = [string]$dsp.template_url_data.keyword }
            } elseif ($pref.default_search_provider) {
                $searchName = [string]$pref.default_search_provider.name
                $searchUrl = [string]$pref.default_search_provider.search_url
            }
        } catch {}
        try {
            if ($pref.proxy) {
                $proxyMode = [string]$pref.proxy.mode
                $proxyServer = [string]$pref.proxy.server
                $proxyPac = [string]$pref.proxy.pac_url
            }
        } catch {}
    }
    if ($proxyMode -match '(?i)fixed_servers|pac_script' -or $proxyServer -or $proxyPac) {
        Add-BrowserFinding Medium "$($Profile.User)/$($Profile.Browser)/$($Profile.Profile) proxy" "Proxy set: mode=$proxyMode server=$proxyServer pac=$proxyPac"
    }
    [pscustomobject]@{
        User = $Profile.User; Browser = $Profile.Browser; Profile = $Profile.Profile
        Homepage = $homepage; StartupUrls = $startup; SearchName = $searchName; SearchUrl = $searchUrl
        ProxyMode = $proxyMode; ProxyServer = $proxyServer; ProxyPacUrl = $proxyPac
    }
}

function Save-RawDbCopy {
    param([string]$Source, [string]$User, [string]$Browser, [string]$ProfileName, [string]$Label, $List)
    $case = Get-BrowserCaseDir
    $destDir = Join-Path $case "browsers\raw\$User\$Browser\$ProfileName"
    $dest = Join-Path $destDir (Split-Path $Source -Leaf)
    if (Copy-SqliteSidecar $Source $dest) {
        $hash = Get-FileSha256Safe $dest
        $item = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
        $List.Add([pscustomobject]@{
            User = $User; Browser = $Browser; Profile = $ProfileName; Label = $Label
            Source = $Source; Dest = $dest; SHA256 = $hash
            SizeBytes = $(if ($item) { $item.Length } else { 0 }); Warning = 'Raw DB may contain secrets (cookie values, encrypted passwords). Handle as sensitive evidence. Parsed CSV/JSON never include those fields.'
        }) | Out-Null
        return $dest
    }
    return $null
}

function Get-WorkCopy {
    param([string]$Source, [string]$WorkRoot, [string]$Tag)
    if (-not (Test-Path -LiteralPath $Source)) { return $null }
    $dest = Join-Path $WorkRoot ($Tag + '_' + [IO.Path]::GetFileName($Source))
    if (Copy-SqliteSidecar $Source $dest) { return $dest }
    return $null
}


function Read-ChromiumHistoryDbs {
    param($Profile, $Engine, [string]$WorkRoot, $RawList, [bool]$DoRaw, [bool]$SkipHistory)
    $result = @{ History = @(); Downloads = @(); Searches = @(); Cookies = @(); Logins = @(); TopSites = @(); AutofillCounts = @() }
    if ($SkipHistory) { return $result }
    $days = Get-BrowserDays
    $lim = Get-BrowserHistoryLimit
    $cutoff = Get-WebKitCutoff $days
    $user = $Profile.User; $br = $Profile.Browser; $pr = $Profile.Profile
    $histSrc = Join-Path $Profile.Path 'History'
    $cookieSrc = Join-Path $Profile.Path 'Cookies'
    $loginSrc = Join-Path $Profile.Path 'Login Data'
    $topSrc = Join-Path $Profile.Path 'Top Sites'
    $webSrc = Join-Path $Profile.Path 'Web Data'
    $networkCookie = Join-BrowserPath $Profile.Path 'Network/Cookies'
    if (-not (Test-Path -LiteralPath $cookieSrc) -and (Test-Path -LiteralPath $networkCookie)) { $cookieSrc = $networkCookie }

    if ($DoRaw) {
        foreach ($pair in @(@($histSrc, 'History'), @($cookieSrc, 'Cookies'), @($loginSrc, 'Login Data'), @($topSrc, 'Top Sites'), @($webSrc, 'Web Data'))) {
            if (Test-Path -LiteralPath $pair[0]) { [void](Save-RawDbCopy $pair[0] $user $br $pr $pair[1] $RawList) }
        }
    }

    if (-not $Engine) { return $result }

    $hcopy = Get-WorkCopy $histSrc $WorkRoot "$user-$br-$pr-History"
    if ($hcopy) {
        $q = "SELECT u.url AS url, u.title AS title, u.visit_count AS visit_count, u.typed_count AS typed_count, v.visit_time AS visit_time, v.transition AS transition, v.visit_duration AS visit_duration FROM visits v JOIN urls u ON u.id = v.url WHERE v.visit_time >= $cutoff ORDER BY v.visit_time DESC LIMIT $lim;"
        $rows = Invoke-WFSqliteQuery $hcopy $q $Engine
        if (-not $rows) {
            $q2 = "SELECT url, title, visit_count, typed_count, last_visit_time AS visit_time FROM urls WHERE last_visit_time >= $cutoff ORDER BY last_visit_time DESC LIMIT $lim;"
            $rows = Invoke-WFSqliteQuery $hcopy $q2 $Engine
        }
        $ipHits = 0; $pasteHits = 0
        foreach ($r in @($rows)) {
            $when = ConvertFrom-WebKitTime $r.visit_time
            $url = [string]$r.url
            $result.History += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; VisitTime = $when; Url = $url; Title = [string]$r.title
                VisitCount = $r.visit_count; TypedCount = $r.typed_count; Transition = $r.transition; Duration = $r.visit_duration
            }
            $hostName = Get-UrlHost $url
            if ((Test-IpHost $hostName) -and $ipHits -lt 15) { Add-BrowserFinding Medium "$user/$br/$pr history" "URL with IP host: $url"; $ipHits++ }
            if ((Test-PasteOrTunnelUrl $url) -and $pasteHits -lt 15) { Add-BrowserFinding Medium "$user/$br/$pr history" "Paste/file-share/tunnel/CDN URL: $url"; $pasteHits++ }
        }
        $dq = "SELECT target_path, tab_url, tab_referrer_url, referrer, start_time, end_time, danger_type, mime_type, original_mime_type, received_bytes, total_bytes, state, opened FROM downloads ORDER BY start_time DESC LIMIT $lim;"
        $drows = Invoke-WFSqliteQuery $hcopy $dq $Engine
        if (-not $drows) {
            $drows = Invoke-WFSqliteQuery $hcopy "SELECT * FROM downloads ORDER BY start_time DESC LIMIT $lim;" $Engine
        }
        foreach ($d in @($drows)) {
            $st = ConvertFrom-WebKitTime $d.start_time
            if ($days -gt 0 -and $st -and $st.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-$days)) { continue }
            $target = [string]$d.target_path
            $tab = [string]$d.tab_url
            if (-not $tab) { $tab = [string]$d.referrer }
            $ref = [string]$d.referrer
            if ($d.tab_referrer_url) { if ($ref) { $ref = $ref + '; ' }; $ref = $ref + [string]$d.tab_referrer_url }
            $danger = $d.danger_type
            $result.Downloads += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; StartTime = $st; EndTime = (ConvertFrom-WebKitTime $d.end_time)
                TargetPath = $target; TabUrl = $tab; Referrer = $ref; DangerType = $danger
                MimeType = [string]$d.mime_type; ReceivedBytes = $d.received_bytes; TotalBytes = $d.total_bytes; State = $d.state
            }
            $from = $tab; if (-not $from) { $from = $ref }
            $hostName = Get-UrlHost $from
            $isHttp = $from -match '(?i)^http://'
            $isIp = Test-IpHost $hostName
            $isPaste = Test-PasteOrTunnelUrl $from
            if (Test-RiskyDownloadName $target $false -or (Test-RiskyDownloadName $from $false)) {
                $sev = 'Medium'
                if ($isHttp -or $isIp -or $isPaste) { $sev = 'High' }
                Add-BrowserFinding $sev "$user/$br/$pr download" "Downloaded $(Split-Path $target -Leaf) from $from"
            } elseif ((Test-RiskyDownloadName $target $true -or (Test-RiskyDownloadName $from $true)) -and ($isHttp -or $isIp -or $isPaste)) {
                Add-BrowserFinding High "$user/$br/$pr download" "Script (.js) downloaded from $from"
            }
            if ($danger -ne $null -and "$danger" -ne '' -and "$danger" -ne '0') {
                Add-BrowserFinding Medium "$user/$br/$pr download" "danger_type=$danger for $(Split-Path $target -Leaf) from $from"
            }
        }
        $sq = "SELECT k.term AS term, u.url AS url, u.last_visit_time AS last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id ORDER BY u.last_visit_time DESC LIMIT $lim;"
        foreach ($s in @(Invoke-WFSqliteQuery $hcopy $sq $Engine)) {
            $result.Searches += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; Term = [string]$s.term; Url = [string]$s.url
                LastVisit = (ConvertFrom-WebKitTime $s.last_visit_time)
            }
        }
    }

    $ccopy = Get-WorkCopy $cookieSrc $WorkRoot "$user-$br-$pr-Cookies"
    if ($ccopy) {
        $cq = "SELECT host_key AS domain, name, creation_utc, expires_utc, is_secure, is_httponly, samesite, path FROM cookies;"
        $crows = Invoke-WFSqliteQuery $ccopy $cq $Engine
        if (-not $crows) {
            $crows = Invoke-WFSqliteQuery $ccopy "SELECT host_key AS domain, name, creation_utc, expires_utc FROM cookies;" $Engine
        }
        $cLim = [Math]::Min($lim * 2, 20000)
        $n = 0
        foreach ($c in @($crows)) {
            $n++; if ($n -gt $cLim) { break }
            $result.Cookies += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; Domain = [string]$c.domain; Name = [string]$c.name
                Created = (ConvertFrom-WebKitTime $c.creation_utc); Expires = (ConvertFrom-WebKitTime $c.expires_utc)
                Secure = $c.is_secure; HttpOnly = $c.is_httponly; SameSite = $c.samesite; Path = [string]$c.path
            }
        }
    }

    $lcopy = Get-WorkCopy $loginSrc $WorkRoot "$user-$br-$pr-Logins"
    if ($lcopy) {
        $lq = "SELECT origin_url, username_value, date_created, date_last_used, times_used FROM logins;"
        foreach ($l in @(Invoke-WFSqliteQuery $lcopy $lq $Engine)) {
            $result.Logins += [pscustomobject]@{
                User = $user; Browser = $br; Profile = $pr; OriginUrl = [string]$l.origin_url
                Username = [string]$l.username_value; Created = (ConvertFrom-WebKitTime $l.date_created)
                LastUsed = (ConvertFrom-WebKitTime $l.date_last_used); TimesUsed = $l.times_used
            }
        }
    }

    $tcopy = Get-WorkCopy $topSrc $WorkRoot "$user-$br-$pr-TopSites"
    if ($tcopy) {
        $trows = Invoke-WFSqliteQuery $tcopy "SELECT url, title, url_rank FROM top_sites ORDER BY url_rank LIMIT 100;" $Engine
        foreach ($t in @($trows)) {
            $result.TopSites += [pscustomobject]@{ User = $user; Browser = $br; Profile = $pr; Url = [string]$t.url; Title = [string]$t.title; Rank = $t.url_rank }
        }
    }

    $wcopy = Get-WorkCopy $webSrc $WorkRoot "$user-$br-$pr-WebData"
    if ($wcopy) {
        $tables = @(Invoke-WFSqliteQuery $wcopy "SELECT name FROM sqlite_master WHERE type='table';" $Engine | ForEach-Object { [string]$_.name })
        foreach ($tn in @('autofill', 'autofill_profiles', 'credit_cards', 'local_stored_cvc', 'server_credit_cards')) {
            if ($tables -notcontains $tn) { continue }
            $cnt = Invoke-WFSqliteQuery $wcopy "SELECT COUNT(*) AS n FROM $tn;" $Engine
            $n = $null
            if ($cnt -and $cnt.Count) { try { $n = [int]$cnt[0].n } catch { $n = $null } }
            if ($n -ne $null) {
                $result.AutofillCounts += [pscustomobject]@{ User = $user; Browser = $br; Profile = $pr; Table = $tn; Count = $n }
            }
        }
    }
    $result
}

function Read-FirefoxExtensions {
    param($Profile)
    $out = @()
    $f = Join-Path $Profile.Path 'extensions.json'
    $j = Read-JsonFile $f
    if (-not $j) { return $out }
    $addons = @()
    try { $addons = @($j.addons) } catch { return $out }
    foreach ($a in $addons) {
        $type = [string]$a.type
        if ($type -and $type -ne 'extension' -and $type -ne 'theme' -and $type -ne 'locale') {
            # still include extensions / themes; skip dictionaries maybe
        }
        $name = ''
        try { if ($a.defaultLocale -and $a.defaultLocale.name) { $name = [string]$a.defaultLocale.name } } catch {}
        if (-not $name) { try { $name = [string]$a.name } catch {} }
        $src = [string]$a.sourceURI
        $signed = $a.signedState
        $active = $a.active
        $install = $null
        if ($a.installDate) { $install = ConvertFrom-PRTime $a.installDate } elseif ($a.signedDate) { $install = ConvertFrom-PRTime $a.signedDate }
        $id = [string]$a.id
        $o = [pscustomobject]@{
            User = $Profile.User; Browser = 'Firefox'; Profile = $Profile.Profile
            Id = $id; Name = $name; Version = [string]$a.version; Type = $type
            Active = $active; SourceUri = $src; SignedState = $signed
            Location = [string]$a.location; InstallTime = $install
            OffStore = $false; RiskyPermissions = ''
        }
        if ($src -and -not (Test-OfficialStoreUrl $src) -and $src -notmatch '(?i)^file:') {
            $o.OffStore = $true
            Add-BrowserFinding Medium "$($Profile.User)/Firefox/$($Profile.Profile) $name ($id)" "Firefox add-on sourceURI not addons.mozilla.org: $src"
        }
        $out += $o
    }
    $out
}

function Read-FirefoxPrefs {
    param($Profile)
    $homepage = ''; $proxyType = ''; $proxyHttp = ''; $proxySsl = ''; $proxyPac = ''; $socks = ''
    foreach ($fn in @('prefs.js', 'user.js')) {
        $f = Join-Path $Profile.Path $fn
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($line in Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) {
            if ($line -match 'user_pref\(\s*"(browser\.startup\.homepage)"\s*,\s*"([^"]*)"') { $homepage = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.type)"\s*,\s*(\d+)') { $proxyType = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.http)"\s*,\s*"([^"]*)"') { $proxyHttp = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.ssl)"\s*,\s*"([^"]*)"') { $proxySsl = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.autoconfig_url)"\s*,\s*"([^"]*)"') { $proxyPac = $Matches[2] }
            elseif ($line -match 'user_pref\(\s*"(network\.proxy\.socks)"\s*,\s*"([^"]*)"') { $socks = $Matches[2] }
        }
    }
    if ($proxyType -in @('1', '2', '4') -or $proxyHttp -or $proxyPac -or $socks) {
        Add-BrowserFinding Medium "$($Profile.User)/Firefox/$($Profile.Profile) proxy" "Firefox proxy set: type=$proxyType http=$proxyHttp ssl=$proxySsl pac=$proxyPac socks=$socks"
    }
    [pscustomobject]@{
        User = $Profile.User; Browser = 'Firefox'; Profile = $Profile.Profile
        Homepage = $homepage; StartupUrls = ''; SearchName = ''; SearchUrl = ''
        ProxyMode = $proxyType; ProxyServer = $(@($proxyHttp, $proxySsl, $socks) | Where-Object { $_ } | Select-Object -First 3) -join '; '
        ProxyPacUrl = $proxyPac
    }
}

function Read-FirefoxDbs {
    param($Profile, $Engine, [string]$WorkRoot, $RawList, [bool]$DoRaw, [bool]$SkipHistory)
    $result = @{ History = @(); Downloads = @(); Cookies = @(); Logins = @() }
    if ($SkipHistory) { return $result }
    $days = Get-BrowserDays; $lim = Get-BrowserHistoryLimit; $cutoff = Get-PRTimeCutoff $days
    $user = $Profile.User; $pr = $Profile.Profile
    $places = Join-Path $Profile.Path 'places.sqlite'
    $cookies = Join-Path $Profile.Path 'cookies.sqlite'
    $logins = Join-Path $Profile.Path 'logins.json'
    if ($DoRaw) {
        foreach ($pair in @(@($places, 'places.sqlite'), @($cookies, 'cookies.sqlite'))) {
            if (Test-Path -LiteralPath $pair[0]) { [void](Save-RawDbCopy $pair[0] $user 'Firefox' $pr $pair[1] $RawList) }
        }
        if (Test-Path -LiteralPath $logins) {
            $case = Get-BrowserCaseDir
            $destDir = Join-Path $case "browsers\raw\$user\Firefox\$pr"
            $dest = Join-Path $destDir 'logins.json'
            if (Copy-LockedFile $logins $dest) {
                $RawList.Add([pscustomobject]@{
                    User = $user; Browser = 'Firefox'; Profile = $pr; Label = 'logins.json'; Source = $logins; Dest = $dest
                    SHA256 = (Get-FileSha256Safe $dest); SizeBytes = (Get-Item $dest).Length
                    Warning = 'Raw logins.json contains encrypted username/password blobs. Parsed CSV has only origin URL + created time (no secrets).'
                }) | Out-Null
            }
        }
    }
    if (-not $Engine) {
        # still parse logins.json metadata without sqlite
    }
    $pcopy = Get-WorkCopy $places $WorkRoot "$user-Firefox-$pr-places"
    if ($pcopy -and $Engine) {
        $q = "SELECT p.url AS url, p.title AS title, p.visit_count AS visit_count, p.typed AS typed_count, v.visit_date AS visit_time, v.visit_type AS transition FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id WHERE v.visit_date >= $cutoff ORDER BY v.visit_date DESC LIMIT $lim;"
        $rows = Invoke-WFSqliteQuery $pcopy $q $Engine
        if (-not $rows) {
            $rows = Invoke-WFSqliteQuery $pcopy "SELECT url, title, visit_count, typed AS typed_count, last_visit_date AS visit_time FROM moz_places WHERE last_visit_date >= $cutoff ORDER BY last_visit_date DESC LIMIT $lim;" $Engine
        }
        $ipHits = 0; $pasteHits = 0
        foreach ($r in @($rows)) {
            $when = ConvertFrom-PRTime $r.visit_time
            $url = [string]$r.url
            $result.History += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; VisitTime = $when; Url = $url; Title = [string]$r.title
                VisitCount = $r.visit_count; TypedCount = $r.typed_count; Transition = $r.transition; Duration = ''
            }
            $hostName = Get-UrlHost $url
            if ((Test-IpHost $hostName) -and $ipHits -lt 15) { Add-BrowserFinding Medium "$user/Firefox/$pr history" "URL with IP host: $url"; $ipHits++ }
            if ((Test-PasteOrTunnelUrl $url) -and $pasteHits -lt 15) { Add-BrowserFinding Medium "$user/Firefox/$pr history" "Paste/file-share/tunnel/CDN URL: $url"; $pasteHits++ }
        }
        $dq = "SELECT p.url AS url, n.name AS anno, a.content AS content, a.dateAdded AS dateAdded, a.lastModified AS lastModified FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id WHERE n.name IN ('downloads/destinationFileURI','downloads/metaData');"
        $byPlace = @{}
        foreach ($d in @(Invoke-WFSqliteQuery $pcopy $dq $Engine)) {
            $key = [string]$d.url
            if (-not $byPlace.ContainsKey($key)) { $byPlace[$key] = @{ Url = $key; Dest = ''; Meta = ''; DateAdded = $d.dateAdded; LastModified = $d.lastModified } }
            if ($d.anno -eq 'downloads/destinationFileURI') { $byPlace[$key].Dest = [string]$d.content }
            elseif ($d.anno -eq 'downloads/metaData') { $byPlace[$key].Meta = [string]$d.content }
            if ($d.dateAdded) { $byPlace[$key].DateAdded = $d.dateAdded }
        }
        foreach ($k in $byPlace.Keys) {
            $d = $byPlace[$k]
            $st = ConvertFrom-PRTime $d.DateAdded
            $target = $d.Dest -replace '^file:///', '' -replace '/', '\'
            try { $target = [Uri]::UnescapeDataString($target) } catch {}
            $result.Downloads += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; StartTime = $st; EndTime = (ConvertFrom-PRTime $d.LastModified)
                TargetPath = $target; TabUrl = $d.Url; Referrer = ''; DangerType = ''
                MimeType = ''; ReceivedBytes = ''; TotalBytes = ''; State = $d.Meta
            }
            $from = $d.Url
            $hostName = Get-UrlHost $from
            $isHttp = $from -match '(?i)^http://'
            $isIp = Test-IpHost $hostName
            $isPaste = Test-PasteOrTunnelUrl $from
            if (Test-RiskyDownloadName $target $false -or (Test-RiskyDownloadName $from $false)) {
                $sev = 'Medium'
                if ($isHttp -or $isIp -or $isPaste) { $sev = 'High' }
                Add-BrowserFinding $sev "$user/Firefox/$pr download" "Downloaded $(Split-Path $target -Leaf) from $from"
            }
        }
    }
    $ccopy = Get-WorkCopy $cookies $WorkRoot "$user-Firefox-$pr-cookies"
    if ($ccopy -and $Engine) {
        $cq = "SELECT host AS domain, name, creationTime, expiry, isSecure, isHttpOnly, sameSite, path FROM moz_cookies;"
        $cLim = [Math]::Min($lim * 2, 20000); $n = 0
        foreach ($c in @(Invoke-WFSqliteQuery $ccopy $cq $Engine)) {
            $n++; if ($n -gt $cLim) { break }
            $result.Cookies += [pscustomobject]@{
                User = $user; Browser = 'Firefox'; Profile = $pr; Domain = [string]$c.domain; Name = [string]$c.name
                Created = (ConvertFrom-PRTime $c.creationTime); Expires = (ConvertFrom-UnixSeconds $c.expiry)
                Secure = $c.isSecure; HttpOnly = $c.isHttpOnly; SameSite = $c.sameSite; Path = [string]$c.path
            }
        }
    }
    if (Test-Path -LiteralPath $logins) {
        $lj = Read-JsonFile $logins
        if ($lj -and $lj.logins) {
            foreach ($l in @($lj.logins)) {
                $created = $null
                if ($l.timeCreated) {
                    # timeCreated is milliseconds since epoch in logins.json
                    try { $created = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$l.timeCreated).LocalDateTime } catch {
                        $created = ConvertFrom-PRTime $l.timeCreated
                    }
                }
                $result.Logins += [pscustomobject]@{
                    User = $user; Browser = 'Firefox'; Profile = $pr; OriginUrl = [string]$l.hostname
                    Username = ''; Created = $created
                    LastUsed = $null; TimesUsed = $l.timesUsed
                }
            }
        }
    }
    $result
}


function Get-PolicyValues([string]$KeyPath, [string]$Scope, [string]$User, [string]$Browser) {
    $rows = @()
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $rows }
    try {
        $item = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        foreach ($n in $item.GetValueNames()) {
            $v = $item.GetValue($n)
            if ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join '; ' }
            $rows += [pscustomobject]@{
                User = $User; Browser = $Browser; Scope = $Scope; Key = $KeyPath; Name = $n; Value = [string]$v
            }
        }
        foreach ($sk in Get-ChildItem -LiteralPath $KeyPath -ErrorAction SilentlyContinue) {
            $rows += Get-PolicyValues $sk.PSPath $Scope $User $Browser
        }
    } catch {}
    $rows
}

function Read-BrowserPolicies {
    $out = @()
    $machine = @(
        @{ Browser = 'Chrome'; Key = 'HKLM:\SOFTWARE\Policies\Google\Chrome' },
        @{ Browser = 'Edge'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' },
        @{ Browser = 'Brave'; Key = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' },
        @{ Browser = 'Firefox'; Key = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' },
        @{ Browser = 'Internet Explorer'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer' },
        @{ Browser = 'Legacy Edge'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge' }
    )
    foreach ($m in $machine) { $out += Get-PolicyValues $m.Key 'HKLM' '' $m.Browser }

    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) {
        $hives = @(Get-UserHiveRoots)
    } else {
        $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; SID = ''; Source = 'HKCU' })
    }
    $rel = @(
        @{ Browser = 'Chrome'; Rel = 'Software\Policies\Google\Chrome' },
        @{ Browser = 'Edge'; Rel = 'Software\Policies\Microsoft\Edge' },
        @{ Browser = 'Brave'; Rel = 'Software\Policies\BraveSoftware\Brave' },
        @{ Browser = 'Firefox'; Rel = 'Software\Policies\Mozilla\Firefox' },
        @{ Browser = 'Internet Explorer'; Rel = 'Software\Policies\Microsoft\Internet Explorer' },
        @{ Browser = 'Legacy Edge'; Rel = 'Software\Policies\Microsoft\MicrosoftEdge' }
    )
    foreach ($h in $hives) {
        foreach ($r in $rel) {
            $k = ($h.Root.TrimEnd('\') + '\' + $r.Rel)
            $out += Get-PolicyValues $k "User:$($h.Source)" $h.User $r.Browser
        }
    }

    # Firefox policies.json next to the install
    $fxBins = @(Get-InstalledBrowserBins | Where-Object { $_.Browser -eq 'Firefox' })
    foreach ($b in $fxBins) {
        $dir = Split-Path -Parent $b.Path
        $pj = Join-BrowserPath $dir 'distribution/policies.json'
        if (Test-Path -LiteralPath $pj) {
            $raw = ''
            try { $raw = Get-Content -LiteralPath $pj -Raw -Encoding UTF8 } catch {}
            $out += [pscustomobject]@{
                User = ''; Browser = 'Firefox'; Scope = "File:$pj"; Key = $pj; Name = 'policies.json'; Value = $raw
            }
        }
    }

    foreach ($row in $out) {
        if ($row.Key -match 'ExtensionInstallForcelist' -or $row.Name -match 'ExtensionInstallForcelist' -or ($row.Key -match 'ExtensionSettings' -and $row.Value -match 'force_installed|force-installed')) {
            $idPart = $row.Value
            $official = Test-OfficialStoreUrl $row.Value
            $sev = 'Medium'
            if ($row.Value -and -not $official -and $row.Value -match 'https?://') { $sev = 'High' }
            Add-BrowserFinding $sev "Forced extension ($($row.Browser)/$($row.Scope))" "$($row.Name)=$idPart"
        }
        if ($row.Name -match '(?i)Proxy' -and $row.Value) {
            Add-BrowserFinding Medium "Browser policy proxy ($($row.Browser))" "$($row.Key) $($row.Name)=$($row.Value)"
        }
    }
    $out
}


# ---- Internet Explorer / legacy Edge (EdgeHTML / UWP) -----------------------
# WebCacheV01.dat is an ESE database typically locked by dllhost/taskhostw.
# History inside it is NOT parsed here (esent.dll interop is too risky on a live host).
# We copy it out (VSS via esentutl /y /vss when admin, else a read-share copy) for offline
# analysis. Processes are never killed. Cheap artifacts (TypedURLs, BHOs, settings) are parsed.

function Get-EsentutlPath {
    if ($env:SystemRoot) {
        $c = Join-Path $env:SystemRoot 'System32\esentutl.exe'
        if (Test-Path -LiteralPath $c) { return $c }
    }
    $cmd = Get-Command esentutl.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Copy-EseFile {
    param([string]$Source, [string]$Dest)
    $result = [pscustomobject]@{ Ok = $false; Method = 'None'; Error = ''; Dest = $Dest }
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { $result.Error = 'Source missing'; return $result }
    $dir = Split-Path -Parent $Dest
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $esent = Get-EsentutlPath
    $isAdmin = $false
    if ($Global:WF -and $Global:WF.IsAdmin) { $isAdmin = [bool]$Global:WF.IsAdmin }
    if ($isAdmin -and $esent) {
        try {
            $out = & $esent /y $Source /d $Dest /vss /o 2>&1
            if ((Test-Path -LiteralPath $Dest) -and ((Get-Item -LiteralPath $Dest).Length -gt 0)) {
                $result.Ok = $true; $result.Method = 'esentutl /y /vss'
                return $result
            }
            $result.Error = "esentutl /y /vss did not produce a file: $out"
        } catch { $result.Error = "esentutl /vss: $($_.Exception.Message)" }
    }
    if (Copy-LockedFile $Source $Dest) {
        $result.Ok = $true
        if ($result.Method -eq 'None') { $result.Method = 'FileShare.ReadWrite' }
        else { $result.Method = $result.Method + '; fallback FileShare.ReadWrite' }
        $result.Error = ''
        return $result
    }
    if (-not $result.Error) { $result.Error = 'Copy failed; WebCache is typically locked by dllhost.exe or taskhostw.exe. Processes were not terminated.' }
    $result.Method = 'Failed'
    return $result
}

function Get-EseHeaderState([string]$CopyPath) {
    $esent = Get-EsentutlPath
    if (-not $esent -or -not (Test-Path -LiteralPath $CopyPath)) { return '' }
    try {
        $out = & $esent /mh $CopyPath /o 2>&1 | Out-String
        if ($out -match '(?im)^\s*State:\s*(.+)$') { return $Matches[1].Trim() }
        return ''
    } catch { return '' }
}

function Get-LikelyWebCacheLockers {
    $names = @('dllhost', 'taskhostw', 'iexplore', 'MicrosoftEdge', 'RuntimeBroker')
    $found = @()
    foreach ($n in $names) {
        foreach ($p in @(Get-Process -Name $n -ErrorAction SilentlyContinue)) {
            $found += "$($p.Name):$($p.Id)"
        }
    }
    return ($found -join ', ')
}

function Copy-WebCacheForUser {
    param([string]$User, [string]$UserHome, $RawList, [bool]$DoRaw)
    $rel = 'AppData\Local\Microsoft\Windows\WebCache'
    $dir = Join-BrowserPath $UserHome $rel
    $dat = Join-BrowserPath $dir 'WebCacheV01.dat'
    $row = [pscustomobject]@{
        User = $User; Browser = 'IE/Legacy Edge'; Path = $dat; Present = $false
        SizeBytes = 0; LastWriteTime = $null; Locked = $false; CopyMethod = ''; Dest = ''; SHA256 = ''
        SidecarsCopied = ''; EseState = ''; Error = ''; LikelyLockers = ''
        Note = 'ESE database (not parsed). Offline: NirSoft BrowsingHistoryView or ESEDatabaseView (not bundled). Raw copy may include cached content and URLs with tokens - treat as sensitive.'
    }
    if (-not (Test-Path -LiteralPath $dat)) {
        if (Test-Path -LiteralPath $dir) { $row.Present = $false; $row.Error = "WebCache folder exists but WebCacheV01.dat is missing: $dir"; $row.Path = $dir }
        return $row
    }
    $item = Get-Item -LiteralPath $dat -Force -ErrorAction SilentlyContinue
    $row.Present = $true
    if ($item) { $row.SizeBytes = $item.Length; $row.LastWriteTime = $item.LastWriteTime }
    $row.LikelyLockers = Get-LikelyWebCacheLockers

    $case = Get-BrowserCaseDir
    $destDir = Join-Path $case "browsers\raw\$User\IE\WebCache"
    $dest = Join-Path $destDir 'WebCacheV01.dat'
    $copy = Copy-EseFile -Source $dat -Dest $dest
    $row.CopyMethod = $copy.Method
    if (-not $copy.Ok) {
        $row.Locked = $true
        $row.Error = $copy.Error
        Write-BrowserLog "WebCache copy failed for $User : $($copy.Error)"
        return $row
    }
    $row.Dest = $dest
    $row.SHA256 = Get-FileSha256Safe $dest
    $row.EseState = Get-EseHeaderState $dest

    $side = @()
    $patterns = @('WebCacheV01.jfm', 'WebCacheV01*.jfm', 'V01*.log', 'V01.chk', '*.jrs')
    $copiedNames = @()
    foreach ($pat in $patterns) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Force -File -Filter $pat -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq 'WebCacheV01.dat') { continue }
            if ($copiedNames -contains $f.Name) { continue }
            $sd = Join-Path $destDir $f.Name
            $sc = Copy-EseFile -Source $f.FullName -Dest $sd
            if ($sc.Ok) {
                $copiedNames += $f.Name
                $side += ("{0} SHA256={1}" -f $f.Name, (Get-FileSha256Safe $sd))
                if ($DoRaw -or $true) {
                    # sidecars always accompany a successful dat copy
                }
            }
        }
    }
    $row.SidecarsCopied = ($side -join '; ')
    if ($null -ne $RawList) {
        [void]$RawList.Add([pscustomobject]@{
            User = $User; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'; Label = 'WebCacheV01.dat'
            Source = $dat; Dest = $dest; SHA256 = $row.SHA256; SizeBytes = $row.SizeBytes
            Warning = $row.Note
        })
        foreach ($n in $copiedNames) {
            $sd = Join-Path $destDir $n
            [void]$RawList.Add([pscustomobject]@{
                User = $User; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'; Label = $n
                Source = (Join-BrowserPath $dir $n); Dest = $sd; SHA256 = (Get-FileSha256Safe $sd)
                SizeBytes = $(if (Test-Path -LiteralPath $sd) { (Get-Item -LiteralPath $sd).Length } else { 0 })
                Warning = $row.Note
            })
        }
    }
    $row
}

function Get-IeVersionInfo {
    $svc = ''; $ver = ''; $exe = ''; $exeVer = ''
    try {
        $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Internet Explorer' -ErrorAction SilentlyContinue
        if ($p) {
            if ($p.svcVersion) { $svc = [string]$p.svcVersion }
            if ($p.Version) { $ver = [string]$p.Version }
        }
    } catch {}
    foreach ($base in @(${env:ProgramFiles}, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $c = Join-BrowserPath $base 'Internet Explorer\iexplore.exe'
        if (Test-Path -LiteralPath $c) { $exe = $c; $exeVer = Get-ExeVersion $c; break }
    }
    [pscustomobject]@{ Product = 'Internet Explorer'; SvcVersion = $svc; Version = $ver; ExePath = $exe; ExeVersion = $exeVer }
}

function Read-TypedUrlsFromHive {
    param([string]$HiveRoot, [string]$User)
    $out = @()
    $urlsKey = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\TypedURLs'
    $timeKey = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\TypedURLsTime'
    if (-not (Test-Path -LiteralPath $urlsKey -ErrorAction SilentlyContinue)) { return $out }
    $days = Get-BrowserDays
    $cutoff = [DateTime]::UtcNow.AddDays(-$days)
    $times = @{}
    if (Test-Path -LiteralPath $timeKey -ErrorAction SilentlyContinue) {
        try {
            $ti = Get-Item -LiteralPath $timeKey -ErrorAction Stop
            foreach ($n in $ti.GetValueNames()) { $times[$n] = ConvertFrom-FileTimeValue ($ti.GetValue($n)) }
        } catch {}
    }
    try {
        $ui = Get-Item -LiteralPath $urlsKey -ErrorAction Stop
        foreach ($n in $ui.GetValueNames()) {
            $url = [string]$ui.GetValue($n)
            $utc = $null
            if ($times.ContainsKey($n)) { $utc = $times[$n] }
            if ($utc -and $utc.ToUniversalTime() -lt $cutoff) { continue }
            $local = $null
            if ($utc) { $local = $utc.ToLocalTime() }
            $out += [pscustomobject]@{
                User = $User; Browser = 'Internet Explorer'; Url = $url; ValueName = $n
                TypedTime = $local
                TypedTimeUtc = $(if ($utc) { $utc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' } else { '' })
                Hive = $HiveRoot
            }
            $hostName = Get-UrlHost $url
            if (Test-IpHost $hostName) { Add-BrowserFinding Medium "$User/IE TypedURL" "Typed URL to bare IP: $url" }
        }
    } catch {}
    $out
}

function Read-IeSettingsFromHive {
    param([string]$HiveRoot, [string]$User)
    $main = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Main'
    $inet = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $scopes = $HiveRoot.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\SearchScopes'
    $start = ''; $searchPage = ''; $defaultPage = ''; $searchBar = ''
    $proxyEnable = ''; $proxyServer = ''; $autoConfig = ''; $searchName = ''; $searchUrl = ''
    try {
        if (Test-Path -LiteralPath $main -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty -LiteralPath $main -ErrorAction SilentlyContinue
            if ($p) {
                if ($p.'Start Page') { $start = [string]$p.'Start Page' }
                if ($p.'Search Page') { $searchPage = [string]$p.'Search Page' }
                if ($p.Default_Page_URL) { $defaultPage = [string]$p.Default_Page_URL }
                if ($p.'Search Bar') { $searchBar = [string]$p.'Search Bar' }
            }
        }
    } catch {}
    try {
        if (Test-Path -LiteralPath $inet -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty -LiteralPath $inet -ErrorAction SilentlyContinue
            if ($p) {
                if ($p.ProxyEnable -ne $null) { $proxyEnable = [string]$p.ProxyEnable }
                if ($p.ProxyServer) { $proxyServer = [string]$p.ProxyServer }
                if ($p.AutoConfigURL) { $autoConfig = [string]$p.AutoConfigURL }
            }
        }
    } catch {}
    try {
        if (Test-Path -LiteralPath $scopes -ErrorAction SilentlyContinue) {
            $defId = $null
            $sp = Get-ItemProperty -LiteralPath $scopes -ErrorAction SilentlyContinue
            if ($sp -and $sp.DefaultScope) { $defId = [string]$sp.DefaultScope }
            $use = $scopes
            if ($defId) { $use = Join-Path $scopes $defId }
            if (Test-Path -LiteralPath $use -ErrorAction SilentlyContinue) {
                $d = Get-ItemProperty -LiteralPath $use -ErrorAction SilentlyContinue
                if ($d) {
                    if ($d.DisplayName) { $searchName = [string]$d.DisplayName }
                    if ($d.URL) { $searchUrl = [string]$d.URL }
                }
            }
        }
    } catch {}
    if ($proxyEnable -eq '1' -or $proxyServer -or $autoConfig) {
        Add-BrowserFinding Medium "$User/IE proxy" "IE/WinINET proxy set: ProxyEnable=$proxyEnable server=$proxyServer pac=$autoConfig"
    }
    [pscustomobject]@{
        User = $User; Browser = 'Internet Explorer'; Profile = 'HKCU'
        Homepage = $start; StartupUrls = $defaultPage; SearchName = $(if ($searchName) { $searchName } else { $searchPage })
        SearchUrl = $(if ($searchUrl) { $searchUrl } else { $searchBar })
        ProxyMode = $(if ($proxyEnable -eq '1') { 'ProxyEnable=1' } elseif ($autoConfig) { 'PAC' } else { $proxyEnable })
        ProxyServer = $proxyServer; ProxyPacUrl = $autoConfig
    }
}

function Resolve-ClsidServer([string]$Clsid) {
    $name = ''; $dll = ''
    $roots = @('HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID', 'HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID')
    foreach ($r in $roots) {
        $k = Join-Path $r $Clsid
        if (-not (Test-Path -LiteralPath $k -ErrorAction SilentlyContinue)) { continue }
        try {
            $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($p -and $p.'(default)' -and -not $name) { $name = [string]$p.'(default)' }
            # PS 5.1 default value
            if (-not $name) {
                $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
                if ($item) { $name = [string]$item.GetValue('') }
            }
        } catch {}
        $inproc = Join-Path $k 'InprocServer32'
        if (Test-Path -LiteralPath $inproc -ErrorAction SilentlyContinue) {
            try {
                $ip = Get-Item -LiteralPath $inproc -ErrorAction SilentlyContinue
                if ($ip) { $v = [string]$ip.GetValue(''); if ($v) { $dll = $v } }
            } catch {}
        }
        if ($name -or $dll) { break }
    }
    if ($dll) { $dll = [Environment]::ExpandEnvironmentVariables($dll) }
    [pscustomobject]@{ Name = $name; Dll = $dll }
}

function Read-IeBhos {
    $out = @()
    $keys = @(
        @{ Scope = 'HKLM'; Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' },
        @{ Scope = 'HKLM-WOW64'; Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' }
    )
    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $keys += @{ Scope = "HKCU:$($h.User)"; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects') }
        $keys += @{ Scope = "HKCU-WOW64:$($h.User)"; Key = ($h.Root.TrimEnd('\') + '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects') }
    }
    $seen = @{}
    foreach ($k in $keys) {
        if (-not (Test-Path -LiteralPath $k.Key -ErrorAction SilentlyContinue)) { continue }
        foreach ($sk in Get-ChildItem -LiteralPath $k.Key -ErrorAction SilentlyContinue) {
            $id = $sk.PSChildName
            $uniq = "$($k.Scope)|$id"
            if ($seen.ContainsKey($uniq)) { continue }
            $seen[$uniq] = $true
            $res = Resolve-ClsidServer $id
            $sig = [pscustomobject]@{ SigStatus = ''; Signer = ''; SHA256 = '' }
            if ($res.Dll -and (Get-Command Get-SigInfo -ErrorAction SilentlyContinue) -and -not ($Global:WF -and $Global:WF.Quick)) {
                $sig = Get-SigInfo $res.Dll
            }
            $unknown = (-not $res.Name -and -not $res.Dll)
            $unsigned = ($sig.SigStatus -and $sig.SigStatus -ne 'Valid')
            $nonMs = ($res.Dll -and $sig.Signer -and $sig.Signer -notmatch 'O=Microsoft')
            if ($unknown -or $unsigned -or $nonMs) {
                $why = @()
                if ($unknown) { $why += 'unresolved CLSID (no name/DLL)' }
                if ($unsigned) { $why += "signature $($sig.SigStatus)" }
                if ($nonMs) { $why += "non-Microsoft signer: $($sig.Signer)" }
                Add-BrowserFinding Medium "IE BHO $id" ("$($k.Scope) $($res.Name) $($res.Dll) - " + ($why -join '; '))
            }
            $out += [pscustomobject]@{
                Scope = $k.Scope; Clsid = $id; Name = $res.Name; Dll = $res.Dll
                SigStatus = $sig.SigStatus; Signer = $sig.Signer; SHA256 = $sig.SHA256
            }
        }
    }
    $out
}

function Read-IeExtensionsAndToolbars {
    $out = @()
    $specs = @(
        @{ Kind = 'Extension'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions' },
        @{ Kind = 'Extension'; Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Extensions' },
        @{ Kind = 'Toolbar'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Toolbar' },
        @{ Kind = 'ExplorerBar'; Key = 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Explorer Bars' }
    )
    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $specs += @{ Kind = 'Extension'; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Extensions'); ScopeUser = $h.User }
        $specs += @{ Kind = 'Toolbar'; Key = ($h.Root.TrimEnd('\') + '\Software\Microsoft\Internet Explorer\Toolbar'); ScopeUser = $h.User }
    }
    foreach ($sp in $specs) {
        if (-not (Test-Path -LiteralPath $sp.Key -ErrorAction SilentlyContinue)) { continue }
        $user = ''
        if ($sp.ContainsKey('ScopeUser')) { $user = $sp.ScopeUser }
        try {
            $item = Get-Item -LiteralPath $sp.Key -ErrorAction Stop
            foreach ($n in $item.GetValueNames()) {
                $val = [string]$item.GetValue($n)
                $clsid = $n; $dll = ''; $name = $val
                if ($n -match '^\{') { $res = Resolve-ClsidServer $n; if ($res.Name) { $name = $res.Name }; $dll = $res.Dll }
                $out += [pscustomobject]@{ User = $user; Kind = $sp.Kind; Key = $sp.Key; Clsid = $clsid; Name = $name; Value = $val; Dll = $dll }
            }
        } catch {}
        foreach ($sk in Get-ChildItem -LiteralPath $sp.Key -ErrorAction SilentlyContinue) {
            $p = $null
            try { $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue } catch {}
            $name = ''; $clsid = $sk.PSChildName; $exec = ''; $dll = ''
            if ($p) {
                foreach ($prop in @('ButtonText', 'MenuText', 'BandName', 'Name')) { if ($p.$prop) { $name = [string]$p.$prop; break } }
                if ($p.CLSID) { $clsid = [string]$p.CLSID }
                if ($p.Exec) { $exec = [string]$p.Exec }
                if ($p.ClsidExtension) { $clsid = [string]$p.ClsidExtension }
            }
            $res = Resolve-ClsidServer $clsid
            if (-not $name -and $res.Name) { $name = $res.Name }
            if ($res.Dll) { $dll = $res.Dll }
            $out += [pscustomobject]@{ User = $user; Kind = $sp.Kind; Key = $sk.PSPath; Clsid = $clsid; Name = $name; Value = $exec; Dll = $dll }
        }
    }
    $out
}

function Get-LegacyEdgeInfo {
    param([string]$User, [string]$UserHome)
    $family = 'Microsoft.MicrosoftEdge_8wekyb3d8bbwe'
    $pkgDir = Join-BrowserPath $UserHome "AppData\Local\Packages\$family"
    $sysDir = $null
    if ($env:SystemRoot) { $sysDir = Join-BrowserPath $env:SystemRoot "SystemApps\$family" }
    $present = $false
    $install = ''
    $version = ''
    try {
        $pkg = $null
        if ($Global:WF -and $Global:WF.IsAdmin) {
            $pkg = Get-AppxPackage -AllUsers -Name 'Microsoft.MicrosoftEdge' -ErrorAction SilentlyContinue | Where-Object { $_.PackageFamilyName -eq $family -or $_.Name -eq 'Microsoft.MicrosoftEdge' } | Select-Object -First 1
        }
        if (-not $pkg) { $pkg = Get-AppxPackage -Name 'Microsoft.MicrosoftEdge' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Microsoft.MicrosoftEdge' } | Select-Object -First 1 }
        if ($pkg) { $present = $true; $install = [string]$pkg.InstallLocation; $version = [string]$pkg.Version }
    } catch {}
    if (-not $present -and $sysDir -and (Test-Path -LiteralPath $sysDir)) { $present = $true; $install = $sysDir }
    if (Test-Path -LiteralPath $pkgDir) { $present = $true }

    $listing = @()
    if (Test-Path -LiteralPath $pkgDir) {
        $max = 250; $n = 0
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($pkgDir)
        try {
            while ($queue.Count -gt 0 -and $n -le $max) {
                $cur = [string]$queue.Dequeue()
                $children = @()
                try { $children = [IO.Directory]::GetFileSystemEntries($cur) } catch { continue }
                foreach ($e in $children) {
                    $n++; if ($n -gt $max) { break }
                    $rel = $e.Substring($pkgDir.Length).TrimStart('\', '/')
                    $depth = @($rel -split '[\\/]' | Where-Object { $_ }).Count
                    $isDir = $false
                    try { $isDir = [IO.Directory]::Exists($e) } catch {}
                    if ($isDir -and $depth -lt 4) { $queue.Enqueue($e) }
                    if ($depth -gt 4) { continue }
                    $size = $null; $mtime = $null
                    try {
                        if ($isDir) { $mtime = [IO.Directory]::GetLastWriteTime($e) }
                        else { $fi = [IO.FileInfo]$e; $size = $fi.Length; $mtime = $fi.LastWriteTime }
                    } catch {}
                    $listing += [pscustomobject]@{
                        User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                        DataRoot = $pkgDir; RelativePath = $rel; Type = $(if ($isDir) { 'Directory' } else { 'File' })
                        SizeBytes = $size; LastWriteTime = $mtime
                    }
                }
            }
        } catch {
            $listing += [pscustomobject]@{
                User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                DataRoot = $pkgDir; RelativePath = '(listing failed)'; Type = 'Error'; SizeBytes = $null; LastWriteTime = $null
            }
        }
        if ($n -gt $max) {
            $listing += [pscustomobject]@{
                User = $User; Package = $family; Present = $true; InstallLocation = $install; Version = $version
                DataRoot = $pkgDir; RelativePath = "(truncated after $max entries)"; Type = 'Note'; SizeBytes = $null; LastWriteTime = $null
            }
        }
    }
    if (-not $listing) {
        $listing += [pscustomobject]@{
            User = $User; Package = $family; Present = $present; InstallLocation = $install; Version = $version
            DataRoot = $pkgDir; RelativePath = $(if ($present) { '(no user data folder)' } else { '(package not found)' })
            Type = 'Note'; SizeBytes = $null; LastWriteTime = $null
        }
    }
    $listing
}

function Invoke-CollectorBrowsers {
    $case = Get-BrowserCaseDir
    $work = Join-Path $case 'browsers\_work'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $rawList = New-Object System.Collections.ArrayList
    $engine = Get-SqliteEngine
    $doRaw = $false
    if ($Global:WF -and $Global:WF.BrowserRawCopy) { $doRaw = $true }
    if (-not $engine) { $doRaw = $true }
    $skipHist = $false
    if ($Global:WF -and $Global:WF.SkipBrowserHistory) { $skipHist = $true }

    $statusNote = ''
    if ($engine) { $statusNote = "SQLite: $($engine.Kind) ($($engine.Path))" }
    else {
        $statusNote = 'SQLite: none - no sqlite3.exe in tools\, PSSQLite, or System.Data.SQLite. History/downloads/cookies/logins were not parsed. Raw DB copies (if any) are under browsers\raw\ for offline analysis. Place sqlite3.exe from https://www.sqlite.org/download.html in tools\ and re-run.'
        Write-Warning $statusNote
        Write-BrowserLog $statusNote
    }
    if ($skipHist) { $statusNote = ($statusNote + ' | -SkipBrowserHistory: history/downloads/cookies/logins/TypedURLs/WebCache not collected.') }
    $statusNote = ($statusNote + ' | IE/legacy Edge WebCacheV01.dat is raw-copied only (ESE, not parsed). Offline: NirSoft BrowsingHistoryView or ESEDatabaseView (not bundled).')

    $inventory = @()
    $bins = @(Get-InstalledBrowserBins)
    foreach ($b in $bins) {
        $inventory += [pscustomobject]@{
            Type = 'Binary'; User = $b.Scope; Browser = $b.Browser; Version = $b.Version; Path = $b.Path; LastModified = $null; DefaultBrowser = ''
        }
    }

    $defaults = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) {
        foreach ($h in @(Get-UserHiveRoots)) { $defaults += Get-DefaultBrowserForRoot $h.Root $h.User }
    } else {
        $defaults += Get-DefaultBrowserForRoot 'HKCU:' $env:USERNAME
    }
    foreach ($d in $defaults) {
        $inventory += [pscustomobject]@{
            Type = 'DefaultBrowser'; User = $d.User; Browser = $d.Browser; Version = ''; Path = ''; LastModified = $null; DefaultBrowser = $d.ProgId
        }
    }

    $profiles = @()
    $extensions = @()
    $settings = @()
    $history = @()
    $downloads = @()
    $searches = @()
    $cookies = @()
    $logins = @()
    $topSites = @()
    $autofill = @()

    foreach ($u in Get-UserHomeDirs) {
        $user = $u.Name
        $cprofs = @(Get-ChromiumProfilesForUser $user $u.FullName)
        $fprofs = @(Get-FirefoxProfilesForUser $user $u.FullName)
        foreach ($p in ($cprofs + $fprofs)) {
            $profiles += $p
            $inventory += [pscustomobject]@{
                Type = 'Profile'; User = $p.User; Browser = $p.Browser; Version = ''; Path = $p.Path; LastModified = $p.LastModified; DefaultBrowser = $(if ($p.PSObject.Properties['IsDefault'] -and $p.IsDefault) { 'Default profile' } else { $p.DisplayName })
            }
            if ($p.Engine -eq 'Chromium') {
                $extensions += @(Read-ChromiumExtensions $p)
                $settings += @(Read-ChromiumSettings $p)
                $db = Read-ChromiumHistoryDbs $p $engine $work $rawList $doRaw $skipHist
            } else {
                $extensions += @(Read-FirefoxExtensions $p)
                $settings += @(Read-FirefoxPrefs $p)
                $db = Read-FirefoxDbs $p $engine $work $rawList $doRaw $skipHist
            }
            $history += @($db.History)
            $downloads += @($db.Downloads)
            if ($db.ContainsKey('Searches')) { $searches += @($db.Searches) }
            $cookies += @($db.Cookies)
            $logins += @($db.Logins)
            if ($db.ContainsKey('TopSites')) { $topSites += @($db.TopSites) }
            if ($db.ContainsKey('AutofillCounts')) { $autofill += @($db.AutofillCounts) }
        }
    }

    $typed = @()
    $bhos = @()
    $ieExt = @()
    $legacy = @()
    $webcache = @()

    $ieVer = Get-IeVersionInfo
    if ($ieVer.ExePath -or $ieVer.SvcVersion -or $ieVer.Version) {
        $inventory += [pscustomobject]@{
            Type = 'Binary'; User = 'Machine'; Browser = 'Internet Explorer'
            Version = $(if ($ieVer.SvcVersion) { $ieVer.SvcVersion } else { $ieVer.ExeVersion })
            Path = $ieVer.ExePath; LastModified = $null; DefaultBrowser = $(if ($ieVer.Version) { "Version=$($ieVer.Version)" } else { '' })
        }
    }

    $hives = @()
    if (Get-Command Get-UserHiveRoots -ErrorAction SilentlyContinue) { $hives = @(Get-UserHiveRoots) }
    else { $hives = @([pscustomobject]@{ User = $env:USERNAME; Root = 'HKCU:'; SID = ''; Source = 'HKCU' }) }
    foreach ($h in $hives) {
        $settings += @(Read-IeSettingsFromHive $h.Root $h.User)
        if (-not $skipHist) { $typed += @(Read-TypedUrlsFromHive $h.Root $h.User) }
    }
    $bhos += @(Read-IeBhos)
    $ieExt += @(Read-IeExtensionsAndToolbars)

    foreach ($u in Get-UserHomeDirs) {
        $legacy += @(Get-LegacyEdgeInfo $u.Name $u.FullName)
        if (-not $skipHist) {
            $wc = Copy-WebCacheForUser $u.Name $u.FullName $rawList ($doRaw -or $true)
            # Always raw-copy WebCache when present (not parsed). -BrowserRawCopy also keeps Chromium/Firefox DBs.
            if ($wc.Present -or $wc.Error) { $webcache += $wc }
            if ($wc.Present) {
                $profiles += [pscustomobject]@{
                    User = $u.Name; Browser = 'IE/Legacy Edge'; Profile = 'WebCache'
                    DisplayName = 'WebCacheV01'; Path = $wc.Path; UserData = (Split-Path $wc.Path -Parent)
                    LastModified = $wc.LastWriteTime; Engine = 'ESE'
                }
                $inventory += [pscustomobject]@{
                    Type = 'Profile'; User = $u.Name; Browser = 'IE/Legacy Edge'; Version = ''
                    Path = $wc.Path; LastModified = $wc.LastWriteTime
                    DefaultBrowser = $(if ($wc.Locked) { 'WebCache locked' } else { $wc.CopyMethod })
                }
            }
        }
    }

    $policies = @(Read-BrowserPolicies)

    $status = @([pscustomobject]@{
        Engine = $(if ($engine) { $engine.Kind } else { 'None' })
        EnginePath = $(if ($engine) { $engine.Path } else { '' })
        BrowserDays = (Get-BrowserDays)
        HistoryLimit = (Get-BrowserHistoryLimit)
        SkipBrowserHistory = $skipHist
        RawCopy = $doRaw
        RawCopyCount = @($rawList).Count
        UsersScanned = @(Get-UserHomeDirs).Count
        Profiles = @($profiles).Count
        WebCachePresent = @($webcache | Where-Object { $_.Present }).Count
        WebCacheCopied = @($webcache | Where-Object { $_.SHA256 }).Count
        WebCacheLocked = @($webcache | Where-Object { $_.Locked }).Count
        Note = $statusNote
        Privacy = 'Parsed outputs never include cookie values, passwords, payment card data, or session tokens. Raw SQLite copies (fallback or -BrowserRawCopy) and raw WebCacheV01.dat copies may contain secrets or URLs with tokens and must be handled as sensitive evidence. IE/legacy Edge history inside WebCache is not parsed on-host.'
    })

    try { if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } } catch {}

    @{
        Inventory = $inventory
        Profiles = $profiles
        Extensions = $extensions
        Policies = $policies
        Settings = $settings
        History = $history
        Downloads = $downloads
        Searches = $searches
        Cookies = $cookies
        Logins = $logins
        TopSites = $topSites
        AutofillCounts = $autofill
        RawCopies = @($rawList)
        TypedURLs = $typed
        BHOs = $bhos
        IeExtensions = $ieExt
        LegacyEdge = $legacy
        WebCache = $webcache
        Status = $status
    }
}
