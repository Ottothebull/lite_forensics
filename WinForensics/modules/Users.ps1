function Invoke-CollectorUsers {
    $users = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name, SID, Disabled, Lockout, PasswordRequired, PasswordExpires, Description
    $lu = @{}; try { Get-LocalUser | ForEach-Object { $lu[$_.Name] = $_ } } catch {}
    $users = $users | ForEach-Object { $l = $lu[$_.Name]; $_ | Add-Member -NotePropertyName LastLogon -NotePropertyValue $(if ($l) { $l.LastLogon }) -PassThru | Add-Member -NotePropertyName PasswordLastSet -NotePropertyValue $(if ($l) { $l.PasswordLastSet }) -PassThru }
    $groups = @()
    foreach ($g in Get-CimInstance Win32_Group -Filter 'LocalAccount=True') {
        $members = @(Get-CimAssociatedInstance -InputObject $g -ResultClassName Win32_Account -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Domain)\$($_.Name)" })
        $groups += [pscustomobject]@{ Group = $g.Name; SID = $g.SID; Members = ($members -join '; ') }
        if ($g.SID -eq 'S-1-5-32-544') { foreach ($mm in $members) { if ($mm -notmatch '\\(Administrator|Domain Admins)$') { Add-Finding Low 'Users' $mm 'Member of local Administrators' } } }
    }
    $guest = $users | Where-Object { $_.SID -like '*-501' -and -not $_.Disabled }
    if ($guest) { Add-Finding Medium 'Users' 'Guest' 'Guest account is enabled' }
    $sessions = Get-CimInstance Win32_LogonSession | ForEach-Object {
        $s = $_; $acc = Get-CimAssociatedInstance -InputObject $s -ResultClassName Win32_Account -ErrorAction SilentlyContinue | Select-Object -First 1
        [pscustomobject]@{ LogonId = $s.LogonId; LogonType = $s.LogonType; StartTime = $s.StartTime; AuthPackage = $s.AuthenticationPackage; Account = $(if ($acc) { "$($acc.Domain)\$($acc.Name)" }) }
    }
    $quser = @(); try { $quser = (quser.exe 2>$null) | ForEach-Object { [pscustomobject]@{ Line = $_ } } } catch {}
    $profiles = Get-CimInstance Win32_UserProfile | Select-Object LocalPath, SID, LastUseTime, Special, Loaded
    @{ LocalUsers = $users; LocalGroups = $groups; LogonSessions = $sessions; InteractiveSessions = $quser; Profiles = $profiles }
}
