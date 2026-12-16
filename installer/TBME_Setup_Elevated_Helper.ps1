param(
    [Parameter(Mandatory=$true)][ValidateSet('Install','Uninstall')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$PayloadDir,
    [Parameter(Mandatory=$true)][string]$AppRoot,
    [Parameter(Mandatory=$true)][string]$UserId,
    [string]$ExpectedBrokerSHA256,
    [string]$ExpectedSupervisorSHA256,
    [string]$ExpectedBackendZipSHA256,
    [string]$StatusPipe='',
    [string]$StatusNonce=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# Existing upstream UAC account/profile prewrite boundary; no mutable Temp scripts.
function Assert-SensorBoundaryNoReparse([string]$Path){
    if([string]::IsNullOrWhiteSpace($Path)){throw 'SENSOR_BOUNDARY_EMPTY_PATH'}
    $cursor=[IO.Path]::GetFullPath($Path)
    while(-not [string]::IsNullOrEmpty($cursor)){
        try{
            if(([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw [IO.IOException]::new('SENSOR_BOUNDARY_REPARSE_REFUSED: '+$cursor)
            }
        }catch [IO.FileNotFoundException]{
            # Absent output may be created later; other I/O errors fail closed.
        }catch [IO.DirectoryNotFoundException]{
        }
        $parent=[IO.Path]::GetDirectoryName($cursor)
        if([string]::IsNullOrEmpty($parent) -or $parent -ceq $cursor){break}
        $cursor=$parent
    }
}
function Assert-SensorPrivilegedBoundary(
    [string]$RequestedMode,[string]$RequestedPayload,[string]$RequestedAppRoot,[string]$RequestedUser
){
    if($RequestedMode -cne 'Install' -and $RequestedMode -cne 'Uninstall'){
        throw 'SENSOR_BOUNDARY_INVALID_MODE'
    }
    if([string]::IsNullOrWhiteSpace($RequestedUser)){throw 'SENSOR_BOUNDARY_EMPTY_USER'}
    $sid=if($RequestedUser -match '^S-1-5-21-(?:\d+-){3}\d+$'){
        $RequestedUser
    }else{
        try{
            [string]([Security.Principal.NTAccount]::new($RequestedUser)).Translate(
                [Security.Principal.SecurityIdentifier]
            ).Value
        }catch{
            throw 'SENSOR_BOUNDARY_USER_ID_UNRESOLVABLE'
        }
    }
    if($sid -cnotmatch '^S-1-5-21-(?:\d+-){3}\d+$'){
        throw 'SENSOR_BOUNDARY_USER_PROFILE_NOT_INTERACTIVE'
    }
    # R305: runas with a credential prompt can launch as a different admin.
    # Fail BEFORE any sensor log/result/ProgramFiles/task mutation if the
    # actual elevated process identity is not the intended user's SID.
    $effective=[Security.Principal.WindowsIdentity]::GetCurrent()
    if($null -eq $effective -or $null -eq $effective.User -or
       -not [string]::Equals([string]$effective.User.Value,$sid,[StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_BOUNDARY_ELEVATED_TOKEN_ACCOUNT_MISMATCH'
    }
    $profileKey='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$sid
    $entry=Get-ItemProperty -LiteralPath $profileKey -ErrorAction Stop
    if([string]::IsNullOrWhiteSpace([string]$entry.ProfileImagePath)){
        throw 'SENSOR_BOUNDARY_PROFILE_MISSING'
    }
    $profile=[IO.Path]::GetFullPath(
        [Environment]::ExpandEnvironmentVariables([string]$entry.ProfileImagePath)
    ).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if($profile.StartsWith('\\') -or [IO.Path]::GetPathRoot($profile) -ceq $profile){
        throw 'SENSOR_BOUNDARY_PROFILE_NOT_LOCAL'
    }
    $expectedRoot=[IO.Path]::GetFullPath((Join-Path $profile 'AppData\Local\TaskbarMonitorEnhanced'))
    if(-not [IO.Path]::IsPathRooted($RequestedAppRoot) -or
       -not [string]::Equals([IO.Path]::GetFullPath($RequestedAppRoot),
               $expectedRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_BOUNDARY_APP_ROOT_OUTSIDE_USER_PROFILE'
    }
    if(-not [IO.Path]::IsPathRooted($RequestedPayload)){
        throw 'SENSOR_BOUNDARY_PAYLOAD_NOT_ABSOLUTE'
    }
    $payload=[IO.Path]::GetFullPath($RequestedPayload)
    $name=[IO.Path]::GetFileName($payload.TrimEnd([IO.Path]::DirectorySeparatorChar))
    $prefix=if($RequestedMode -ceq 'Install'){'tbme_setup_'}else{'tbme_uninstall_'}
    # Only direct children of this user's default Temp root are trusted. A
    # profile-wide prefix would also accept Downloads or arbitrary subfolders.
    # Nonstandard redirected TEMP locations fail closed (optional sensors degrade).
    $expectedTempParent=[IO.Path]::GetFullPath(
        (Join-Path $profile 'AppData\Local\Temp')
    ).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if(-not [string]::Equals([IO.Path]::GetDirectoryName($payload),
                             $expectedTempParent,[StringComparison]::OrdinalIgnoreCase) -or
       $name -cnotmatch ('^'+$prefix+'[0-9a-f]{32}$')){
        throw 'SENSOR_BOUNDARY_PAYLOAD_OUTSIDE_USER_TEMP'
    }
    $trustedProgramFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if(-not [string]::Equals([IO.Path]::GetFullPath($trustedProgramFiles),
              [IO.Path]::GetFullPath($env:ProgramFiles),[StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_BOUNDARY_PROGRAMFILES_REDIRECT'
    }
    $brokerRoot=Join-Path $trustedProgramFiles 'TaskbarMonitorEnhanced\SensorBroker'
    $candidates=@(
       $profile,$expectedRoot,$payload,$brokerRoot,
       (Join-Path $expectedRoot 'Logs'),
       (Join-Path $expectedRoot 'Logs\sensor_install.log'),
       (Join-Path $expectedRoot 'Logs\sensor_install_result.json'),
       (Join-Path $expectedRoot 'SensorBackend\LibreHardwareMonitor-0.9.6\LibreHardwareMonitorLib.dll'),
       (Join-Path $expectedRoot 'cpu_temp_broker.json'),
       (Join-Path $expectedRoot 'gpu_temp_broker.json'),
       (Join-Path $expectedRoot 'storage_temp_broker.json'),
       (Join-Path $expectedRoot 'sensor_supervisor_state.json'),
       (Join-Path $payload 'TBME_Setup_Elevated_Helper.ps1'),
       (Join-Path $payload 'TaskbarMonitorSensorBroker.exe'),
       (Join-Path $payload 'TaskbarMonitorSensorSupervisor.exe'),
       (Join-Path $brokerRoot 'TaskbarMonitorSensorBroker.exe'),
       (Join-Path $brokerRoot 'TaskbarMonitorSensorSupervisor.exe')
    )
    foreach($path in $candidates){Assert-SensorBoundaryNoReparse $path}
    $script:ValidatedSensorProfileRoot=$profile
    return $sid
}
$validatedSensorSid=Assert-SensorPrivilegedBoundary $Mode $PayloadDir $AppRoot $UserId
# The OSS PE never bundles PawnIO. A user-writable Temp path must never
# supply an untrusted elevated driver binary, even after UAC consent.
if($Mode -ceq 'Install' -and (Test-Path -LiteralPath (Join-Path $PayloadDir 'PawnIO_setup.exe'))){
    throw 'SENSOR_UNTRUSTED_PAWNIO_PAYLOAD_REFUSED'
}
# Resource SHA256 values come from the running Setup PE, never from Temp.
# Fail closed BEFORE the first elevated log, service or ProgramFiles mutation.
function Open-VerifiedSensorResource([string]$LiteralPath,[string]$Expected){
    if($Expected -cnotmatch '^[0-9A-F]{64}$'){throw 'SENSOR_RESOURCE_EXPECTED_HASH_MISSING'}
    Assert-SensorBoundaryNoReparse $LiteralPath
    $pinned=[IO.FileStream]::new([IO.Path]::GetFullPath($LiteralPath),
        [IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($pinned.Length -lt 1 -or $pinned.Length -gt 134217728){
            throw 'SENSOR_RESOURCE_SIZE_REFUSED'
        }
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$digest=[BitConverter]::ToString($sha.ComputeHash($pinned)).Replace('-','')}
        finally{$sha.Dispose()}
        if(-not [string]::Equals($digest,$Expected,[StringComparison]::Ordinal)){
            throw 'SENSOR_RESOURCE_SHA256_MISMATCH'
        }
        $pinned.Position=0
        return $pinned
    }catch{$pinned.Dispose();throw}
}
function Copy-VerifiedSensorResource([IO.FileStream]$InputFile,[string]$Destination){
    if($null -eq $InputFile -or -not $InputFile.CanRead){
        throw 'SENSOR_RESOURCE_PIN_MISSING'
    }
    Assert-SensorBoundaryNoReparse $Destination
    $InputFile.Position=0
    $output=[IO.FileStream]::new($Destination,[IO.FileMode]::Create,
        [IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$InputFile.CopyTo($output);$output.Flush($true)}
    finally{$output.Dispose()}
}
function Expand-VerifiedSensorBackend([IO.FileStream]$InputZip,[string]$DestinationRoot){
    if($null -eq $InputZip -or -not $InputZip.CanRead){
        throw 'SENSOR_BACKEND_PIN_MISSING'
    }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    $InputZip.Position=0
    $archive=[IO.Compression.ZipArchive]::new($InputZip,[IO.Compression.ZipArchiveMode]::Read,$true)
    $canonicalRoot=[IO.Path]::GetFullPath($DestinationRoot).TrimEnd('\')+'\'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [long]$total=0
    $count=0
    try{
        foreach($entry in $archive.Entries){
            $count++
            if($count -gt 512){throw 'SENSOR_BACKEND_ENTRY_COUNT_REFUSED'}
            $name=[string]$entry.FullName
            if([string]::IsNullOrWhiteSpace($name) -or $name.Contains('\') -or
               $name.StartsWith('/') -or $name.Contains(':') -or $name.Length -gt 240){
                throw 'SENSOR_BACKEND_ENTRY_PATH_REFUSED'
            }
            $segments=$name.TrimEnd('/').Split('/')
            if(@($segments|Where-Object {$_ -ceq '' -or $_ -ceq '.' -or $_ -ceq '..'}).Count){
                throw 'SENSOR_BACKEND_ENTRY_TRAVERSAL_REFUSED'
            }
            $relative=$name.TrimEnd('/').Replace('/','\')
            $dest=[IO.Path]::GetFullPath([IO.Path]::Combine($DestinationRoot,$relative))
            if(-not $dest.StartsWith($canonicalRoot,[StringComparison]::OrdinalIgnoreCase)){
                throw 'SENSOR_BACKEND_ENTRY_ESCAPED_ROOT'
            }
            if(-not $seen.Add($dest)){throw 'SENSOR_BACKEND_DUPLICATE_ENTRY'}
            Assert-SensorBoundaryNoReparse $dest
            if($name.EndsWith('/')){
                [void][IO.Directory]::CreateDirectory($dest)
                continue
            }
            if($entry.Length -lt 0 -or $entry.Length -gt 134217728){
                throw 'SENSOR_BACKEND_FILE_SIZE_REFUSED'
            }
            $total+=$entry.Length
            if($total -gt 268435456){throw 'SENSOR_BACKEND_TOTAL_SIZE_REFUSED'}
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $input=$entry.Open()
            try{
                $output=[IO.FileStream]::new($dest,[IO.FileMode]::Create,
                    [IO.FileAccess]::Write,[IO.FileShare]::None)
                try{$input.CopyTo($output);$output.Flush($true)}
                finally{$output.Dispose()}
            }finally{$input.Dispose()}
        }
    }finally{$archive.Dispose()}
    if(-not [IO.File]::Exists([IO.Path]::Combine($DestinationRoot,'LibreHardwareMonitorLib.dll'))){
        throw 'SENSOR_BACKEND_PINNED_LIBRARY_MISSING'
    }
}
if($Mode -ceq 'Install'){
    $script:PinnedBroker=Open-VerifiedSensorResource (
        Join-Path $PayloadDir 'TaskbarMonitorSensorBroker.exe') $ExpectedBrokerSHA256
    $script:PinnedSupervisor=Open-VerifiedSensorResource (
        Join-Path $PayloadDir 'TaskbarMonitorSensorSupervisor.exe') $ExpectedSupervisorSHA256
    $script:PinnedBackendZip=Open-VerifiedSensorResource (
        Join-Path $PayloadDir 'LibreHardwareMonitor.zip') $ExpectedBackendZipSHA256
}



if($StatusPipe -cnotmatch '^tbme_sensor_[0-9a-f]{32}$' -or
   $StatusNonce -cnotmatch '^[0-9a-f]{32}$'){
    throw 'SENSOR_STATUS_CHANNEL_REQUIRED'
}
$script:StatusLogs=[Collections.Generic.List[string]]::new()
$script:StatusPipeClient=[IO.Pipes.NamedPipeClientStream]::new(
    '.',$StatusPipe,[IO.Pipes.PipeDirection]::InOut)
try{
    $script:StatusPipeClient.Connect(12000)
    $hello=[Text.Encoding]::UTF8.GetBytes(('HELLO|'+$StatusNonce+[char]10))
    $script:StatusPipeClient.Write($hello,0,$hello.Length)
    $script:StatusPipeClient.Flush()
    $reader=[IO.StreamReader]::new($script:StatusPipeClient,[Text.Encoding]::UTF8,
                                 $false,1024,$true)
    $ack=$reader.ReadLine()
    $reader.Dispose()
    if($ack -cne ('ACK|'+$StatusNonce)){
        throw 'SENSOR_STATUS_PEER_NOT_VERIFIED'
    }
}catch{
    $script:StatusPipeClient.Dispose()
    $script:StatusPipeClient=$null
    throw
}

# R080: elevated helper publishes bounded diagnostics through authenticated IPC only.
$TaskName='TaskbarMonitorEnhanced Sensor Broker'
$BrokerRoot=Join-Path $env:ProgramFiles 'TaskbarMonitorEnhanced\SensorBroker'
$LogsRoot=Join-Path $AppRoot 'Logs'
$ResultPath=Join-Path $LogsRoot 'sensor_install_result.json'
$LogPath=Join-Path $LogsRoot 'sensor_install.log'
# User-owned Logs are persisted by asInvoker Setup, never elevated helper.

# R21 health channels are initialized before any early-return/uninstall branch so
# Write-Result can always emit a stable schema under StrictMode.
$SupervisorHealthy=$false
$CpuTransportHealthy=$false
$GpuTransportHealthy=$false
$StorageTransportHealthy=$false
$CpuDataAvailable=$false
$RollbackPerformed=$false
$RollbackSucceeded=$false
$PreviousSensorLayerPresent=$false
$ActiveArchitecture='R21_PROCESS_ISOLATED'
$RollbackRoot=Join-Path ([IO.Path]::GetDirectoryName($BrokerRoot)) '.tbme-sensor-rollback'
$RollbackBrokerRoot=Join-Path $RollbackRoot 'SensorBroker'
$RollbackTaskXml=Join-Path $RollbackRoot 'task.xml'
$script:RollbackInventory=''
$script:RollbackCreated=$false

function Write-Log([string]$Message){
    if($null -eq $script:StatusPipeClient){throw 'SENSOR_STATUS_CHANNEL_CLOSED'}
    $line=(Get-Date).ToString('o')+' '+$Message
    if($script:StatusLogs.Count -lt 60){
        $script:StatusLogs.Add($line.Substring(0,[Math]::Min(256,$line.Length)))
    }
}
function Write-Result(
    [string]$Status,
    [string]$Message,
    [string]$PawnStatus,
    [Nullable[int]]$PawnExitCode,
    [bool]$RebootRequired,
    [bool]$TaskInstalled,
    [bool]$SensorHealthy
){
    if($null -eq $script:StatusPipeClient){throw 'SENSOR_STATUS_CHANNEL_CLOSED'}
    $json=[ordered]@{
        Status=$Status
        Message=$Message
        PawnIOStatus=$PawnStatus
        PawnIOExitCode=$(if($null -eq $PawnExitCode){$null}else{[int]$PawnExitCode})
        RebootRequired=$RebootRequired
        TaskInstalled=$TaskInstalled
        SensorHealthy=$SensorHealthy
        SupervisorHealthy=$SupervisorHealthy
        CpuTransportHealthy=$CpuTransportHealthy
        GpuTransportHealthy=$GpuTransportHealthy
        StorageTransportHealthy=$StorageTransportHealthy
        CpuDataAvailable=$CpuDataAvailable
        Architecture=$ActiveArchitecture
        RollbackPerformed=$RollbackPerformed
        RollbackSucceeded=$RollbackSucceeded
        PreviousSensorLayerPresent=$PreviousSensorLayerPresent
        Time=(Get-Date).ToString('o')
        LogPath=$LogPath
    } | ConvertTo-Json -Depth 5 -Compress
    $logs=($script:StatusLogs -join [string][char]10)
    $frame='TBME80|'+$StatusNonce+'|'+
           [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$json))+'|'+
           [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$logs))+
           [char]10
    $data=[Text.Encoding]::UTF8.GetBytes($frame)
    if($data.Length -gt 60000){throw 'SENSOR_STATUS_FRAME_TOO_LARGE'}
    try{
        $script:StatusPipeClient.Write($data,0,$data.Length)
        $script:StatusPipeClient.Flush()
    }finally{
        $script:StatusPipeClient.Dispose()
        $script:StatusPipeClient=$null
    }
}

function Get-PawnIOVersion {
    foreach($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO'
    )){
        try{
            if(Test-Path -LiteralPath $key){
                $value=(Get-ItemProperty -LiteralPath $key -ErrorAction Stop).DisplayVersion
                if($value){return [string]$value}
            }
        }catch{}
    }
    return ''
}


# R308/R344 PR10: proven, owner/SYSTEM/Administrators-only protected ACL.
function Assert-SensorJournalTrustedAcl([string]$Path,[bool]$RequireProtected){
    Assert-SensorBoundaryNoReparse $Path
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner=([Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate(
        [Security.Principal.SecurityIdentifier]).Value
    $trusted=@('S-1-5-18','S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if($trusted -cnotcontains $owner){throw 'SENSOR_JOURNAL_UNTRUSTED_OWNER'}
    if($RequireProtected -and -not $acl.AreAccessRulesProtected){
        throw 'SENSOR_JOURNAL_UNPROTECTED_DACL'
    }
    # R344-F03: FileSystemRights.Modify includes ReadAndExecute.
    # Bitwise testing the composite Modify value wrongly treated benign
    # BUILTIN Users ReadAndExecute as a write ACE. Check only mutation
    # capabilities; never loosen the trusted owner or SID allowlist.
    $write=[Security.AccessControl.FileSystemRights]::Write -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){continue}
        if($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly){continue}
        if(($trusted -cnotcontains [string]$rule.IdentityReference.Value) -and
           ($rule.FileSystemRights -band $write)){
            throw 'SENSOR_JOURNAL_UNTRUSTED_WRITE_ACE'
        }
    }
}

# R308 protected journal root and verified inventory are not caller-controlled.
function Get-ProtectedSensorTreeInventory([string]$Root,[bool]$MustBeProtected){
    Assert-SensorJournalTrustedAcl $Root $MustBeProtected
    $prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\')+'\'
    $pending=[Collections.Generic.List[string]]::new()
    $rows=[Collections.Generic.List[string]]::new()
    $pending.Add($Root)
    [long]$total=0
    while($pending.Count -gt 0){
        $folder=$pending[$pending.Count-1]
        $pending.RemoveAt($pending.Count-1)
        foreach($member in [IO.Directory]::GetFileSystemEntries($folder)){
            $full=[IO.Path]::GetFullPath($member)
            if(-not $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){
                throw 'SENSOR_ROLLBACK_TREE_ESCAPED_ROOT'
            }
            Assert-SensorJournalTrustedAcl $full $false
            $relative=$full.Substring($prefix.Length)
            $attrs=[IO.File]::GetAttributes($full)
            if(($attrs -band [IO.FileAttributes]::Directory) -ne 0){
                $rows.Add('D|'+$relative)
                $pending.Add($full)
            }else{
                $file=[IO.FileInfo]::new($full)
                if($file.Length -gt 16777216){throw 'SENSOR_ROLLBACK_LEAF_OVERSIZE'}
                $total+=$file.Length
                if($total -gt 67108864){throw 'SENSOR_ROLLBACK_TREE_OVERSIZE'}
                $digest=(Get-FileHash -LiteralPath $full -Algorithm SHA256 -ErrorAction Stop).Hash
                $rows.Add('F|'+$relative+'|'+$file.Length+'|'+$digest)
            }
            if($rows.Count -gt 128){throw 'SENSOR_ROLLBACK_MEMBER_LIMIT'}
        }
    }
    if($rows.Count -eq 0){return 'EMPTY_PROTECTED_SNAPSHOT'}
    return (@($rows | Sort-Object -CaseSensitive) -join [string][char]10)
}
function New-ProtectedSensorRollback {
    $parent=[IO.Path]::GetDirectoryName($RollbackRoot)
    $pf=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if(-not [string]::Equals([IO.Path]::GetFullPath($parent),
            [IO.Path]::Combine($pf,'TaskbarMonitorEnhanced'),
            [StringComparison]::OrdinalIgnoreCase)){
        throw 'SENSOR_ROLLBACK_PARENT_NOT_FIXED_PROGRAMFILES'
    }
    Assert-SensorJournalTrustedAcl $pf $false
    Assert-SensorBoundaryNoReparse $parent
    if(-not [IO.Directory]::Exists($parent)){
        [void][IO.Directory]::CreateDirectory($parent)
    }
    Assert-SensorJournalTrustedAcl $parent $false
    if(Test-Path -LiteralPath $RollbackRoot){
        throw 'SENSOR_ROLLBACK_EXISTING_PROTECTED_JOURNAL_REFUSED'
    }
    $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @($admins,$system)){
        $ace=[Security.AccessControl.FileSystemAccessRule]::new(
            $sid,[Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($ace)
    }
    [void][IO.Directory]::CreateDirectory($RollbackRoot,$acl)
    Assert-SensorJournalTrustedAcl $RollbackRoot $true
    if([IO.Directory]::GetFileSystemEntries($RollbackRoot).Length -ne 0){
        throw 'SENSOR_ROLLBACK_NEW_ROOT_NOT_EMPTY'
    }
    $script:RollbackCreated=$true
}
function Assert-ProtectedSensorRollback {
    if(-not $script:RollbackCreated -or
       [string]::IsNullOrWhiteSpace([string]$script:RollbackInventory)){
        throw 'SENSOR_ROLLBACK_NOT_PREPARED'
    }
    $actual=Get-ProtectedSensorTreeInventory $RollbackRoot $true
    if($actual -cne $script:RollbackInventory){
        throw 'SENSOR_ROLLBACK_PROTECTED_SNAPSHOT_CHANGED'
    }
}
function Clear-ProtectedSensorRollback {
    Assert-ProtectedSensorRollback
    Remove-Item -LiteralPath $RollbackRoot -Recurse -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $RollbackRoot){throw 'SENSOR_ROLLBACK_CLEANUP_INCOMPLETE'}
    $script:RollbackCreated=$false
}

function Capture-PreviousSensorLayer {
    try{
        New-ProtectedSensorRollback

        if(Test-Path -LiteralPath $BrokerRoot){
            $null=Get-ProtectedSensorTreeInventory $BrokerRoot $false
            $script:PreviousSensorLayerPresent=$true
            Copy-Item -LiteralPath $BrokerRoot -Destination $RollbackBrokerRoot -Recurse -Force -ErrorAction Stop
        }

        Import-Module ScheduledTasks
        $oldTask=Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if($oldTask){
            $script:PreviousSensorLayerPresent=$true
            Export-ScheduledTask -TaskName $TaskName | Set-Content -LiteralPath $RollbackTaskXml -Encoding Unicode
        }
        $script:RollbackInventory=Get-ProtectedSensorTreeInventory $RollbackRoot $true
        Write-Log ("ROLLBACK_CAPTURE_PASS protected-journal previous="+$PreviousSensorLayerPresent)
        return $true
    }catch{
        Write-Log ('ROLLBACK_CAPTURE_FAIL '+$_.Exception.ToString())
        return $false
    }
}

function Restore-PreviousSensorLayer([string]$Reason){
    $script:RollbackPerformed=$true
    $script:RollbackSucceeded=$false
    try{
        Write-Log ("ROLLBACK_BEGIN reason="+$Reason+" previous="+$PreviousSensorLayerPresent)
        Assert-ProtectedSensorRollback
        Get-Process TaskbarMonitorSensorSupervisor,TaskbarMonitorSensorBroker -ErrorAction SilentlyContinue |
            Stop-Process -Force -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Remove-Item -LiteralPath $BrokerRoot -Recurse -Force -ErrorAction SilentlyContinue
        # User-owned telemetry leaves are never deleted by an elevated Helper.

        if(Test-Path -LiteralPath $RollbackBrokerRoot){
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $BrokerRoot)|Out-Null
            Copy-Item -LiteralPath $RollbackBrokerRoot -Destination $BrokerRoot -Recurse -Force
            $got=Get-ProtectedSensorTreeInventory $BrokerRoot $false
            $prior=Get-ProtectedSensorTreeInventory $RollbackBrokerRoot $false
            if($got -cne $prior){throw 'SENSOR_ROLLBACK_RESTORED_TREE_SHA_MISMATCH'}
        }

        if(Test-Path -LiteralPath $RollbackTaskXml){
            $xml=Get-Content -LiteralPath $RollbackTaskXml -Raw
            Register-ScheduledTask -TaskName $TaskName -Xml $xml -Force|Out-Null
            Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        }

        $script:ActiveArchitecture=$(if($PreviousSensorLayerPresent){'PREVIOUS_SENSOR_LAYER_RESTORED'}else{'NO_PROTECTED_SENSOR_LAYER'})
        $script:RollbackSucceeded=$true
        Write-Log ("ROLLBACK_PASS architecture="+$ActiveArchitecture)
        return $true
    }catch{
        $script:ActiveArchitecture='ROLLBACK_FAILED'
        Write-Log ('ROLLBACK_FAIL '+$_.Exception.ToString())
        return $false
    }
}

Write-Log "BEGIN mode=$Mode user=$UserId"

if($Mode -eq 'Uninstall'){
    if(Test-Path -LiteralPath $RollbackRoot){
        Write-Result 'UNINSTALL_WARNING' 'Protected sensor rollback recovery remains pending; uninstall refused.' 'NOT_APPLICABLE' $null $false $false $false
        exit 33
    }
    try{
        Get-Process TaskbarMonitorSensorSupervisor,TaskbarMonitorSensorBroker -ErrorAction SilentlyContinue |
            Stop-Process -Force -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $BrokerRoot -Recurse -Force -ErrorAction SilentlyContinue
        Write-Log 'UNINSTALL protected sensor layer removed'
        Write-Result 'UNINSTALLED' 'Protected sensor layer removed.' 'NOT_APPLICABLE' $null $false $false $false
        exit 0
    }catch{
        Write-Log ('UNINSTALL_ERROR '+$_.Exception.ToString())
        Write-Result 'UNINSTALL_WARNING' $_.Exception.Message 'NOT_APPLICABLE' $null $false $false $false
        exit 0
    }
}

$BrokerPayload=Join-Path $PayloadDir 'TaskbarMonitorSensorBroker.exe'
$SupervisorPayload=Join-Path $PayloadDir 'TaskbarMonitorSensorSupervisor.exe'
$PawnPayload=Join-Path $PayloadDir 'PawnIO_setup.exe'
$BackendRoot=Join-Path $AppRoot 'SensorBackend\LibreHardwareMonitor-0.9.6'
$LiveJson=Join-Path $AppRoot 'cpu_temp_broker.json'
$GpuJson=Join-Path $AppRoot 'gpu_temp_broker.json'
$StorageJson=Join-Path $AppRoot 'storage_temp_broker.json'
$SupervisorState=Join-Path $AppRoot 'sensor_supervisor_state.json'

$requiredOk=$true
foreach($required in @(
    $BrokerPayload,$SupervisorPayload,
    (Join-Path $BackendRoot 'LibreHardwareMonitorLib.dll')
)){
    if(-not(Test-Path -LiteralPath $required)){
        Write-Log "MISSING_PAYLOAD $required"
        $requiredOk=$false
    }
}
if(-not$requiredOk){
    Write-Result 'DEGRADED' 'Hardware sensor payload is incomplete. The main application can still run; protected temperature fields will show N/A.' 'NOT_STARTED' $null $false $false $false
    exit 0
}

# Public OSS Setup never bundles the separately licensed official PawnIO installer.
# Reuse an already installed compatible PawnIO; otherwise degrade before any service
# mutation, UAC driver installation, network request or host rollback snapshot.
$existingPawn=Get-PawnIOVersion
$pawnAlreadyCompatible=$false
if($existingPawn){
    try{if([version]$existingPawn -ge [version]'2.2.0'){$pawnAlreadyCompatible=$true}}catch{}
}
if(-not $pawnAlreadyCompatible){
    $ActiveArchitecture='PAWNIO_EXTERNAL_INSTALL_REQUIRED'
    Write-Log 'PAWNIO_UPSTREAM_EXTERNAL_INSTALL_REQUIRED no bundled proprietary binary and no silent driver download'
    Write-Result 'DEGRADED' ('Optional protected hardware sensors require the official PawnIO 2.2.0 driver, installed separately with user consent from https://github.com/namazso/PawnIO.Setup/releases/tag/2.2.0 . The main application works without it and unavailable temperatures show N/A. No driver or protected sensor service was modified.') 'EXTERNAL_INSTALL_REQUIRED' $null $false $false $false
    exit 0
}

if(-not(Capture-PreviousSensorLayer)){
    $ActiveArchitecture='PREVIOUS_SENSOR_LAYER_UNCHANGED'
    Write-Result 'DEGRADED' 'Setup could not capture a rollback snapshot of the existing protected sensor layer, so it did not modify that layer.' 'NOT_STARTED' $null $false $false $false
    exit 0
}

$pawnStatus='ALREADY_PRESENT'
$pawnExit=$null
$rebootRequired=$false
$installedPawn=Get-PawnIOVersion
Write-Log "PAWNIO_ALREADY_PRESENT version=$installedPawn"

$taskInstalled=$false
try{
    Get-Process TaskbarMonitorSensorSupervisor,TaskbarMonitorSensorBroker -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    $drainDeadline=(Get-Date).AddSeconds(5)
    do{
        Start-Sleep -Milliseconds 250
        $remaining=@(Get-Process TaskbarMonitorSensorSupervisor,TaskbarMonitorSensorBroker -ErrorAction SilentlyContinue)
    }while($remaining.Count -gt 0 -and (Get-Date) -lt $drainDeadline)
    if($remaining.Count -gt 0){
        throw ('SENSOR_PROCESS_DRAIN_FAILED pids='+($remaining.Id -join ','))
    }
    # User-owned telemetry leaves are never deleted by an elevated Helper.

    New-Item -ItemType Directory -Force -Path $BrokerRoot|Out-Null
    Copy-VerifiedSensorResource $script:PinnedBroker (Join-Path $BrokerRoot 'TaskbarMonitorSensorBroker.exe')
    Copy-VerifiedSensorResource $script:PinnedSupervisor (Join-Path $BrokerRoot 'TaskbarMonitorSensorSupervisor.exe')

    # No recursive copy from the user-editable AppRoot library tree.
    Expand-VerifiedSensorBackend $script:PinnedBackendZip $BrokerRoot

    Import-Module ScheduledTasks
    $SupervisorExe=Join-Path $BrokerRoot 'TaskbarMonitorSensorSupervisor.exe'
    $Action=New-ScheduledTaskAction -Execute $SupervisorExe
    $Trigger=New-ScheduledTaskTrigger -AtLogOn -User $UserId
    $Principal=New-ScheduledTaskPrincipal -UserId $UserId -LogonType Interactive -RunLevel Highest
    $Settings=New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force|Out-Null
    $script:SensorStartedUtc=[datetime]::UtcNow
    Start-ScheduledTask -TaskName $TaskName
    $taskInstalled=$true
    Write-Log 'SUPERVISOR_TASK_INSTALLED_AND_STARTED restartCount=3 restartInterval=PT1M multipleInstances=IgnoreNew'
}catch{
    Write-Log ('SUPERVISOR_TASK_SETUP_WARNING '+$_.Exception.ToString())
    Restore-PreviousSensorLayer 'TASK_SETUP_EXCEPTION'|Out-Null
    $taskInstalled=$false
}

$healthy=$false
$currentC=$null
if($taskInstalled -and -not$rebootRequired){
    for($i=0;$i -lt 90;$i++){
        Start-Sleep -Milliseconds 500
        $task=Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        $supervisor=@(Get-Process TaskbarMonitorSensorSupervisor -ErrorAction SilentlyContinue)

        if($task -and [string]$task.State -eq 'Running' -and $supervisor.Count -eq 1){
            try{
                if(Test-Path -LiteralPath $SupervisorState){
                    $state=Get-Content -LiteralPath $SupervisorState -Raw|ConvertFrom-Json
                    $stateTs=[datetime]::Parse([string]$state.TimestampUtc,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
                    $stateAge=([datetime]::UtcNow-$stateTs).TotalSeconds
                    $version=[string]$state.BrokerVersion
                    $supervisorVersion=[string]$state.SupervisorVersion
                    $CpuTransportHealthy=[bool]$state.CpuTransportHealthy
                    $GpuTransportHealthy=[bool]$state.GpuTransportHealthy
                    $StorageTransportHealthy=[bool]$state.StorageTransportHealthy
                    $JobContainmentHealthy=(
                        [bool]$state.ChildJobKillOnClose -and
                        [bool]$state.CpuJobContained -and
                        [bool]$state.GpuJobContained -and
                        [bool]$state.StorageJobContained
                    )
                    $SupervisorHealthy=(
                        $stateAge -ge 0 -and $stateAge -lt 15 -and
                        $stateTs -ge $script:SensorStartedUtc -and
                        $version -eq '1.1.2+r21' -and
                        $supervisorVersion -eq '1.3.0+r33' -and
                        $JobContainmentHealthy -and
                        $CpuTransportHealthy -and $GpuTransportHealthy -and $StorageTransportHealthy
                    )
                }
            }catch{
                $SupervisorHealthy=$false
            }

            try{
                if(Test-Path -LiteralPath $LiveJson){
                    $j=Get-Content -LiteralPath $LiveJson -Raw|ConvertFrom-Json
                    $ts=[datetime]::Parse([string]$j.TimestampUtc,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
                    $age=([datetime]::UtcNow-$ts).TotalSeconds
                    $sensorName=[string]$j.Sensor
                    $current=[double]$j.CurrentC
                    if([bool]$j.Available -eq $true -and
                       [bool]$j.Is64BitProcess -eq $true -and
                       [bool]$j.IsElevated -eq $true -and
                       -not[String]::IsNullOrWhiteSpace($sensorName) -and
                       $current -gt 0 -and $current -lt 130 -and
                       $age -lt 15 -and $ts -ge $script:SensorStartedUtc){
                        $healthy=$true
                        $CpuDataAvailable=$true
                        $currentC=$current
                    }
                }
            }catch{}

            if($SupervisorHealthy -and $healthy){
                Write-Log ("R33_READY_MATCH supervisor="+$supervisorVersion+" brokerProtocol="+$version+" cpu="+$currentC+" jobContainment="+$JobContainmentHealthy+" cpuTransport="+$CpuTransportHealthy+" gpuTransport="+$GpuTransportHealthy+" storageTransport="+$StorageTransportHealthy)
                break
            }
        }
    }
}

if($taskInstalled -and -not$SupervisorHealthy -and -not$rebootRequired){
    Restore-PreviousSensorLayer 'R21_HEALTH_GATE_FAILED'|Out-Null
    $taskInstalled=$false
}

if($RollbackPerformed){
    if($RollbackSucceeded){
        try{Clear-ProtectedSensorRollback}catch{
            $RollbackSucceeded=$false
            Write-Log ('ROLLBACK_PROTECTED_CLEANUP_FAILED '+$_.Exception.Message)
        }
    }
    if($RollbackSucceeded){
        Write-Log 'R21_INSTALL_DEGRADED_ROLLED_BACK'
        Write-Result 'DEGRADED_ROLLED_BACK' 'R21 protected sensor validation did not pass, so the previous protected sensor layer was restored automatically. The main application remains usable; use Repair protected sensors to retry R21 later.' $pawnStatus $pawnExit $false $false $false
    }else{
        Write-Log 'R21_INSTALL_DEGRADED_ROLLBACK_FAILED'
        Write-Result 'DEGRADED_ROLLBACK_FAILED' 'R21 protected sensor validation did not pass and automatic rollback also failed. The main application remains usable, but protected telemetry requires repair.' $pawnStatus $pawnExit $false $false $false
    }
    exit 0
}

try{
    Clear-ProtectedSensorRollback
}catch{
    Write-Log ('ROLLBACK_PROTECTED_CLEANUP_PENDING '+$_.Exception.Message)
    Write-Result 'DEGRADED' 'Protected sensor rollback snapshot requires verified recovery; result was not promoted.' $pawnStatus $pawnExit $false $false $false
    exit 0
}
if($SupervisorHealthy -and $healthy){
    Write-Log "R21_SENSOR_READY cpu=$currentC"
    Write-Result 'READY' 'R21 protected sensor supervisor is healthy across CPU, GPU and storage lanes; CPU temperature data is active.' $pawnStatus $pawnExit $false $taskInstalled $true
}elseif($SupervisorHealthy){
    Write-Log 'R21_SENSOR_TRANSPORT_READY_DATA_DEGRADED'
    Write-Result 'DEGRADED_DATA' 'The R21 protected sensor supervisor is healthy across CPU, GPU and storage lanes, but CPU temperature data is not currently available on this machine.' $pawnStatus $pawnExit $false $taskInstalled $false
}elseif($rebootRequired){
    Write-Log 'SENSOR_REBOOT_REQUIRED'
    Write-Result 'REBOOT_REQUIRED' 'The application installed successfully. Restart Windows to finish activating CPU temperature monitoring.' $pawnStatus $pawnExit $true $taskInstalled $false
}elseif($pawnStatus -eq 'TIMEOUT'){
    Write-Log 'SENSOR_DEGRADED pawnio-timeout'
    Write-Result 'DEGRADED' 'The application installed successfully, but the PawnIO driver installer timed out. CPU temperature will show N/A until the sensor layer is repaired.' $pawnStatus $pawnExit $false $taskInstalled $false
}elseif($pawnStatus -eq 'FAILED' -or $pawnStatus -eq 'EXCEPTION'){
    Write-Log "SENSOR_DEGRADED pawnio=$pawnStatus"
    Write-Result 'DEGRADED' 'The application installed successfully, but CPU temperature could not be activated on this machine. Other monitoring features remain available.' $pawnStatus $pawnExit $false $taskInstalled $false
}elseif(-not$taskInstalled){
    Write-Log 'SENSOR_DEGRADED task-not-installed'
    Write-Result 'DEGRADED' 'The application installed successfully, but the protected sensor task could not be created. CPU temperature will show N/A.' $pawnStatus $pawnExit $false $false $false
}else{
    Write-Log ("R21_SUPERVISOR_UNAVAILABLE_AFTER_STARTUP_WINDOW cpuTransport="+$CpuTransportHealthy+" gpuTransport="+$GpuTransportHealthy+" storageTransport="+$StorageTransportHealthy)
    Write-Result 'UNAVAILABLE' 'The application installed successfully, but the R21 protected sensor supervisor did not reach a fresh healthy state across all worker lanes in time. Use Diagnostics > Repair protected sensors.' $pawnStatus $pawnExit $false $taskInstalled $false
}
exit 0
