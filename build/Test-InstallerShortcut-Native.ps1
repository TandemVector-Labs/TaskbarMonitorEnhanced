[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Disposable GitHub-hosted Windows only. NEVER touch installed owner shortcuts,
# services, UAC, drivers, or system policy.
if ($PSVersionTable.PSEdition -cne 'Desktop' -or
    $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or
    [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -or
    [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ID) -or
    [string]::IsNullOrWhiteSpace($env:GITHUB_RUN_ATTEMPT) -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'TBME_INSTALLER_SHORTCUT_HOSTED_WINDOWS_ONLY'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $repo 'installer\TaskbarMonitorEnhanced_Setup.cs'
$exe = Join-Path $repo 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
if (-not [IO.File]::Exists($source) -or -not [IO.File]::Exists($exe)) {
    throw 'TBME_INSTALLER_SHORTCUT_CANDIDATE_NOT_BUILT'
}
$text = [IO.File]::ReadAllText($source)
$start = $text.IndexOf(
    'static void Shortcut(string path,string target,string arguments,string description)',
    [StringComparison]::Ordinal)
$end = $text.IndexOf('static string Sha256File(string path)',[StringComparison]::Ordinal)
if ($start -lt 0 -or $end -le $start) {throw 'TBME_SHORTCUT_SOURCE_SCOPE_MISSING'}
$scope = $text.Substring($start,$end-$start)
foreach($unsafe in @('tbme_shortcut_','powershell.exe','cmd.exe','Process.Start(',
                      'ProcessStartInfo(','File.WriteAllText(')) {
    if($scope.IndexOf($unsafe,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw ('TBME_SHORTCUT_EXTERNAL_EXECUTION_REMAINED_'+$unsafe)
    }
}
foreach($required in @('WScript.Shell','CreateShortcut','BindingFlags.SetProperty',
                       'InvokeMember("Save"','FinalReleaseComObject',
                       'AssertOwnedOrAbsentShortcut')) {
    if(-not $scope.Contains($required)) {
        throw ('TBME_SHORTCUT_REQUIRED_OWNERSHIP_MISSING_'+$required)
    }
}

$assembly = [Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($exe))
$type = $assembly.GetType('SetupProgram',$true)
$flags = [Reflection.BindingFlags]'Static,NonPublic'
$signature = [Type[]]@([string],[string],[string],[string])
$method = $type.GetMethod('Shortcut',$flags,$null,$signature,$null)
if(-not $method){throw 'TBME_SHORTCUT_COM_METHOD_NOT_IN_COMPILED_SETUP'}
$runTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
$fixture = Join-Path $runTemp ('tbme-installer-shortcut-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)
if([IO.Directory]::Exists($fixture) -or [IO.File]::Exists($fixture)) {
    throw 'TBME_SHORTCUT_FIXTURE_ALREADY_EXISTS'
}
$main = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'TaskbarMonitorEnhanced\TaskbarMonitorEnhanced.exe'
function Digest([string]$path) {
    if(-not [IO.File]::Exists($path)){return 'MISSING'}
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}
$mainBefore=Digest $main
[void][IO.Directory]::CreateDirectory($fixture)
$checks=0
try {
    $target = Join-Path ([Environment]::SystemDirectory) 'notepad.exe'
    if(-not [IO.File]::Exists($target)) {throw 'TBME_SHORTCUT_SYNTHETIC_TARGET_MISSING'}
    $link = Join-Path $fixture 'test-literal.lnk'
    $literalArgs = '--startup-recovery "%PATH%" & echo literal ; | $NOT_EVALUATED'
    $literalDesc = "Literal quotes ' and ampersand & untouched"
    $method.Invoke($null,[object[]]@([string]$link,[string]$target,[string]$literalArgs,[string]$literalDesc)) | Out-Null
    if(-not [IO.File]::Exists($link)){throw 'TBME_SHORTCUT_COM_SAVE_MISSING'}
    $shell=$null
    $shortcut=$null
    try {
        $shell=New-Object -ComObject WScript.Shell
        $shortcut=$shell.CreateShortcut($link)
        if(-not [string]::Equals(
            [IO.Path]::GetFullPath([string]$shortcut.TargetPath),
            [IO.Path]::GetFullPath($target),
            [StringComparison]::OrdinalIgnoreCase)) {
            throw 'TBME_SHORTCUT_TARGET_NOT_LITERAL'
        }
        if([string]$shortcut.Arguments -cne $literalArgs) {
            throw 'TBME_SHORTCUT_ARGV_METACHARACTERS_CHANGED'
        }
        if([string]$shortcut.Description -cne $literalDesc) {
            throw 'TBME_SHORTCUT_DESCRIPTION_CHANGED'
        }
        if([int]$shortcut.WindowStyle -ne 1) {
            throw 'TBME_SHORTCUT_WINDOW_STYLE_CHANGED'
        }
        $checks += 4
    }
    finally {
        if($shortcut -and [Runtime.InteropServices.Marshal]::IsComObject($shortcut)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shortcut)
        }
        if($shell -and [Runtime.InteropServices.Marshal]::IsComObject($shell)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
    }
    function Reject([string]$label,[string]$linkArg,[string]$targetArg,[string]$pattern) {
        $denied=$false
        try {
            $method.Invoke($null,[object[]]@([string]$linkArg,[string]$targetArg,[string]'',[string]'synthetic')) | Out-Null
        } catch {
            $message=$_.Exception.GetBaseException().Message
            if($message -like ('*'+$pattern+'*')) {$denied=$true} else {throw}
        }
        if(-not $denied){throw ('TBME_SHORTCUT_UNSAFE_CASE_ACCEPTED_'+$label)}
        $script:checks += 1
    }
    Reject 'RELATIVE_LINK' 'relative.lnk' $target 'absolute'
    Reject 'BAD_EXTENSION' (Join-Path $fixture 'foreign.ps1') $target 'absolute'
    Reject 'RELATIVE_TARGET' (Join-Path $fixture 'bad-target.lnk') 'notepad.exe' 'absolute'
    Reject 'MISSING_PARENT' (Join-Path $fixture 'missing\bad.lnk') $target 'directory is not available'
    $foreign=Join-Path $fixture 'occupied.lnk'
    [IO.File]::WriteAllText($foreign,'FOREIGN_FIXTURE_PRESERVE',[Text.Encoding]::UTF8)
    $foreignHash=Digest $foreign
    Reject 'FOREIGN_SHORTCUT_OCCUPANCY' $foreign $target 'FOREIGN_SHORTCUT_NAME_CONFLICT'
    if((Digest $foreign) -cne $foreignHash){throw 'TBME_FOREIGN_SHORTCUT_MODIFIED'}
    $checks += 1
    if((Digest $main) -cne $mainBefore){throw 'TBME_OWNER_INSTALLED_MAIN_CHANGED'}
    $checks += 1
    $files=@([IO.Directory]::GetFiles($fixture))
    if($files.Count -ne 2 -or
       @($files | Where-Object { [IO.Path]::GetExtension($_) -cne '.lnk' }).Count -gt 0) {
        throw 'TBME_SHORTCUT_TEMP_EXECUTABLE_OR_SCRIPT_CREATED'
    }
    $checks += 1
    if($checks -ne 12){throw ('TBME_SHORTCUT_CHECK_COUNT_'+$checks)}
    $delete=$type.GetMethod('DeleteOwnedShortcut',$flags)
    if(!$delete){throw 'NATIVE_OWNED_SHORTCUT_DELETE_METHOD_MISSING'}
    $owned=Join-Path $fixture 'owned-removal.lnk'
    $method.Invoke($null,[object[]]@([string]$owned,[string]$target,[string]'',[string]'owned synthetic')) | Out-Null
    if(-not [IO.File]::Exists($owned)){throw 'OWNED_SHORTCUT_FIXTURE_NOT_CREATED'}
    $ownedRemoved=[bool]$delete.Invoke($null,[object[]]@([string]$owned,[string]$target,[string]''))
    if((-not $ownedRemoved) -or [IO.File]::Exists($owned)){throw 'OWNED_SHORTCUT_NOT_REMOVED'}
    $checks+=1
    $foreignRemoved=[bool]$delete.Invoke($null,[object[]]@([string]$foreign,[string]$target,[string]''))
    if($foreignRemoved -or (Digest $foreign) -cne $foreignHash){throw 'FOREIGN_SHORTCUT_WRONGFULLY_REMOVED'}
    $checks+=1
    $known=$assembly.GetType('InstallerWindowsFolders',$true)
    $folderExpected=@(
      @{Name='Desktop';Path=[Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)},
      @{Name='Programs';Path=[Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)},
      @{Name='Startup';Path=[Environment]::GetFolderPath([Environment+SpecialFolder]::Startup)}
    )
    $oldEnv=@{}
    foreach($key in @('USERPROFILE','APPDATA','LOCALAPPDATA')){
        $oldEnv[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
    }
    try {
        foreach($key in $oldEnv.Keys){
            [Environment]::SetEnvironmentVariable($key,'Z:\TBME_FOREIGN_SHORTCUT_FOLDER','Process')
        }
        foreach($item in $folderExpected){
            $resolver=$known.GetMethod($item.Name,$flags)
            if(!$resolver){throw ('NATIVE_SHORTCUT_FOLDER_METHOD_MISSING_'+$item.Name)}
            $actual=[string]$resolver.Invoke($null,[object[]]@())
            if(-not [string]::Equals([IO.Path]::GetFullPath($actual),
                                    [IO.Path]::GetFullPath($item.Path),
                                    [StringComparison]::OrdinalIgnoreCase)){
                throw ('NATIVE_SHORTCUT_FOLDER_ENV_HIJACK_'+$item.Name)
            }
            $checks+=1
        }
    }
    finally {
        foreach($key in $oldEnv.Keys){
            [Environment]::SetEnvironmentVariable($key,$oldEnv[$key],'Process')
        }
    }
    if($checks -ne 17){throw ('TBME_SHORTCUT_OWNERSHIP_EXTENDED_COUNT_'+$checks)}
    'TBME_INSTALLER_NATIVE_SHORTCUT_BOUNDARY_PASS Cases=17 FOREIGN_PRESERVED OWNED_REMOVED GUID_FOLDERS_PASSED NO_OWNER_MUTATION'

}
finally {
    # This directory is newly created under the hosted runner's RUNNER_TEMP.
    if([IO.Directory]::Exists($fixture)) {
        [IO.Directory]::Delete($fixture,$true)
    }
}
