[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Hosted Windows Desktop: reflection only. Never start a packaged executable,
# install/uninstall, elevate, alter the machine or mutate network/service state.
if($PSVersionTable.PSEdition -cne 'Desktop' -or
   $env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_OS -cne 'Windows' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){
    throw 'TBME_NATIVE_KNOWNFOLDER_HOSTED_DESKTOP_ONLY'
}
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$main=Join-Path $repo 'build\_out\App\TaskbarMonitorEnhanced.exe'
$setup=Join-Path $repo 'build\_out\Setup\TaskbarMonitorEnhanced_Setup_1.7.2.exe'
foreach($f in @($main,$setup)){
    if(-not [IO.File]::Exists($f)) {throw ('TBME_NATIVE_BUILT_ASSEMBLY_MISSING '+$f)}
}
$expectedLocal=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData))
$expectedProgram=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles))
$expectedWindows=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows))
$keys=@('LOCALAPPDATA','ProgramFiles','windir')
$backup=@{}
foreach($key in $keys){$backup[$key]=[Environment]::GetEnvironmentVariable($key,'Process')}
try {
    # A mutated parent process must never redirect executable or root selection.
    foreach($key in $keys){
        [Environment]::SetEnvironmentVariable($key,'Z:\ATTACKER_TBME_ENV_POISON','Process')
    }
    $mainAssembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($main))
    $rootType=$mainAssembly.GetType('TaskbarMonitorEnhanced.AppPaths',$true)
    $rootField=$rootType.GetField('Root',[Reflection.BindingFlags]'Static,Public')
    if($null -eq $rootField){throw 'APP_ROOT_STATIC_FIELD_MISSING'}
    $appRoot=[string]$rootField.GetValue($null)
    $expectedRoot=Join-Path $expectedLocal 'TaskbarMonitorEnhanced'
    if(-not [string]::Equals($appRoot,$expectedRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'APP_ROOT_ENV_POISON_REDIRECT'
    }
    $folderType=$mainAssembly.GetType('TaskbarMonitorEnhanced.WindowsFolderRoots',$true)
    $flags=[Reflection.BindingFlags]'Static,NonPublic'
    foreach($item in @(
      @{Method='LocalAppData';Expected=$expectedLocal},
      @{Method='ProgramFiles';Expected=$expectedProgram},
      @{Method='Windows';Expected=$expectedWindows}
    )){
        $fn=$folderType.GetMethod($item.Method,$flags)
        if($null -eq $fn){throw ('NATIVE_METHOD_MISSING_'+$item.Method)}
        $actual=[string]$fn.Invoke($null,[object[]]@())
        if(-not [string]::Equals($actual,$item.Expected,[StringComparison]::OrdinalIgnoreCase)){
            throw ('KNOWNFOLDER_ENV_POISON_REDIRECT_'+$item.Method)
        }
    }
    $setupAssembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
    $setupType=$setupAssembly.GetType('SetupProgram',$true)
    $property=$setupType.GetProperty('AppRoot',[Reflection.BindingFlags]'Static,NonPublic')
    if($null -eq $property){throw 'SETUP_APP_ROOT_GETTER_MISSING'}
    $setupRoot=[string]$property.GetValue($null,[object[]]@())
    if(-not [string]::Equals($setupRoot,$expectedRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'SETUP_ROOT_ENV_POISON_REDIRECT'
    }
    Write-Output 'TBME_NATIVE_KNOWNFOLDER_ENV_POISON_PASS Cases=5 MAIN_ROOT_SETUP_ROOT_FIXED_NO_PROCESS_LAUNCH'
} finally {
    foreach($key in $keys){
        [Environment]::SetEnvironmentVariable($key,$backup[$key],'Process')
    }
}
