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
$expectedStartup=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::Startup))
$expectedSystem=[IO.Path]::GetFullPath([Environment]::SystemDirectory)
$keys=@('LOCALAPPDATA','ProgramFiles','windir','TEMP','TMP','PATH','ComSpec','APPDATA','USERPROFILE')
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
    $fixtureType=$mainAssembly.GetType('TaskbarMonitorEnhanced.WorkspaceSelfTest',$true)
    $fixtureRootMethod=$fixtureType.GetMethod('FixtureTempRoot',[Reflection.BindingFlags]'Static,NonPublic')
    if($null -eq $fixtureRootMethod){throw 'WORKSPACE_NATIVE_TEMP_ROOT_CONTRACT_MISSING'}
    $fixtureRoot=[string]$fixtureRootMethod.Invoke($null,[object[]]@())
    if(-not [string]::Equals($fixtureRoot,(Join-Path $expectedLocal 'Temp'),[StringComparison]::OrdinalIgnoreCase)){
        throw 'WORKSPACE_FIXTURE_TEMP_ENV_POISON_REDIRECT'
    }
    Write-Output 'TBME_WORKSPACE_NATIVE_SCRATCH_ENV_POISON_PASS'
    $scratchMethod=$folderType.GetMethod('OwnedScratch',$flags)
    if($null -eq $scratchMethod){throw 'APP_OWNED_SCRATCH_METHOD_MISSING'}
    $scratch=[string]$scratchMethod.Invoke($null,[object[]]@())
    if(-not [string]::Equals($scratch,(Join-Path $expectedLocal 'Temp'),[StringComparison]::OrdinalIgnoreCase)){
        throw 'APP_OWNED_SCRATCH_ENV_POISON_REDIRECT'
    }
    Write-Output 'TBME_APP_NATIVE_SCRATCH_ENV_POISON_PASS'
    $startupMethod=$folderType.GetMethod('Startup',$flags)
    if(!$startupMethod){throw 'WIN32_STARTUP_KNOWNFOLDER_MISSING'}
    $observedStartup=[string]$startupMethod.Invoke($null,[object[]]@())
    if(-not [string]::Equals($observedStartup,$expectedStartup,[StringComparison]::OrdinalIgnoreCase)){
        throw 'WIN32_STARTUP_FOLDER_ENV_POISON'
    }
    $startupClass=$mainAssembly.GetType('TaskbarMonitorEnhanced.StartupManager',$true)
    $recoveryProperty=$startupClass.GetProperty('RecoveryShortcutPath',[Reflection.BindingFlags]'Static,Public')
    if(!$recoveryProperty){throw 'STARTUP_RECOVERY_PROPERTY_MISSING'}
    $recovery=[string]$recoveryProperty.GetValue($null,[object[]]@())
    if(-not [string]::Equals($recovery,(Join-Path $expectedStartup 'Taskbar Monitor Enhanced Startup Recovery.lnk'),
                           [StringComparison]::OrdinalIgnoreCase)){
        throw 'STARTUP_RECOVERY_SHORTCUT_ENV_POISON_REDIRECT'
    }
    Write-Output 'TBME_STARTUP_FOLDER_ENV_POISON_PASS'
    $setupAssembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($setup))
    $setupType=$setupAssembly.GetType('SetupProgram',$true)
    $property=$setupType.GetProperty('AppRoot',[Reflection.BindingFlags]'Static,NonPublic')
    if($null -eq $property){throw 'SETUP_APP_ROOT_GETTER_MISSING'}
    $setupRoot=[string]$property.GetValue($null,[object[]]@())
    if(-not [string]::Equals($setupRoot,$expectedRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'SETUP_ROOT_ENV_POISON_REDIRECT'
    }
    $installerRootType=$setupAssembly.GetType('InstallerWindowsFolders',$true)
    foreach($item in @(
      @{Method='ProgramFiles';Expected=$expectedProgram},
      @{Method='System';Expected=$expectedSystem},
      @{Method='UserTempRoot';Expected=(Join-Path $expectedLocal 'Temp')}
    )){
        $fn=$installerRootType.GetMethod($item.Method,$flags)
        if($null -eq $fn){throw ('INSTALLER_NATIVE_METHOD_MISSING_'+$item.Method)}
        $actual=[string]$fn.Invoke($null,[object[]]@())
        if(-not [string]::Equals($actual,$item.Expected,[StringComparison]::OrdinalIgnoreCase)){
            throw ('INSTALLER_NATIVE_ENV_POISON_REDIRECT_'+$item.Method)
        }
    }
    foreach($item in @(
      @{Method='CmdExe';Expected=(Join-Path $expectedSystem 'cmd.exe')},
      @{Method='WindowsPowerShell';Expected=(Join-Path $expectedSystem 'WindowsPowerShell\v1.0\powershell.exe')}
    )){
        $fn=$installerRootType.GetMethod($item.Method,$flags)
        if($null -eq $fn){throw ('INSTALLER_EXECUTABLE_RESOLVER_MISSING_'+$item.Method)}
        $actual=[string]$fn.Invoke($null,[object[]]@())
        if(-not [string]::Equals($actual,$item.Expected,[StringComparison]::OrdinalIgnoreCase)){
            throw ('SYSTEM_EXECUTABLE_ENV_POISON_REDIRECT_'+$item.Method)
        }
    }
    $builder=$setupType.GetMethod('BuildOwnedCleanupStartInfo',$flags)
    if($null -eq $builder){throw 'OWNED_CLEANUP_SOURCE_BUILDER_MISSING'}
    $nativeTemp=Join-Path $expectedLocal 'Temp'
    $literal=Join-Path $nativeTemp ('tbme_cleanup_'+('a'*32)+'.cmd')
    $psi=$builder.Invoke($null,[object[]]@([string]$literal))
    if(-not [string]::Equals([string]$psi.FileName,(Join-Path $expectedSystem 'cmd.exe'),[StringComparison]::OrdinalIgnoreCase) -or
       -not [string]::Equals([string]$psi.WorkingDirectory,$nativeTemp,[StringComparison]::OrdinalIgnoreCase) -or
       $psi.Arguments -cne ('/D /V:OFF /C "'+$literal+'"') -or
       $psi.UseShellExecute -or -not $psi.CreateNoWindow){
        throw 'CLEANUP_COMMAND_SPEC_NOT_PROTECTED'
    }
    $reject=@(
      [string]'',
      [string]'Z:\ATTACKER_TBME_ENV_POISON\tbme_cleanup_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cmd',
      (Join-Path $nativeTemp 'other.cmd'),
      (Join-Path $nativeTemp 'tbme_cleanup_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bat'),
      (Join-Path $nativeTemp 'tbme_cleanup_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaax.cmd'),
      (Join-Path $nativeTemp '..\tbme_cleanup_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cmd'),
      (Join-Path $nativeTemp 'tbme_cleanup_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cmd & echo HI')
    )
    foreach($bad in $reject){
        $denied=$false
        try { $null=$builder.Invoke($null,[object[]]@([string]$bad)) }
        catch {
            $ex=$_.Exception.GetBaseException()
            if($ex -is [IO.InvalidDataException]){$denied=$true}
            else{throw}
        }
        if(-not $denied){throw ('FOREIGN_CLEANUP_EXECUTION_ADMITTED '+$bad)}
    }
    Write-Output 'TBME_NATIVE_FIXED_EXECUTABLES_CLEANUP_SPEC_NEGATIVE_PASS NO_PROCESS_LAUNCH'
    # The hosted-only upgrade diagnostic may be enabled by runner variables,
    # but can never write a file underneath an arbitrary RUNNER_TEMP override.
    $diagMethod=$setupType.GetMethod('WriteHostedUpgradeFailure',$flags)
    if(!$diagMethod){throw 'HOSTED_DIAGNOSTIC_METHOD_MISSING'}
    $fixture=Join-Path $nativeTemp ('tbme-diag-env-poison-'+[Guid]::NewGuid().ToString('N'))
    if([IO.Directory]::Exists($fixture)){throw 'DIAG_TEMP_FIXTURE_COLLISION'}
    $receipt=Join-Path $fixture 'TBME_R126_STABLE_UPDATE'
    [void][IO.Directory]::CreateDirectory($receipt)
    $sentinel=Join-Path $receipt 'FOREIGN_USER_BYTES_KEEP'
    [IO.File]::WriteAllText($sentinel,'FOREIGN_STAYS_PRIVATE',[Text.Encoding]::UTF8)
    $tempPrior=[Environment]::GetEnvironmentVariable('RUNNER_TEMP','Process')
    $phasePrior=[Environment]::GetEnvironmentVariable('TBME_UPDATE_DIAGNOSTIC_PHASE','Process')
    $stderrOriginal=[Console]::Error
    $stderrCapture=New-Object IO.StringWriter
    try {
        [Environment]::SetEnvironmentVariable('RUNNER_TEMP',$fixture,'Process')
        [Environment]::SetEnvironmentVariable('TBME_UPDATE_DIAGNOSTIC_PHASE','NEGATIVE_USER_EDIT','Process')
        [Console]::SetError($stderrCapture)
        $testException=New-Object System.InvalidOperationException('R129_TEST_ONLY_FAILURE')
        $diagMethod.Invoke($null,[object[]]@($testException)) | Out-Null
    }
    finally {
        [Console]::SetError($stderrOriginal)
        [Environment]::SetEnvironmentVariable('RUNNER_TEMP',$tempPrior,'Process')
        [Environment]::SetEnvironmentVariable('TBME_UPDATE_DIAGNOSTIC_PHASE',$phasePrior,'Process')
        $diagnosticText=$stderrCapture.ToString()
        $stderrCapture.Dispose()
    }
    try {
        if(-not $diagnosticText.Contains('R129_FAIL_CLOSED_DIAGNOSTIC') -or
           -not $diagnosticText.Contains('TEST_PHASE=NEGATIVE_USER_EDIT') -or
           -not $diagnosticText.Contains('R129_TEST_ONLY_FAILURE')){
            throw 'HOSTED_CI_STDERR_DIAGNOSTIC_NOT_PRESERVED'
        }
        if([IO.File]::Exists((Join-Path $receipt 'R129_DIAG_NEGATIVE_USER_EDIT.txt')) -or
           [IO.File]::ReadAllText($sentinel,[Text.Encoding]::UTF8) -cne 'FOREIGN_STAYS_PRIVATE'){
            throw 'HOSTED_ENV_PATH_INJECTION_CREATED_OR_CHANGED_FOREIGN_FILE'
        }
        Write-Output 'TBME_HOSTED_DIAGNOSTIC_STDERR_ONLY_ENV_POISON_PASS NO_ARBITRARY_FILE'
    }
    finally {
        if([IO.Directory]::Exists($fixture)){
            [IO.Directory]::Delete($fixture,$true)
        }
    }
    Write-Output 'TBME_NATIVE_KNOWNFOLDER_ENV_POISON_PASS Cases=5 MAIN_ROOT_SETUP_ROOT_FIXED_NO_PROCESS_LAUNCH'
} finally {
    foreach($key in $keys){
        [Environment]::SetEnvironmentVariable($key,$backup[$key],'Process')
    }
}
